package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

func lane4aKernelTestReport(now time.Time, caps ...string) models.CollectorReport {
	obs := now.Add(-30 * time.Second)
	return models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       now.Add(-2 * time.Minute),
		CollectedAt:     now.Add(-time.Minute),
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
		SchemaVersion:   models.CurrentObservationSchemaVersion,
		Capabilities:    caps,
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &obs,
		},
	}
}

func lane4aKernelTestFacts(now time.Time, runningRelease, runningBuild string, packages []models.PackageInfo) models.SnapshotFacts {
	obs := now.Add(-30 * time.Second)
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
		Host: models.HostMetadata{
			Hostname:          "web1",
			OS:                "linux",
			Distro:            "debian",
			DistroVersion:     "12.5",
			Kernel:            runningRelease,
			KernelVersion:     "Linux version " + runningRelease,
			KernelBuild:       runningBuild,
			Arch:              "amd64",
			KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obs},
			KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
		},
		Packages: packages,
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		CollectorReports: map[string]models.CollectorReport{
			"host":     lane4aKernelTestReport(now, models.CapabilityKernelPosture),
			"packages": lane4aKernelTestReport(now),
		},
	}
}

func lane4aDebianKernelPackage(name, version string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"}
}

func TestAnalyzeRunningKernelSourceMappingAndReboot(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux@6.1.119-1": {{
			ID:       "DSA-5678-1",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-9999"},
			Fixed:    "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})

	if len(rec.packages) != 2 {
		t.Fatalf("queried packages = %+v, want running image and source package", rec.packages)
	}
	queriedKeys := map[string]models.PackageInfo{}
	for _, pkg := range rec.packages {
		queriedKeys[pkgKey(pkg)] = pkg
	}
	running, ok := queriedKeys["linux-image-6.1.0-27-amd64@6.1.119-1"]
	if !ok || running.Ecosystem != "Debian:12" {
		t.Fatalf("running package query = %+v", running)
	}
	source, ok := queriedKeys["linux@6.1.119-1"]
	if !ok || source.Ecosystem != "Debian:12" {
		t.Fatalf("source package query = %+v", source)
	}
	if _, ok := queriedKeys["linux-image-6.1.0-28-amd64@6.1.120-1"]; ok {
		t.Fatalf("installed non-running kernel package was queried: %+v", rec.packages)
	}

	cves := ruleFindings(res.Findings, RuleCVEPackage)
	if len(cves) != 1 {
		t.Fatalf("cve findings = %d, want 1 canonical running kernel finding: %+v", len(cves), cves)
	}
	cve := cves[0]
	assertSeverity(t, cve, models.SeverityHigh)
	if cve.Evidence["package"] != "linux-image-6.1.0-27-amd64" || cve.Evidence["version"] != "6.1.119-1" || cve.Evidence["ecosystem"] != "Debian:12" {
		t.Fatalf("canonical package evidence = %+v", cve.Evidence)
	}
	if cve.Evidence["kernel_package"] != true || cve.Evidence["source_package"] != "linux" || cve.Evidence["manager"] != "dpkg" {
		t.Fatalf("kernel metadata = %+v", cve.Evidence)
	}
	if cve.Evidence["running_kernel"] != "6.1.0-27-amd64" || cve.Evidence["running_kernel_version"] != "6.1.119-1" || cve.Evidence["running_kernel_build"] != "6.1.119-1" {
		t.Fatalf("running kernel metadata = %+v", cve.Evidence)
	}
	if cve.Evidence["kernel_reboot_required"] != true || cve.Evidence["installed_kernel_version"] != "6.1.120-1" {
		t.Fatalf("reboot metadata = %+v", cve.Evidence)
	}
	if !strings.Contains(strings.ToLower(cve.Remediation), "reboot") || cve.RemediationCmd != "sudo reboot" {
		t.Fatalf("remediation = %q / %q, want reboot guidance", cve.Remediation, cve.RemediationCmd)
	}
	fixes, ok := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
	if !ok || len(fixes) != 2 {
		t.Fatalf("advisory_fixes = %#v, want DSA and CVE requirements", cve.Evidence["advisory_fixes"])
	}
	fixByID := map[string]models.PackageFixRequirement{}
	for _, fix := range fixes {
		fixByID[fix.AdvisoryID] = fix
	}
	for _, id := range []string{"DSA-5678-1", "CVE-2024-9999"} {
		fix, ok := fixByID[id]
		if !ok {
			t.Fatalf("advisory_fixes missing %s: %+v", id, fixes)
		}
		if fix.Ecosystem != "Debian:12" || fix.PackageName != "linux-image-6.1.0-27-amd64" || fix.Manager != "dpkg" ||
			fix.Arch != "amd64" || fix.RequiredFixedVersion != "6.1.120-1" || fix.AdvisorySourceIdentity != "linux" {
			t.Fatalf("advisory fix %s = %+v", id, fix)
		}
	}
	if !res.OSVEvaluated || !res.KernelQuerySucceeded || res.OSVFailed {
		t.Fatalf("result flags = osvEvaluated:%t kernelQuerySucceeded:%t osvFailed:%t", res.OSVEvaluated, res.KernelQuerySucceeded, res.OSVFailed)
	}

	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityHigh)
	if reboot.Category != models.CategoryExposure || reboot.Port != 0 {
		t.Fatalf("reboot finding = %+v", reboot)
	}
	if !reflect.DeepEqual(reboot.Controls, []string{"SI-2", "RA-5"}) {
		t.Fatalf("reboot controls = %v", reboot.Controls)
	}
	if reboot.Fingerprint != Fingerprint("host_1", RuleKernelRebootRequired) {
		t.Fatalf("reboot fingerprint = %q", reboot.Fingerprint)
	}
	if reboot.Evidence["installed_kernel_version"] != "6.1.120-1" || reboot.Evidence["running_kernel_version"] != "6.1.119-1" {
		t.Fatalf("reboot evidence = %+v", reboot.Evidence)
	}
	if reboot.Evidence["evidence_snapshot_id"] != "snap_kernel" || reboot.Evidence["evidence_observed_at"] != now.Format(time.RFC3339Nano) {
		t.Fatalf("reboot provenance = %+v", reboot.Evidence)
	}
}

func TestAnalyzeKernelRebootIndependentOfOSV(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = false
	res := New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	assertNoRule(t, res.Findings, RuleCVEPackage)
	if res.OSVEvaluated || res.KernelQuerySucceeded || res.OSVFailed {
		t.Fatalf("disabled OSV flags = evaluated:%t kernel:%t failed:%t", res.OSVEvaluated, res.KernelQuerySucceeded, res.OSVFailed)
	}

	policy.EnableOSV = true
	failing := New(&fakeOSV{err: errors.New("osv unavailable")}).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	reboot = mustRule(t, failing.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	if failing.OSVEvaluated || failing.KernelQuerySucceeded || !failing.OSVFailed {
		t.Fatalf("failed OSV flags = evaluated:%t kernel:%t failed:%t", failing.OSVEvaluated, failing.KernelQuerySucceeded, failing.OSVFailed)
	}
}

func TestOSVPackagesForHostWithOptionsUnknownKeepsPackages(t *testing.T) {
	t.Parallel()
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	host := models.Host{ID: "host_1", DistroVersion: "12.5"}
	facts := models.SnapshotFacts{Packages: packages}
	out, assessment, aliases := OSVPackagesForHostWithOptions(packages, host, facts, time.Time{}, nil)
	if assessment.RunningPackage != nil || assessment.RebootObservation.State != models.ObservationStateUnknown {
		t.Fatalf("assessment = %+v, want unknown", assessment)
	}
	if len(out) != 2 || out[0].Name != "linux-image-6.1.0-27-amd64" || out[1].Name != "linux-image-6.1.0-28-amd64" {
		t.Fatalf("out = %+v, want untouched packages", out)
	}
	if len(aliases) != 0 {
		t.Fatalf("aliases = %+v, want empty", aliases)
	}
	if out[0].Ecosystem != "Debian:12" || out[1].Ecosystem != "Debian:12" {
		t.Fatalf("ecosystems = %+v, want distro release normalized", out)
	}
}

func TestOSVQueryBatchParallelConcurrency(t *testing.T) {
	t.Parallel()
	var batchCalls atomic.Int32
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var maxQueries atomic.Int32
	var overlapOnce sync.Once
	overlap := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		active := inFlight.Add(1)
		if active >= 2 {
			overlapOnce.Do(func() { close(overlap) })
		}
		decremented := false
		release := func() {
			if !decremented {
				decremented = true
				inFlight.Add(-1)
			}
		}
		defer release()
		for {
			peak := maxInFlight.Load()
			if active <= peak || maxInFlight.CompareAndSwap(peak, active) {
				break
			}
		}

		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		for {
			peak := maxQueries.Load()
			queries := int32(len(payload.Queries))
			if queries <= peak || maxQueries.CompareAndSwap(peak, queries) {
				break
			}
		}
		select {
		case <-overlap:
		case <-time.After(2 * time.Second):
		}

		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		// Release before writing response bytes so the client cannot issue the next batch first.
		release()
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 650)
	for i := 0; i < 650; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 7 {
		t.Fatalf("batch calls = %d, want 7", got)
	}
	if got := maxInFlight.Load(); got < 2 || got > osvBatchWorkers {
		t.Fatalf("max in-flight batches = %d, want 2..%d", got, osvBatchWorkers)
	}
	if got := maxQueries.Load(); got > osvBatchSize {
		t.Fatalf("max queries per batch = %d, want <= %d", got, osvBatchSize)
	}
	if len(vulns) != len(pkgs) {
		t.Fatalf("vulns = %d packages, want %d", len(vulns), len(pkgs))
	}
	for i, pkg := range pkgs {
		list := vulns[pkgKey(pkg)]
		if len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
			t.Fatalf("package %d vulns = %+v, want CVE-%s", i, list, pkg.Name)
		}
	}
}

func TestOSVQueryBatchParallelDetailsAndCache(t *testing.T) {
	t.Parallel()
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			results := make([]osvBatchResult, len(payload.Queries))
			for i, query := range payload.Queries {
				results[i] = osvBatchResult{Vulns: []osvVuln{
					{
						ID:               "CVE-A-" + query.Package.Name,
						Summary:          "batch summary " + query.Package.Name,
						DatabaseSpecific: map[string]any{"severity": "HIGH"},
					},
					{ID: "CVE-B-" + query.Package.Name},
				}}
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
				t.Errorf("encode batch response: %v", err)
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			detailCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(osvVuln{
				ID:               id,
				Summary:          "detail " + id,
				DatabaseSpecific: map[string]any{"severity": "LOW"},
			}); err != nil {
				t.Errorf("encode detail response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 120)
	for i := 0; i < 120; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i/10),
			Version:   fmt.Sprintf("1.%d", i%10),
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	client.detailLimit = 10
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("batch calls = %d, want 2", got)
	}
	if got := int(detailCalls.Load()); got != client.detailLimit {
		t.Fatalf("detail calls = %d, want %d", got, client.detailLimit)
	}
	if len(vulns) != len(pkgs) {
		t.Fatalf("vulns = %d packages, want %d", len(vulns), len(pkgs))
	}

	first := vulns[pkgKey(pkgs[0])]
	if len(first) != 2 || first[0].ID != "CVE-A-pkg-000" || first[1].ID != "CVE-B-pkg-000" {
		t.Fatalf("first package vulns = %+v, want [CVE-A-pkg-000 CVE-B-pkg-000]", first)
	}
	if first[0].Summary != "batch summary pkg-000" || first[0].Severity != models.SeverityHigh {
		t.Fatalf("batch vuln = %+v", first[0])
	}
	if first[1].Summary != "detail CVE-B-pkg-000" || first[1].Severity != models.SeverityLow {
		t.Fatalf("detail vuln = %+v", first[1])
	}

	last := vulns[pkgKey(pkgs[len(pkgs)-1])]
	if len(last) != 2 || last[1].Summary != "" {
		t.Fatalf("last package vulns = %+v, want undetailed CVE-B entry", last)
	}

	recovered, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil || len(recovered) != len(pkgs) {
		t.Fatalf("retry returned %d packages, err=%v", len(recovered), err)
	}
	last = recovered[pkgKey(pkgs[len(pkgs)-1])]
	if len(last) != 2 || last[1].Summary != "detail CVE-B-pkg-011" {
		t.Fatalf("last package after retry = %+v", last)
	}
	cached, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("cached QueryBatch error: %v", err)
	}
	if len(cached) != len(pkgs) {
		t.Fatalf("cached vulns = %d packages, want %d", len(cached), len(pkgs))
	}
	if got := batchCalls.Load(); got != 3 {
		t.Fatalf("batch calls = %d, want 2 initial and 1 retry", got)
	}
	if got := detailCalls.Load(); got != 12 {
		t.Fatalf("detail calls = %d, want 1 per unique ID", got)
	}
}

func TestOSVQueryBatchParallelFailure(t *testing.T) {
	t.Parallel()
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			if query.Package.Name == "pkg-150" {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 250)
	for i := 0; i < 250; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err == nil {
		t.Fatal("QueryBatch error = nil, want failed batch propagated")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("QueryBatch error = %v, want HTTP 500", err)
	}
	if vulns == nil {
		t.Fatal("QueryBatch vulns = nil, want non-nil map")
	}
	if calls := batchCalls.Load(); calls < 1 || calls > 3 {
		t.Fatalf("batch calls = %d, want 1..3", calls)
	}
}

// Regression: many chunks + an early failure must not deadlock the producer.
func TestOSVQueryBatchManyChunksFailureNoDeadlock(t *testing.T) {
	t.Parallel()
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		for _, query := range payload.Queries {
			if query.Package.Name == "pkg-100" {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + query.Package.Name,
				Summary:          "summary " + query.Package.Name,
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 1001)
	for i := 0; i < 1001; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewOSVClient(server.URL, server.Client())
	start := time.Now()
	vulns, err := client.QueryBatch(ctx, pkgs)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("QueryBatch error = nil, want failed batch propagated")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("QueryBatch error = %v, want HTTP 500", err)
	}
	if elapsed >= 4*time.Second {
		t.Fatalf("QueryBatch took %s, want prompt return well under the 5s deadline", elapsed)
	}
	if vulns == nil {
		t.Fatal("QueryBatch vulns = nil, want non-nil map")
	}
	if calls := batchCalls.Load(); calls < 1 {
		t.Fatalf("batch calls = %d, want >= 1", calls)
	}
}

func TestOSVQueryBatchResultCountMismatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		delta int
	}{
		{"fewer results", -1},
		{"more results", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
					http.NotFound(w, r)
					return
				}
				call := calls.Add(1)
				var payload osvBatchRequest
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode batch request: %v", err)
					return
				}
				results := make([]osvBatchResult, len(payload.Queries))
				for i, query := range payload.Queries {
					if call > 1 {
						results[i] = osvBatchResult{Vulns: []osvVuln{{
							ID:               "CVE-" + query.Package.Name,
							Summary:          "real " + query.Package.Name,
							DatabaseSpecific: map[string]any{"severity": "HIGH"},
						}}}
					}
				}
				if call == 1 {
					if tc.delta < 0 {
						results = results[:len(results)+tc.delta]
					} else {
						for i := 0; i < tc.delta; i++ {
							results = append(results, osvBatchResult{})
						}
					}
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
					t.Errorf("encode batch response: %v", err)
				}
			}))
			defer server.Close()

			pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}}
			client := NewOSVClient(server.URL, server.Client())

			_, err := client.QueryBatch(context.Background(), pkgs)
			if err == nil {
				t.Fatal("QueryBatch error = nil, want result count mismatch")
			}
			if !strings.Contains(err.Error(), "result count mismatch") {
				t.Fatalf("QueryBatch error = %v, want result count mismatch", err)
			}

			vulns, err := client.QueryBatch(context.Background(), pkgs)
			if err != nil {
				t.Fatalf("healthy QueryBatch error: %v", err)
			}
			if got := calls.Load(); got != 2 {
				t.Fatalf("batch calls = %d, want 2: mismatch response must not be cached", got)
			}
			list := vulns[pkgKey(pkgs[0])]
			if len(list) != 1 || list[0].ID != "CVE-openssl" {
				t.Fatalf("vulns = %+v, want CVE-openssl", list)
			}
		})
	}
}

func TestAnalyzeSetsOSVFailedOnBatchResultCountMismatch(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvBatchResponse{}); err != nil {
			t.Errorf("encode batch response: %v", err)
		}
	}))
	defer server.Close()

	facts := models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(NewOSVClient(server.URL, server.Client())).Analyze(
		context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	if !result.OSVFailed {
		t.Fatal("OSVFailed = false, want true on result count mismatch")
	}
}

func TestOSVQueryBatchMismatchDoesNotNegativeCache(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{}})
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, q := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-" + q.Package.Name,
				Summary:          "vuln",
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
		{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu"},
	}
	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), pkgs); err == nil {
		t.Fatal("first QueryBatch error = nil, want mismatch error")
	}
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("retry QueryBatch error: %v", err)
	}
	if len(vulns[pkgKey(pkgs[0])]) != 1 || len(vulns[pkgKey(pkgs[1])]) != 1 {
		t.Fatalf("mismatched chunk was negatively cached: %+v", vulns)
	}
}

func TestOSVQueryBatchContextCanceled(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}))
	defer server.Close()
	defer close(release)

	pkgs := make([]models.PackageInfo, 0, 250)
	for i := 0; i < 250; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu",
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	client := NewOSVClient(server.URL, server.Client())
	done := make(chan error, 1)
	go func() {
		_, err := client.QueryBatch(ctx, pkgs)
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("no batch request started")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("QueryBatch error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("QueryBatch did not return after context cancellation")
	}
}

func TestOSVLRUEvictionPromotesRecentKey(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	var c lruTTLCache[string, int]
	c.put("k1", 1, exp, 2)
	c.put("k2", 2, exp, 2)
	if v, ok := c.get("k1", now); !ok || v != 1 {
		t.Fatalf("get(k1) = (%d,%v), want (1,true)", v, ok)
	}
	// k1 was just touched, so k2 must be evicted when inserting k3 at cap=2.
	c.put("k3", 3, exp, 2)
	if _, ok := c.get("k2", now); ok {
		t.Fatal("expected k2 to be evicted as LRU")
	}
	if v, ok := c.get("k1", now); !ok || v != 1 {
		t.Fatalf("k1 should remain after promotion, got (%d,%v)", v, ok)
	}
	if v, ok := c.get("k3", now); !ok || v != 3 {
		t.Fatalf("k3 should be present, got (%d,%v)", v, ok)
	}
}

func TestOSVEcosystemMatching(t *testing.T) {
	t.Parallel()
	cases := []struct {
		affected string
		query    string
		want     bool
	}{
		{"Ubuntu:24.04:LTS", "Ubuntu:24.04", true},
		{"Ubuntu:Pro:24.04:LTS", "Ubuntu:24.04", true},
		{"Ubuntu:Pro:FIPS:22.04:LTS", "Ubuntu:22.04", true},
		{"Ubuntu:16.04:LTS", "Ubuntu:24.04", false},
		{"Ubuntu:22.04:LTS", "Ubuntu:24.04", false},
		{"Ubuntu:24.04:LTS", "Ubuntu", true},
		{"Linux", "Ubuntu:24.04", false},
		{"", "Ubuntu:24.04", true},
		{"Ubuntu:24.04", "", true},
		{"Alpine:v3.20", "Alpine:3.20", true},
		{"Alpine:v3.19", "Alpine:3.20", false},
		{"Debian:12", "Debian:12", true},
		{"Debian:11", "Debian:12", false},
	}
	for _, tc := range cases {
		if got := osvEcosystemMatches(tc.affected, tc.query); got != tc.want {
			t.Fatalf("osvEcosystemMatches(%q, %q) = %v, want %v", tc.affected, tc.query, got, tc.want)
		}
	}
}

func kernelMultiReleaseAdvisory() osvVuln {
	return osvVuln{
		ID:      "UBUNTU-CVE-2015-7837",
		Summary: "multi-release Ubuntu kernel advisory",
		Affected: []osvAffected{
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:16.04:LTS", Name: "linux"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.4.0-93.116"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:20.04:LTS", Name: "linux-oracle"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "5.4.0-1145.155"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
				Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{
					{Introduced: "0"},
					{Fixed: "6.8.0-1025.26"},
				}}},
			},
		},
	}
}

func kernelOpenVersionsAdvisory() osvVuln {
	return osvVuln{
		ID:      "UBUNTU-CVE-2016-8660",
		Summary: "open-ended Ubuntu kernel advisory with version list",
		Affected: []osvAffected{
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:16.04:LTS", Name: "linux"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.4.0-93.116"}}}},
			},
			{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:20.04:LTS", Name: "linux-oracle"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "5.4.0-1145.155"}}}},
			},
			{
				Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
				Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
				Versions: []string{"6.5.0-1010.10", "6.8.0-1071.75"},
			},
		},
	}
}

func TestMatchOSVVulnKernelSeriesRejectsNewerRelease(t *testing.T) {
	t.Parallel()
	vuln := kernelMultiReleaseAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); matched {
		t.Fatalf("%s: linux-oracle 7.0 on Ubuntu:24.04 matched (fixed %q), want no match", vuln.ID, fixed)
	}
	pkg.Ecosystem = "Ubuntu"
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu"); matched {
		t.Fatalf("%s: linux-oracle 7.0 on bare Ubuntu matched (fixed %q), want no match", vuln.ID, fixed)
	}
}

func TestMatchOSVVulnOpenEndedRangeStaysOpen(t *testing.T) {
	t.Parallel()
	affected := osvAffected{
		Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
		Versions: []string{"1.2.0"},
	}
	if matched, _ := affectedMatchesVersion(affected, "1.3.0"); !matched {
		t.Fatal("open-ended range introduced:0 must stay open for 1.3.0 even when versions only lists 1.2.0")
	}
	vuln := kernelOpenVersionsAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); !matched || fixed != "" {
		t.Fatalf("open-ended advisory = (%v, %q), want (true, \"\")", matched, fixed)
	}
}

func TestMatchOSVVulnFixedComesOnlyFromMatchingRelease(t *testing.T) {
	t.Parallel()
	vuln := kernelMultiReleaseAdvisory()
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04"}
	matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04")
	if !matched {
		t.Fatal("linux-oracle 6.8.0-1015.16 did not match Ubuntu:24.04:LTS advisory")
	}
	if fixed != "6.8.0-1025.26" {
		t.Fatalf("fixed = %q, want 6.8.0-1025.26", fixed)
	}
	pkg.Version = "6.8.0-1025.26"
	if matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04"); matched {
		t.Fatalf("patched 6.8.0-1025.26 matched (fixed %q), want no match", fixed)
	}
}

func TestOSVQueryBatchMultiReleaseKernelAdvisories(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{kernelMultiReleaseAdvisory()}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	pkg := models.PackageInfo{Name: "linux-oracle", Version: "7.0", Ecosystem: "Ubuntu:24.04"}
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := len(vulns[pkgKey(pkg)]); got != 0 {
		t.Fatalf("linux-oracle 7.0 vulns = %d, want 0", got)
	}

	client.ClearCache()
	pkg.Version = "6.8.0-1015.16"
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	list := vulns[pkgKey(pkg)]
	if len(list) != 1 || list[0].Fixed != "6.8.0-1025.26" {
		t.Fatalf("linux-oracle 6.8.0-1015.16 vulns = %+v, want one with fixed 6.8.0-1025.26", list)
	}

	client.ClearCache()
	pkg.Version = "6.8.0-1025.26"
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if got := len(vulns[pkgKey(pkg)]); got != 0 {
		t.Fatalf("linux-oracle 6.8.0-1025.26 vulns = %d, want 0", got)
	}
}

func TestOSVQueryBatchRetainsUnvalidatedMinimalAndSkipsCacheOnDetailFailure(t *testing.T) {
	t.Parallel()
	var failSecond atomic.Bool
	failSecond.Store(true)
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{
					{ID: "CVE-2024-REJECTED"},
					{ID: "CVE-2024-VALID"},
				},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-REJECTED":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2024-REJECTED",
				Summary: "already fixed",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0.10"}}}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-VALID":
			if failSecond.Load() {
				http.Error(w, "temporary error", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2024-VALID",
				Summary: "real openssl vulnerability",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0.20"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.15", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("first QueryBatch error: %v", err)
	}
	first := vulns[pkgKey(pkg)]
	if len(first) != 1 || first[0].ID != "CVE-2024-VALID" {
		t.Fatalf("first vulns = %+v, want unvalidated CVE-2024-VALID retained", first)
	}

	failSecond.Store(false)
	vulns, err = client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("second QueryBatch error: %v", err)
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("batch calls = %d, want 2 (incomplete result must not be cached)", got)
	}
	second := vulns[pkgKey(pkg)]
	if len(second) != 1 || second[0].ID != "CVE-2024-VALID" || second[0].Fixed != "3.0.20" {
		t.Fatalf("second vulns = %+v, want detailed CVE-2024-VALID with fixed 3.0.20", second)
	}
}

func TestOSVQueryBatchSkipsLinuxMetaSource(t *testing.T) {
	t.Parallel()
	var queries atomic.Int32
	var seenMeta atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		results := make([]osvBatchResult, len(payload.Queries))
		for i, q := range payload.Queries {
			queries.Add(1)
			if q.Package.Name == "linux-oracle" {
				seenMeta.Store(true)
			}
			results[i] = osvBatchResult{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04", Source: "linux-meta-oracle"},
		{Name: "linux-meta", Version: "1.0", Ecosystem: "Ubuntu:24.04", Source: "linux-meta"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04", Source: "openssl"},
	}
	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), pkgs); err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if seenMeta.Load() {
		t.Fatal("linux-meta source package was queried against OSV")
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("queries = %d, want 1", got)
	}
}

func TestOSVVersionRangeDebianSemantics(t *testing.T) {
	t.Parallel()
	affected := func(introduced, fixed string) osvAffected {
		return osvAffected{
			Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-oracle"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: introduced}, {Fixed: fixed}}}},
		}
	}
	cases := []struct {
		name      string
		installed string
		intro     string
		fixed     string
		wantMatch bool
		wantFixed string
	}{
		{"epoch newer installed", "1:2.0-1", "1:1.0-1", "1:2.0-1", false, ""},
		{"epoch before introduced", "2.0-1", "1:1.0-1", "1:2.0-1", false, ""},
		{"epoch within range", "1:1.5-1", "1:1.0-1", "1:2.0-1", true, "1:2.0-1"},
		{"tilde prerelease vulnerable", "6.8.0-1015.16~24.04.1", "0", "6.8.0-1015.16", true, "6.8.0-1015.16"},
		{"tilde prerelease patched at fixed", "6.8.0-1015.16", "0", "6.8.0-1015.16", false, ""},
		{"multi-digit within range", "6.8.0-1015.16", "6.8.0-1000.1", "6.8.0-2000.1", true, "6.8.0-2000.1"},
		{"multi-digit below introduced", "6.8.0-999.10", "6.8.0-1000.1", "6.8.0-2000.1", false, ""},
		{"multi-digit patched over fixed", "6.8.0-1015.16", "6.8.0-900.1", "6.8.0-999.10", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, fixed := affectedMatchesVersion(affected(tc.intro, tc.fixed), tc.installed)
			if matched != tc.wantMatch || fixed != tc.wantFixed {
				t.Fatalf("affectedMatchesVersion(%q) = (%v, %q), want (%v, %q)", tc.installed, matched, fixed, tc.wantMatch, tc.wantFixed)
			}
		})
	}
}

func TestOSVRedHatMultiSegmentEcosystem(t *testing.T) {
	t.Parallel()
	if osvEcosystemMatches("Red Hat:Enterprise Linux:8", "Red Hat:Enterprise Linux:9") {
		t.Fatal("Red Hat 8 and Red Hat 9 ecosystems matched")
	}
	if !osvEcosystemMatches("Red Hat:Enterprise Linux:9", "Red Hat:enterprise_linux:9::appstream") {
		t.Fatal("Red Hat 9 ecosystem variants did not match")
	}
}

func TestOSVOpenRangeMatchesAnyEpochWithoutFix(t *testing.T) {
	t.Parallel()
	affected := osvAffected{
		Package:  osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
		Versions: []string{"1:1.0"},
	}
	if matched, _ := affectedMatchesVersion(affected, "2.0"); !matched {
		t.Fatal("older epoch version 2.0 should remain affected")
	}
	if matched, _ := affectedMatchesVersion(affected, "2:1.0"); !matched {
		t.Fatal("open-ended range without fixed/last_affected should remain affected for 2:1.0")
	}
}

func TestOSVGITOnlyRangeDoesNotMatchVersion(t *testing.T) {
	t.Parallel()
	affected := osvAffected{
		Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "openssl"},
		Ranges: []osvRange{{
			Type:   "GIT",
			Events: []osvEvent{{Introduced: "0"}, {Fixed: "abc123"}},
		}},
	}
	if matched, _ := affectedMatchesVersion(affected, "1.0"); matched {
		t.Fatal("GIT-only affected entry should not match a package version")
	}
}

func TestOSVSeverityUbuntuLabel(t *testing.T) {
	t.Parallel()
	v := osvVuln{Severity: []osvSeverityScore{{Type: "Ubuntu", Score: "low"}}}
	if got := osvSeverity(v); got != models.SeverityLow {
		t.Fatalf("osvSeverity = %q, want low", got)
	}
}

func TestEPSSBatchCircuitBreakerShortCircuitsAfterThreeFailures(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	engine := NewTriageEngine(TriageOptions{EPSSBaseURL: srv.URL, HTTPClient: srv.Client()})
	cves := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		cves = append(cves, fmt.Sprintf("CVE-2026-%04d", i+1))
	}
	scores := engine.LookupEPSSBatch(context.Background(), cves, true)
	if len(scores) != 0 {
		t.Fatalf("scores = %+v, want empty on 502", scores)
	}
	// 500 CVEs / 50 per chunk = 10 chunks; breaker opens at 3 failures so remaining chunks skip.
	if got := hits.Load(); got < 3 || got >= 10 {
		t.Fatalf("EPSS circuit breaker hit count = %d, want between 3 and 9", got)
	}
}

func TestOSVExactPackageNameBeforeAlias(t *testing.T) {
	t.Parallel()
	for _, order := range [][]models.AdvisoryAffectedPackage{
		{
			{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4-0ubuntu0.24.04.1"},
			{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
		},
		{
			{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
			{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4-0ubuntu0.24.04.1"},
		},
	} {
		pkg := models.PackageInfo{Name: "postgresql-15", Version: "15.5-0ubuntu0.24.04.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		vuln := osvVuln{
			ID:      "CVE-2025-9001",
			Summary: "postgresql advisory",
			Affected: []osvAffected{
				{Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: order[0].Name}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: osvEvents(order[0].Introduced, order[0].Fixed)}}},
				{Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: order[1].Name}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: osvEvents(order[1].Introduced, order[1].Fixed)}}},
			},
		}
		matched, fixed := matchOSVVuln(vuln, pkg, "Ubuntu:24.04")
		if !matched || fixed != "" {
			t.Fatalf("matchOSVVuln = (%v, %q), want (true, \"\") without borrowed postgresql-16 fix", matched, fixed)
		}

		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID:               "CVE-2025-9001",
			Summary:          "postgresql advisory",
			Severity:         models.SeverityHigh,
			Source:           "osv",
			AffectedPackages: order,
		}}}
		vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("QueryBatch error: %v", err)
		}
		got := vulns[pkgKey(pkg)]
		if len(got) != 1 || got[0].Fixed != "" {
			t.Fatalf("bundle vulns = %+v, want one unfixed vulnerability", got)
		}
	}
}

func osvEvents(introduced, fixed string) []osvEvent {
	events := []osvEvent{{Introduced: introduced}}
	if fixed != "" {
		events = append(events, osvEvent{Fixed: fixed})
	}
	return events
}

func TestOSVQueryBatchSkipsThirdPartyDebPackages(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var queried []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		mu.Lock()
		for _, query := range payload.Queries {
			queried = append(queried, query.Package.Name+"@"+query.Version)
		}
		mu.Unlock()
		results := make([]osvBatchResult, len(payload.Queries))
		for i, query := range payload.Queries {
			results[i] = osvBatchResult{Vulns: []osvVuln{{
				ID:               "CVE-2025-" + query.Package.Name,
				Summary:          "fixture",
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
			}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "openssl", Version: "1.1.1f-1ubuntu2.22+esm1", Ecosystem: "Ubuntu:20.04", Manager: "dpkg"},
		{Name: "curl", Version: "7.88.1-10+deb12u8", Ecosystem: "Debian:12", Manager: "dpkg"},
	}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queried) != 3 {
		t.Fatalf("queried = %v, want 3 official packages", queried)
	}
	for _, q := range queried {
		if q == "nodejs@22.24.0-1nodesource1" {
			t.Fatalf("queried = %v, must skip third-party nodejs", queried)
		}
	}
	if _, ok := vulns["nodejs@22.24.0-1nodesource1"]; ok {
		t.Fatalf("third-party nodejs received OSV matches: %+v", vulns)
	}
	for _, pkg := range pkgs[1:] {
		if len(vulns[pkgKey(pkg)]) == 0 {
			t.Fatalf("expected vulnerabilities for %s", pkgKey(pkg))
		}
	}
}

func TestOSVQueryBatchMarksFixUnknownOnDetailFailure(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{{ID: "CVE-2025-UNKNOWN"}},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-UNKNOWN":
			http.Error(w, "detail unavailable", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-UNKNOWN" || !got[0].FixUnknown || got[0].Fixed != "" {
		t.Fatalf("vulns = %+v, want CVE-2025-UNKNOWN with FixUnknown=true and no fixed version", got)
	}
}

func TestOSVQueryBatchPartialAffectedMissingMarksFixUnknown(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2025-PARTIAL","summary":"partial record","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}]}`)
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	vulns, err := NewOSVClient(server.URL, server.Client()).QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-PARTIAL" || !got[0].FixUnknown {
		t.Fatalf("vulns = %+v, want CVE-2025-PARTIAL with FixUnknown=true", got)
	}
}

func TestOSVQueryBatchDoesNotMarkFixUnknownWhenDetailPresent(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVuln{{ID: "CVE-2025-NOFIX"}},
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-NOFIX":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:      "CVE-2025-NOFIX",
				Summary: "known unfixed",
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}
	vulns, err := NewOSVClient(server.URL, server.Client()).QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	got := vulns[pkgKey(pkg)]
	if len(got) != 1 || got[0].FixUnknown || got[0].Fixed != "" {
		t.Fatalf("vulns = %+v, want known unfixed with FixUnknown=false", got)
	}
}

func TestOfflineBundleDoesNotBorrowAdvisoryFixedVersions(t *testing.T) {
	t.Parallel()
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{{
			ID:            "CVE-2025-8888",
			Summary:       "multi-package advisory",
			Severity:      models.SeverityHigh,
			Source:        "osv",
			FixedVersions: []string{"3.0.13"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.13"},
				{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0"},
			},
		}},
	}
	bundle.index()
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "curl", Version: "7.88.1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	vulns, err := bundle.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	opensslVulns := vulns[pkgKey(pkgs[0])]
	if len(opensslVulns) != 1 || opensslVulns[0].Fixed != "3.0.13" {
		t.Fatalf("openssl vulns = %+v, want fixed 3.0.13", opensslVulns)
	}
	curlVulns := vulns[pkgKey(pkgs[1])]
	if len(curlVulns) != 1 || curlVulns[0].Fixed != "" {
		t.Fatalf("curl vulns = %+v, must not borrow advisory-wide fixed version", curlVulns)
	}
}

func TestOfflineBundleSkipsThirdPartyDebAdvisories(t *testing.T) {
	t.Parallel()
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{{
			ID:       "CVE-2025-7777",
			Summary:  "unfixed Ubuntu nodejs advisory",
			Severity: models.SeverityHigh,
			Source:   "osv",
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       "nodejs",
				Ecosystem:  "Ubuntu:24.04",
				Introduced: "0",
			}},
		}},
	}
	bundle.index()

	thirdParty := models.PackageInfo{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	official := models.PackageInfo{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{thirdParty, official})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	if _, ok := vulns[pkgKey(thirdParty)]; ok {
		t.Fatalf("third-party nodejs matched Ubuntu advisory: %+v", vulns)
	}
	if list := vulns[pkgKey(official)]; len(list) != 1 || list[0].ID != "CVE-2025-7777" {
		t.Fatalf("official nodejs vulns = %+v, want CVE-2025-7777", vulns[pkgKey(official)])
	}
}

func TestOSVCacheKeyStructuredNoCollision(t *testing.T) {
	t.Parallel()
	if osvCacheKey("Go", models.PackageInfo{Name: "a|b", Version: "1"}) ==
		osvCacheKey("Go|a", models.PackageInfo{Name: "b", Version: "1"}) {
		t.Fatal("structured cache keys collided across ecosystem/name boundary")
	}
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		writeOSVBatchVulns(t, w, payload)
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "a|b", Version: "1", Ecosystem: "Go"},
		{Name: "b", Version: "1", Ecosystem: "Go|a"},
	}
	client := NewOSVClient(server.URL, server.Client())
	for round := 0; round < 2; round++ {
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("QueryBatch round %d: %v", round, err)
		}
		for _, pkg := range pkgs {
			got := vulns[pkgKey(pkg)]
			if len(got) != 1 || got[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("round %d %s vulns = %+v, want CVE-%s", round, pkgKey(pkg), got, pkg.Name)
			}
		}
	}
	if got := batchCalls.Load(); got != 1 {
		t.Fatalf("batch calls = %d, want 1 (second round should be cached)", got)
	}
}

type osvBatchCallResult struct {
	vulns map[string][]Vulnerability
	err   error
}

func awaitOSVBatchResult(t *testing.T, ch <-chan osvBatchCallResult) osvBatchCallResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for QueryBatch result")
		return osvBatchCallResult{}
	}
}

func writeOSVBatchVulns(t *testing.T, w http.ResponseWriter, payload osvBatchRequest) {
	t.Helper()
	results := make([]osvBatchResult, len(payload.Queries))
	for i, q := range payload.Queries {
		results[i] = osvBatchResult{Vulns: []osvVuln{{
			ID:               "CVE-" + q.Package.Name,
			Summary:          "summary " + q.Package.Name,
			DatabaseSpecific: map[string]any{"severity": "HIGH"},
		}}}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
		t.Errorf("encode batch response: %v", err)
	}
}

func waitForOSVBatchFlightWaiters(t *testing.T, client *OSVClient, key osvPackageKey, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		client.mu.RLock()
		flight := client.pkgInFlight[key]
		got := 0
		if flight != nil {
			got = flight.waiters
		}
		client.mu.RUnlock()
		if got == want {
			return
		}
		<-ticker.C
	}
	t.Fatalf("batch flight waiters for %+v did not reach %d", key, want)
}

func waitForNoOSVBatchFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		client.mu.RLock()
		n := len(client.pkgInFlight)
		client.mu.RUnlock()
		if n == 0 {
			return
		}
		<-ticker.C
	}
	t.Fatal("OSV batch flights did not drain")
}

func TestOSVQueryBatchCoalescesColdMisses(t *testing.T) {
	t.Parallel()
	t.Run("identical sets hit OSV once", func(t *testing.T) {
		var batchCalls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{
			{Name: "alpha", Version: "1", Ecosystem: "Go"},
			{Name: "beta", Version: "2", Ecosystem: "Go"},
		}
		client := NewOSVClient(server.URL, server.Client())
		run := func(ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("no batch request started")
		}
		go run(c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		releaseAll()
		for i, ch := range []chan osvBatchCallResult{c1, c2} {
			res := awaitOSVBatchResult(t, ch)
			if res.err != nil {
				t.Fatalf("caller %d error: %v", i, res.err)
			}
			for _, pkg := range pkgs {
				list := res.vulns[pkgKey(pkg)]
				if len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
					t.Fatalf("caller %d %s vulns = %+v", i, pkgKey(pkg), list)
				}
			}
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
	})

	t.Run("overlapping sets share in-flight packages", func(t *testing.T) {
		var mu sync.Mutex
		queried := map[string]int{}
		started := make(chan struct{}, 4)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			mu.Lock()
			for _, q := range payload.Queries {
				queried[q.Package.Name]++
			}
			mu.Unlock()
			started <- struct{}{}
			<-release
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs1 := []models.PackageInfo{
			{Name: "alpha", Version: "1", Ecosystem: "Go"},
			{Name: "beta", Version: "2", Ecosystem: "Go"},
		}
		pkgs2 := []models.PackageInfo{
			{Name: "beta", Version: "2", Ecosystem: "Go"},
			{Name: "gamma", Version: "3", Ecosystem: "Go"},
		}
		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs1)
			c1 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("first batch request did not start")
		}
		c2 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs2)
			c2 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("second batch request did not start")
		}
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs1[1]), 2)
		releaseAll()
		res1 := awaitOSVBatchResult(t, c1)
		res2 := awaitOSVBatchResult(t, c2)
		if res1.err != nil || res2.err != nil {
			t.Fatalf("errors: c1=%v c2=%v", res1.err, res2.err)
		}
		for _, pkg := range pkgs1 {
			if list := res1.vulns[pkgKey(pkg)]; len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("caller 1 %s vulns = %+v", pkgKey(pkg), list)
			}
		}
		for _, pkg := range pkgs2 {
			if list := res2.vulns[pkgKey(pkg)]; len(list) != 1 || list[0].ID != "CVE-"+pkg.Name {
				t.Fatalf("caller 2 %s vulns = %+v", pkgKey(pkg), list)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for _, name := range []string{"alpha", "beta", "gamma"} {
			if got := queried[name]; got != 1 {
				t.Fatalf("package %s queried %d times, want 1 (%v)", name, got, queried)
			}
		}
	})

	t.Run("one caller cancel keeps flight for remaining waiter", func(t *testing.T) {
		var batchCalls atomic.Int32
		started := make(chan struct{}, 1)
		canceledRequest := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				select {
				case canceledRequest <- struct{}{}:
				default:
				}
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		c1 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(ctx1, pkgs)
			c1 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		c2 := make(chan osvBatchCallResult, 1)
		go func() {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			c2 <- osvBatchCallResult{vulns: vulns, err: err}
		}()
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		cancel1()
		res1 := awaitOSVBatchResult(t, c1)
		if !errors.Is(res1.err, context.Canceled) {
			t.Fatalf("canceled caller error = %v, want context.Canceled", res1.err)
		}
		releaseAll()
		res2 := awaitOSVBatchResult(t, c2)
		if res2.err != nil {
			t.Fatalf("remaining caller error: %v", res2.err)
		}
		if list := res2.vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("remaining caller vulns = %+v", list)
		}
		select {
		case <-canceledRequest:
			t.Fatal("remaining waiter lost its in-flight request")
		default:
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
	})

	t.Run("all callers cancel aborts flight and does not cache", func(t *testing.T) {
		var batchCalls atomic.Int32
		var block atomic.Bool
		block.Store(true)
		started := make(chan struct{}, 1)
		aborted := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			if block.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				aborted <- struct{}{}
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		run := func(ctx context.Context, ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(ctx, pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		go run(ctx1, c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		go run(ctx2, c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		cancel1()
		cancel2()
		if res := awaitOSVBatchResult(t, c1); !errors.Is(res.err, context.Canceled) {
			t.Fatalf("caller 1 error = %v, want context.Canceled", res.err)
		}
		if res := awaitOSVBatchResult(t, c2); !errors.Is(res.err, context.Canceled) {
			t.Fatalf("caller 2 error = %v, want context.Canceled", res.err)
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("canceled flight did not abort the batch request")
		}
		waitForNoOSVBatchFlights(t, client)
		client.mu.RLock()
		_, cached := client.cache.entries[osvCacheKey("Go", pkgs[0])]
		client.mu.RUnlock()
		if cached {
			t.Fatal("canceled lookup was cached")
		}
		block.Store(false)
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("retry QueryBatch error: %v", err)
		}
		if list := vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("retry vulns = %+v", list)
		}
		if got := batchCalls.Load(); got != 2 {
			t.Fatalf("batch calls = %d, want 2", got)
		}
	})

	t.Run("failed lookup propagates error and does not cache", func(t *testing.T) {
		var batchCalls atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			call := batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			if call == 1 {
				started <- struct{}{}
				<-release
			}
			if fail.Load() {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			writeOSVBatchVulns(t, w, payload)
		}))
		defer server.Close()
		defer releaseAll()

		pkgs := []models.PackageInfo{{Name: "alpha", Version: "1", Ecosystem: "Go"}}
		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan osvBatchCallResult, 1)
		c2 := make(chan osvBatchCallResult, 1)
		run := func(ch chan<- osvBatchCallResult) {
			vulns, err := client.QueryBatch(context.Background(), pkgs)
			ch <- osvBatchCallResult{vulns: vulns, err: err}
		}
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("batch request did not start")
		}
		go run(c2)
		waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", pkgs[0]), 2)
		releaseAll()
		for i, ch := range []chan osvBatchCallResult{c1, c2} {
			res := awaitOSVBatchResult(t, ch)
			if res.err == nil || !strings.Contains(res.err.Error(), "500") {
				t.Fatalf("caller %d error = %v, want HTTP 500", i, res.err)
			}
		}
		if got := batchCalls.Load(); got != 1 {
			t.Fatalf("batch calls = %d, want 1", got)
		}
		client.mu.RLock()
		_, cached := client.cache.entries[osvCacheKey("Go", pkgs[0])]
		client.mu.RUnlock()
		if cached {
			t.Fatal("failed lookup was cached")
		}
		fail.Store(false)
		vulns, err := client.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("retry QueryBatch error: %v", err)
		}
		if list := vulns[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-alpha" {
			t.Fatalf("retry vulns = %+v", list)
		}
		if got := batchCalls.Load(); got != 2 {
			t.Fatalf("batch calls = %d, want 2", got)
		}
	})
}

type advisoryCallResult struct {
	advisory *models.TriageAdvisory
	err      error
}

func awaitAdvisoryResult(t *testing.T, ch <-chan advisoryCallResult) advisoryCallResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GetAdvisory result")
		return advisoryCallResult{}
	}
}

func waitForDetailFlightWaiters(t *testing.T, client *OSVClient, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		client.detailFlights.mu.Lock()
		call := client.detailFlights.calls[key]
		got := 0
		if call != nil {
			got = call.waiters
		}
		client.detailFlights.mu.Unlock()
		if got == want {
			return
		}
		<-ticker.C
	}
	t.Fatalf("detail flight waiters for %q did not reach %d", key, want)
}

func waitForNoDetailFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		client.detailFlights.mu.Lock()
		n := len(client.detailFlights.calls)
		client.detailFlights.mu.Unlock()
		if n == 0 {
			return
		}
		<-ticker.C
	}
	t.Fatal("detail flights did not drain")
}

func TestOSVDetailCoalescingAndCancellation(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2026-9001"
	writeDetail := func(w http.ResponseWriter, id string) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(osvVuln{ID: id, Summary: "detail " + id, DatabaseSpecific: map[string]any{"severity": "HIGH"}}); err != nil {
			t.Errorf("encode detail: %v", err)
		}
	}

	t.Run("fetchDetail coalesces concurrent callers", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		type detailResult struct {
			vuln osvVuln
			err  error
		}
		ch := make(chan detailResult, 2)
		run := func() {
			v, err := client.fetchDetail(context.Background(), cveID)
			ch <- detailResult{v, err}
		}
		go run()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run()
		waitForDetailFlightWaiters(t, client, cveID, 2)
		releaseAll()
		for i := 0; i < 2; i++ {
			select {
			case res := <-ch:
				if res.err != nil || res.vuln.ID != cveID {
					t.Fatalf("caller %d = %+v, %v", i, res.vuln, res.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for fetchDetail")
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
		waitForNoDetailFlights(t, client)
	})

	t.Run("GetAdvisory coalesces and caches claimed detail", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		run := func(ch chan<- advisoryCallResult) {
			advisory, err := client.GetAdvisory(context.Background(), cveID)
			ch <- advisoryCallResult{advisory: advisory, err: err}
		}
		go run(c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run(c2)
		waitForDetailFlightWaiters(t, client, cveID, 2)
		releaseAll()
		for i, ch := range []chan advisoryCallResult{c1, c2} {
			res := awaitAdvisoryResult(t, ch)
			if res.err != nil || res.advisory == nil || res.advisory.ID != cveID {
				t.Fatalf("caller %d = %+v, %v", i, res.advisory, res.err)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
		third, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || third == nil || third.ID != cveID {
			t.Fatalf("cached GetAdvisory = %+v, %v", third, err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls after cached advisory = %d, want 1", got)
		}
	})

	t.Run("one waiter cancel keeps detail flight alive", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{}, 1)
		canceledRequest := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseAll := sync.OnceFunc(func() { close(release) })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				select {
				case canceledRequest <- struct{}{}:
				default:
				}
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()
		defer releaseAll()

		client := NewOSVClient(server.URL, server.Client())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		go func() {
			advisory, err := client.GetAdvisory(ctx, cveID)
			c1 <- advisoryCallResult{advisory: advisory, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go func() {
			advisory, err := client.GetAdvisory(context.Background(), cveID)
			c2 <- advisoryCallResult{advisory: advisory, err: err}
		}()
		waitForDetailFlightWaiters(t, client, cveID, 2)
		cancel()
		res1 := awaitAdvisoryResult(t, c1)
		if !errors.Is(res1.err, context.Canceled) {
			t.Fatalf("canceled caller error = %v, want context.Canceled", res1.err)
		}
		releaseAll()
		res2 := awaitAdvisoryResult(t, c2)
		if res2.err != nil || res2.advisory == nil || res2.advisory.ID != cveID {
			t.Fatalf("remaining caller = %+v, %v", res2.advisory, res2.err)
		}
		select {
		case <-canceledRequest:
			t.Fatal("remaining waiter lost its detail request")
		default:
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("detail calls = %d, want 1", got)
		}
	})

	t.Run("all waiters cancel aborts detail flight and does not cache", func(t *testing.T) {
		var calls atomic.Int32
		var block atomic.Bool
		block.Store(true)
		started := make(chan struct{}, 1)
		aborted := make(chan struct{}, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			if block.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				aborted <- struct{}{}
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		c1 := make(chan advisoryCallResult, 1)
		c2 := make(chan advisoryCallResult, 1)
		run := func(ctx context.Context, ch chan<- advisoryCallResult) {
			advisory, err := client.GetAdvisory(ctx, cveID)
			ch <- advisoryCallResult{advisory: advisory, err: err}
		}
		go run(ctx1, c1)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("detail request did not start")
		}
		go run(ctx2, c2)
		waitForDetailFlightWaiters(t, client, cveID, 2)
		cancel1()
		cancel2()
		for i, ch := range []chan advisoryCallResult{c1, c2} {
			res := awaitAdvisoryResult(t, ch)
			if !errors.Is(res.err, context.Canceled) {
				t.Fatalf("caller %d error = %v, want context.Canceled", i, res.err)
			}
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("canceled detail flight did not abort request")
		}
		waitForNoDetailFlights(t, client)
		client.mu.RLock()
		_, cached := client.advisoryCache.entries[strings.ToUpper(cveID)]
		client.mu.RUnlock()
		if cached {
			t.Fatal("canceled advisory lookup was cached")
		}
		block.Store(false)
		advisory, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || advisory == nil || advisory.ID != cveID {
			t.Fatalf("retry GetAdvisory = %+v, %v", advisory, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("detail calls = %d, want 2", got)
		}
	})

	t.Run("failed detail propagates and does not cache", func(t *testing.T) {
		var calls atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			calls.Add(1)
			if fail.Load() {
				http.Error(w, "detail unavailable", http.StatusInternalServerError)
				return
			}
			writeDetail(w, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		if _, err := client.GetAdvisory(context.Background(), cveID); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("failed GetAdvisory error = %v, want HTTP 500", err)
		}
		client.mu.RLock()
		_, cached := client.advisoryCache.entries[cveID]
		client.mu.RUnlock()
		if cached {
			t.Fatal("failed advisory lookup was cached")
		}
		fail.Store(false)
		advisory, err := client.GetAdvisory(context.Background(), cveID)
		if err != nil || advisory == nil || advisory.ID != cveID {
			t.Fatalf("retry GetAdvisory = %+v, %v", advisory, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("detail calls = %d, want 2", got)
		}
	})
}

func TestOfflineBundleCompactIndexAndMatchCache(t *testing.T) {
	t.Parallel()
	t.Run("direct id overrides alias", func(t *testing.T) {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{ID: "CVE-2026-0100", Summary: "direct", Severity: models.SeverityHigh, Aliases: []string{"GHSA-AAAA"}},
			{ID: "CVE-2026-0200", Summary: "alias collision", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-0100"}},
		}}
		bundle.index()
		direct, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0100")
		if err != nil || direct.ID != "CVE-2026-0100" || direct.Summary != "direct" {
			t.Fatalf("direct id lookup = %+v, %v", direct, err)
		}
		alias, err := bundle.GetAdvisory(context.Background(), "ghsa-aaaa")
		if err != nil || alias.ID != "CVE-2026-0100" {
			t.Fatalf("alias lookup = %+v, %v", alias, err)
		}
	})

	t.Run("snapshot and returned advisory are immutable", func(t *testing.T) {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID:            "CVE-2026-0300",
			Summary:       "original",
			Severity:      models.SeverityHigh,
			Aliases:       []string{"GHSA-0300"},
			FixedVersions: []string{"1.2.3"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       "openssl",
				Ecosystem:  "Ubuntu:24.04",
				Introduced: "0",
				Fixed:      "1.2.4",
				Versions:   []string{"1.2.3"},
			}},
		}}}
		bundle.index()
		bundle.Advisories[0].ID = "CVE-MUTATED"
		bundle.Advisories[0].Summary = "mutated"
		bundle.Advisories[0].AffectedPackages[0].Name = "mutated-pkg"
		got, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0300")
		if err != nil || got.ID != "CVE-2026-0300" || got.Summary != "original" || got.AffectedPackages[0].Name != "openssl" {
			t.Fatalf("snapshot lookup = %+v, %v", got, err)
		}
		if _, err := bundle.GetAdvisory(context.Background(), "CVE-MUTATED"); err == nil {
			t.Fatal("mutated source advisory became visible")
		}
		got.Summary = "hacked"
		got.Aliases[0] = "hacked"
		got.FixedVersions[0] = "hacked"
		got.AffectedPackages[0].Name = "hacked"
		got.AffectedPackages[0].Versions[0] = "hacked"
		again, err := bundle.GetAdvisory(context.Background(), "CVE-2026-0300")
		if err != nil || again.Summary != "original" || again.Aliases[0] != "GHSA-0300" ||
			again.FixedVersions[0] != "1.2.3" || again.AffectedPackages[0].Name != "openssl" ||
			again.AffectedPackages[0].Versions[0] != "1.2.3" {
			t.Fatalf("returned advisory was mutable: %+v, %v", again, err)
		}
	})

	t.Run("match cache parity and generation invalidation", func(t *testing.T) {
		bundle1 := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{
				ID: "CVE-2026-0400", Summary: "openssl vuln", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
			},
			{
				ID: "CVE-2026-0401", Summary: "curl vuln", Severity: models.SeverityMedium,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "8.6.0"}},
			},
		}}
		bundle1.index()
		pkgs := []models.PackageInfo{
			{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "curl", Version: "8.5.0", Ecosystem: "Debian:12"},
			{Name: "bash", Version: "5.2", Ecosystem: "Ubuntu:24.04"},
		}
		want, err := bundle1.QueryBatch(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("uncached QueryBatch: %v", err)
		}
		cache := NewOfflineBundleMatchCache()
		ctx := WithOfflineBundleMatchCache(context.Background(), cache)
		got, err := bundle1.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("cached QueryBatch: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cached output = %+v, want %+v", got, want)
		}
		list := got[pkgKey(pkgs[0])]
		if len(list) != 1 {
			t.Fatalf("openssl vulns = %+v", list)
		}
		list[0].ID = "MUTATED"
		again, err := bundle1.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("second cached QueryBatch: %v", err)
		}
		if again[pkgKey(pkgs[0])][0].ID != "CVE-2026-0400" {
			t.Fatalf("cached vuln was mutated: %+v", again[pkgKey(pkgs[0])])
		}

		bundle2 := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-0499", Summary: "replacement", Severity: models.SeverityCritical,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
		}}}
		bundle2.index()
		got2, err := bundle2.queryBatchWithCache(ctx, pkgs, cache, 2)
		if err != nil {
			t.Fatalf("next generation QueryBatch: %v", err)
		}
		openssl := got2[pkgKey(pkgs[0])]
		if len(openssl) != 1 || openssl[0].ID != "CVE-2026-0499" {
			t.Fatalf("generation 2 openssl vulns = %+v, want CVE-2026-0499", openssl)
		}
		if list := got2[pkgKey(pkgs[1])]; len(list) != 0 {
			t.Fatalf("generation 2 leaked stale curl match: %+v", list)
		}
		if list := got2[pkgKey(pkgs[2])]; len(list) != 0 {
			t.Fatalf("generation 2 unexpected bash match: %+v", list)
		}

		bundleOther := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-0555", Summary: "other bundle gen 1", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0.2"}},
		}}}
		bundleOther.index()
		gotOther, err := bundleOther.queryBatchWithCache(ctx, pkgs, cache, 1)
		if err != nil {
			t.Fatalf("other bundle gen 1 QueryBatch: %v", err)
		}
		if list := gotOther[pkgKey(pkgs[0])]; len(list) != 1 || list[0].ID != "CVE-2026-0555" {
			t.Fatalf("other bundle at gen 1 collided with first bundle: %+v", list)
		}
	})
}

func TestOSVGetAdvisoryPreservesRawDetailExpiryAndCanceledQuerySkipsNetwork(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, srv.Client())
	origExp := time.Now().Add(2 * time.Minute)
	client.mu.Lock()
	client.rawDetails.put("CVE-2026-9999", osvVuln{ID: "CVE-2026-9999", Summary: "cached detail"}, origExp, client.cacheLimit())
	client.mu.Unlock()

	adv, err := client.GetAdvisory(context.Background(), "CVE-2026-9999")
	if err != nil || adv == nil || adv.Summary != "cached detail" {
		t.Fatalf("GetAdvisory = %+v, %v", adv, err)
	}
	client.mu.Lock()
	_, advExp, ok := client.advisoryCache.getWithExpiry("CVE-2026-9999", time.Now())
	client.mu.Unlock()
	if !ok || !advExp.Equal(origExp) {
		t.Fatalf("advisoryCache expiry = %v (ok=%v), want %v", advExp, ok, origExp)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.QueryBatch(canceledCtx, []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled QueryBatch err = %v, want context.Canceled", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for cached detail and canceled QueryBatch, got %d", hits.Load())
	}

	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "CVE-2026-9998"}}}}})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer batchSrv.Close()
	batchClient := NewOSVClient(batchSrv.URL, batchSrv.Client())
	detailExp := time.Now().Add(90 * time.Second)
	batchClient.mu.Lock()
	batchClient.rawDetails.put("CVE-2026-9998", osvVuln{
		ID: "CVE-2026-9998",
		Affected: []osvAffected{{
			Package:  osvAffectedPackage{Name: "openssl", Ecosystem: "Ubuntu:24.04"},
			Versions: []string{"1.0.0"},
		}},
	}, detailExp, batchClient.cacheLimit())
	batchClient.mu.Unlock()
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"}
	if _, err := batchClient.QueryBatch(context.Background(), []models.PackageInfo{pkg}); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	batchClient.mu.Lock()
	_, pkgExp, ok := batchClient.cache.getWithExpiry(osvCacheKey("Ubuntu:24.04", pkg), time.Now())
	batchClient.mu.Unlock()
	if !ok || !pkgExp.Equal(detailExp) {
		t.Fatalf("package cache expiry = %v (ok=%v), want %v", pkgExp, ok, detailExp)
	}
}

func TestOSVBatchCoalescingSkippedForeignChunkRetriesIndependently(t *testing.T) {
	t.Parallel()
	// Ensure >= osvBatchWorkers+1 chunks so an early chunk failure leaves the final chunk unscheduled.
	const totalPkgs = (osvBatchWorkers + 1) * osvBatchSize
	pkgsA := make([]models.PackageInfo, totalPkgs)
	for i := 0; i < totalPkgs; i++ {
		pkgsA[i] = models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%04d", i),
			Version:   "1.0.0",
			Ecosystem: "Go",
		}
	}
	targetPkg := pkgsA[totalPkgs-1]

	started := make(chan struct{}, osvBatchWorkers+2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }

	var targetCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hasTarget := false
		for _, q := range req.Queries {
			if q.Package.Name == targetPkg.Name {
				hasTarget = true
				break
			}
		}
		if hasTarget {
			targetCalls.Add(1)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == targetPkg.Name {
					results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID:       "CVE-2026-TARGET",
						Summary:  "target vulnerability",
						Severity: []osvSeverityScore{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			return
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		http.Error(w, "chunk failure", http.StatusInternalServerError)
	}))
	defer srv.Close()
	defer releaseAll()

	client := NewOSVClient(srv.URL, srv.Client())
	resA := make(chan osvBatchCallResult, 1)
	resB := make(chan osvBatchCallResult, 1)
	go func() {
		v, err := client.QueryBatch(context.Background(), pkgsA)
		resA <- osvBatchCallResult{vulns: v, err: err}
	}()
	// Wait until all initial workers are occupied on chunks 0..osvBatchWorkers-1 so chunk 4 stays queued.
	for i := 0; i < osvBatchWorkers; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d/%d batch workers started", i, osvBatchWorkers)
		}
	}
	go func() {
		v, err := client.QueryBatch(context.Background(), []models.PackageInfo{targetPkg})
		resB <- osvBatchCallResult{vulns: v, err: err}
	}()
	waitForOSVBatchFlightWaiters(t, client, osvCacheKey("Go", targetPkg), 2)
	releaseAll()

	gotA := awaitOSVBatchResult(t, resA)
	if gotA.err == nil {
		t.Fatal("caller A unexpectedly succeeded after chunk failure")
	}
	gotB := awaitOSVBatchResult(t, resB)
	if gotB.err != nil {
		t.Fatalf("caller B inherited unrelated foreign chunk error: %v", gotB.err)
	}
	if list := gotB.vulns[pkgKey(targetPkg)]; len(list) != 1 || list[0].ID != "CVE-2026-TARGET" {
		t.Fatalf("caller B vulns = %+v, want CVE-2026-TARGET", list)
	}
	if targetCalls.Load() != 1 {
		t.Fatalf("target package OSV batch calls = %d, want 1", targetCalls.Load())
	}
}

func TestOfflineBundleMatchCacheBoundsAndReloadEviction(t *testing.T) {
	t.Parallel()
	mkBundle := func(advCount int) *OfflineBundle {
		advs := make([]models.TriageAdvisory, advCount)
		for i := 0; i < advCount; i++ {
			advs[i] = models.TriageAdvisory{
				ID:       fmt.Sprintf("CVE-2026-%04d", i),
				Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:       "shared-pkg",
					Ecosystem:  "Ubuntu",
					Introduced: "0",
					Fixed:      "9.0.0",
				}},
			}
		}
		b := &OfflineBundle{Advisories: advs}
		b.index()
		return b
	}

	b1 := mkBundle(2)
	cache := &OfflineBundleMatchCache{maxEntries: 3, maxVulns: 4}
	pkgs := []models.PackageInfo{
		{Name: "zero-1", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-2", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-3", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "zero-4", Version: "1.0", Ecosystem: "Ubuntu"},
	}
	if _, err := b1.queryBatchWithCache(context.Background(), pkgs, cache, 1); err != nil {
		t.Fatalf("queryBatchWithCache zero-match cap: %v", err)
	}
	cache.mu.Lock()
	gotEntries, gotVulns := len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries != 3 || gotVulns != 0 {
		t.Fatalf("after 4 zero-match entries: len=%d storedVulns=%d, want 3/0", gotEntries, gotVulns)
	}

	// Each shared-pkg version matches 2 vulns; 3 distinct versions would total 6 > maxVulns(4), so oldest evicts to <= 4.
	vulnPkgs := []models.PackageInfo{
		{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"},
		{Name: "shared-pkg", Version: "2.0", Ecosystem: "Ubuntu"},
		{Name: "shared-pkg", Version: "3.0", Ecosystem: "Ubuntu"},
	}
	res, err := b1.queryBatchWithCache(context.Background(), vulnPkgs, cache, 1)
	if err != nil {
		t.Fatalf("queryBatchWithCache vuln cap: %v", err)
	}
	for _, p := range vulnPkgs {
		if len(res[pkgKey(p)]) != 2 {
			t.Fatalf("matched %s = %d, want 2", p.Version, len(res[pkgKey(p)]))
		}
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries > 3 || gotVulns > 4 || gotVulns != gotEntries*2 {
		t.Fatalf("after vuln-weight cap: len=%d storedVulns=%d, want len<=3 storedVulns<=4 exact accounting", gotEntries, gotVulns)
	}

	// Oversized single match (> maxVulns) on a new generation evicts stale entries without caching itself.
	bBig := mkBundle(5)
	bigRes, err := bBig.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 2)
	if err != nil {
		t.Fatalf("queryBatchWithCache oversized: %v", err)
	}
	if len(bigRes[pkgKey(models.PackageInfo{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"})]) != 5 {
		t.Fatalf("oversized result len = %d, want 5", len(bigRes[pkgKey(models.PackageInfo{Name: "shared-pkg", Version: "1.0", Ecosystem: "Ubuntu"})]))
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	cache.mu.Unlock()
	if gotEntries != 0 || gotVulns != 0 {
		t.Fatalf("after oversized new-generation entry: len=%d storedVulns=%d, want 0/0", gotEntries, gotVulns)
	}

	// Bundle generation advance clears stale entries, and a late stale-generation write must not wipe it.
	if _, err := b1.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "zero-1", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 3); err != nil {
		t.Fatalf("queryBatchWithCache gen reload: %v", err)
	}
	if _, err := b1.queryBatchWithCache(context.Background(), []models.PackageInfo{{Name: "zero-2", Version: "1.0", Ecosystem: "Ubuntu"}}, cache, 1); err != nil {
		t.Fatalf("queryBatchWithCache stale gen: %v", err)
	}
	cache.mu.Lock()
	gotEntries, gotVulns = len(cache.entries.entries), cache.storedVulns
	activeGen := cache.activeBundleGen
	cache.mu.Unlock()
	if gotEntries != 1 || gotVulns != 0 || activeGen != 3 || cache.Len() != 1 {
		t.Fatalf("after stale generation write: len=%d storedVulns=%d activeGen=%d, want 1/0/3", gotEntries, gotVulns, activeGen)
	}
}

func TestOSVClientCanEvaluateQueriesAndEligibility(t *testing.T) {
	t.Parallel()
	var nilClient *OSVClient
	if nilClient.CanEvaluateQueries() {
		t.Fatal("nil client reported query capability")
	}
	online := NewOSVClient("http://example.invalid", nil)
	if !online.CanEvaluateQueries() {
		t.Fatal("online client cannot evaluate queries")
	}
	airgapNoBundle := NewOSVClient("http://example.invalid", nil)
	airgapNoBundle.SetOfflineBundle(nil, true)
	if airgapNoBundle.CanEvaluateQueries() {
		t.Fatal("airgap client without bundle reported query capability")
	}
	bundle := &OfflineBundle{}
	airgapBundle := NewOSVClient("http://example.invalid", nil)
	airgapBundle.SetOfflineBundle(bundle, true)
	if !airgapBundle.CanEvaluateQueries() {
		t.Fatal("valid airgap bundle cannot evaluate queries")
	}
	airgapBundle.SetOfflineBundleValidator(func() bool { return false })
	if airgapBundle.CanEvaluateQueries() {
		t.Fatal("expired airgap bundle reported query capability")
	}
	online.SetOfflineBundle(nil, false)
	if !online.CanEvaluateQueries() {
		t.Fatal("online client with nil bundle cannot evaluate queries")
	}

	for _, tc := range []struct {
		name string
		pkg  models.PackageInfo
		want bool
	}{
		{"normal", models.PackageInfo{Name: "openssl", Version: "3.0.0", Ecosystem: "Debian:12"}, true},
		{"empty name", models.PackageInfo{Name: "  ", Version: "1.0"}, false},
		{"third party deb", models.PackageInfo{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "NodeSource"}, false},
		{"linux meta source", models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-meta"}, false},
		{"linux meta variant", models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1015.16", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := osvQueryEligible(tc.pkg); got != tc.want {
				t.Fatalf("osvQueryEligible(%+v) = %t, want %t", tc.pkg, got, tc.want)
			}
		})
	}
}

func TestMergeVulnerabilitiesDuplicateMergesAliasesAndFixes(t *testing.T) {
	t.Parallel()
	merged := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-1", Severity: models.SeverityMedium, Aliases: []string{"ALIAS-B", "CVE-2024-1"}, Fixed: "1.2.3"}},
		[]Vulnerability{{ID: "CVE-2024-1", Summary: "summary", Severity: models.SeverityHigh, Aliases: []string{"ALIAS-A", "CVE-2024-1"}, Fixed: "1.2.10"}},
	)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want one vulnerability", merged)
	}
	vuln := merged[0]
	if vuln.Summary != "summary" || vuln.Severity != models.SeverityHigh || vuln.Fixed != "1.2.10" || vuln.FixUnknown {
		t.Fatalf("merged vuln = %+v", vuln)
	}
	if !reflect.DeepEqual(vuln.Aliases, []string{"ALIAS-A", "ALIAS-B", "CVE-2024-1"}) {
		t.Fatalf("merged aliases = %v", vuln.Aliases)
	}

	preserveSummary := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-2", Summary: "first", Fixed: "2.0"}},
		[]Vulnerability{{ID: "CVE-2024-2", Summary: "second", Fixed: "1.0"}},
	)
	if len(preserveSummary) != 1 || preserveSummary[0].Summary != "first" || preserveSummary[0].Fixed != "2.0" {
		t.Fatalf("preserve summary/higher fixed = %+v", preserveSummary)
	}

	irreconcilable := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-3", Fixed: "1.0"}},
		[]Vulnerability{{ID: "CVE-2024-3", Fixed: "bad version"}},
	)
	if len(irreconcilable) != 1 || irreconcilable[0].Fixed != "" || !irreconcilable[0].FixUnknown {
		t.Fatalf("irreconcilable fixed = %+v, want unknown", irreconcilable)
	}

	stickyUnknown := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-4", FixUnknown: true}},
		[]Vulnerability{{ID: "CVE-2024-4", Fixed: "3.0"}},
	)
	if len(stickyUnknown) != 1 || stickyUnknown[0].Fixed != "" || !stickyUnknown[0].FixUnknown {
		t.Fatalf("sticky unknown merge = %+v", stickyUnknown)
	}
	stickyUnknownReverse := mergeVulnerabilitiesForEcosystem("debian",
		[]Vulnerability{{ID: "CVE-2024-4", Fixed: "3.0"}},
		[]Vulnerability{{ID: "CVE-2024-4", FixUnknown: true}},
	)
	if len(stickyUnknownReverse) != 1 || stickyUnknownReverse[0].Fixed != "" || !stickyUnknownReverse[0].FixUnknown {
		t.Fatalf("reverse sticky unknown merge = %+v", stickyUnknownReverse)
	}

	defaultMerged := mergeVulnerabilities(
		[]Vulnerability{{ID: "CVE-2024-5", Fixed: "1.0"}},
		[]Vulnerability{{ID: "CVE-2024-5", Fixed: "2.0"}},
	)
	if len(defaultMerged) != 1 || defaultMerged[0].Fixed != "2.0" {
		t.Fatalf("default merged fixed = %+v", defaultMerged)
	}
}

func TestMergeVulnerabilitiesThreeWayOrderIndependentStickyUnknown(t *testing.T) {
	t.Parallel()
	entries := []Vulnerability{
		{ID: "CVE-2024-10", Summary: "beta", Severity: models.SeverityMedium, Aliases: []string{"Z"}, Fixed: "1.2.3"},
		{ID: "CVE-2024-10", Summary: "alpha", Severity: models.SeverityHigh, Aliases: []string{"A"}, Fixed: "bad version"},
		{ID: "CVE-2024-10", Summary: "gamma", Severity: models.SeverityCritical, Aliases: []string{"M"}, Fixed: "1.2.10"},
	}
	permutations := [][]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	for _, perm := range permutations {
		merged := mergeVulnerabilitiesForEcosystem("debian", nil, []Vulnerability{
			entries[perm[0]], entries[perm[1]], entries[perm[2]],
		})
		if len(merged) != 1 || !merged[0].FixUnknown || merged[0].Fixed != "" {
			t.Fatalf("permutation %v merged = %+v, want sticky unknown fix", perm, merged)
		}
		got := merged[0]
		if got.Summary != "alpha" || got.Severity != models.SeverityCritical ||
			!reflect.DeepEqual(got.Aliases, []string{"A", "M", "Z"}) {
			t.Fatalf("permutation %v non-deterministic merge = %+v", perm, got)
		}
	}
}

func TestOfflineBundleDuplicateAdvisoryIDsMergeOrderIndependent(t *testing.T) {
	t.Parallel()
	advisories := []models.TriageAdvisory{
		{
			ID: "CVE-2026-9001", Summary: "second", Severity: models.SeverityHigh, Aliases: []string{"ALIAS-A"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.5",
			}},
		},
		{
			ID: "CVE-2026-9001", Summary: "first", Severity: models.SeverityMedium, Aliases: []string{"ALIAS-B"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0",
			}},
		},
	}
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{advisories[order[0]], advisories[order[1]]}}
		bundle.index()
		vulns, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("order %v QueryBatch: %v", order, err)
		}
		got := vulns[pkgKey(pkg)]
		if len(got) != 1 {
			t.Fatalf("order %v vulns = %+v, want one merged vulnerability", order, got)
		}
		if got[0].ID != "CVE-2026-9001" || got[0].Summary != "first" || got[0].Severity != models.SeverityHigh ||
			got[0].Fixed != "2.0" || got[0].FixUnknown {
			t.Fatalf("order %v merged vuln = %+v", order, got[0])
		}
		if !reflect.DeepEqual(got[0].Aliases, []string{"ALIAS-A", "ALIAS-B"}) {
			t.Fatalf("order %v aliases = %v, want merged aliases", order, got[0].Aliases)
		}
	}
}

func TestAnalyzeAdvisoryFixesAndRebootRemediation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_kernel", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	key := "linux-image-6.1.0-27-amd64@6.1.119-1"
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	t.Run("duplicate advisory keeps higher fix and blocks reboot-only", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
				{ID: "CVE-2024-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.121-1"},
			},
		}}
		res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		fixes, ok := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
		if !ok || len(fixes) != 2 {
			t.Fatalf("advisory_fixes = %#v, want DSA and CVE", cve.Evidence["advisory_fixes"])
		}
		fixByID := map[string]string{}
		for _, fix := range fixes {
			fixByID[fix.AdvisoryID] = fix.RequiredFixedVersion
		}
		if fixByID["DSA-1"] != "6.1.120-1" || fixByID["CVE-2024-1"] != "6.1.121-1" {
			t.Fatalf("reconciled fixes = %v, want higher CVE fix", fixByID)
		}
		if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
			t.Fatalf("newer kernel fix recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
		}
	})

	t.Run("all vulnerabilities satisfied recommends reboot-only", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
				{ID: "DSA-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-2"}, Fixed: "6.1.120-1"},
			},
		}}
		res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		if !strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd != "sudo reboot" {
			t.Fatalf("satisfied fixes remediation = %q / %q, want reboot-only", cve.Remediation, cve.RemediationCmd)
		}
	})

	t.Run("unknown or missing fix prevents reboot-only and advisory fixes", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			extra Vulnerability
		}{
			{"fix unknown", Vulnerability{ID: "DSA-3", Severity: models.SeverityHigh, FixUnknown: true}},
			{"fix empty", Vulnerability{ID: "DSA-4", Severity: models.SeverityHigh}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := &recordingOSV{vulns: map[string][]Vulnerability{
					key: {
						{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1"}, Fixed: "6.1.120-1"},
						tc.extra,
					},
				}}
				res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
				cve := mustRule(t, res.Findings, RuleCVEPackage)
				if _, ok := cve.Evidence["advisory_fixes"]; ok {
					t.Fatalf("incomplete advisory_fixes emitted = %#v", cve.Evidence["advisory_fixes"])
				}
				if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
					t.Fatalf("unknown fix recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
				}
			})
		}
	})

	t.Run("irreconcilable advisory fixes mark fix status unknown", func(t *testing.T) {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{
			key: {
				{ID: "DSA-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-5"}, Fixed: "6.1.120-1"},
				{ID: "CVE-2024-5", Severity: models.SeverityHigh, Fixed: "bad version!"},
			},
		}}
		res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		if _, ok := cve.Evidence["advisory_fixes"]; ok {
			t.Fatalf("irreconcilable advisory_fixes emitted = %#v", cve.Evidence["advisory_fixes"])
		}
		if cve.Evidence["fix_status"] != "unknown" {
			t.Fatalf("fix_status = %v, want unknown", cve.Evidence["fix_status"])
		}
		if strings.Contains(strings.ToLower(cve.Remediation), "already installed") || cve.RemediationCmd == "sudo reboot" {
			t.Fatalf("irreconcilable fixes recommended reboot-only: %q / %q", cve.Remediation, cve.RemediationCmd)
		}
	})
}

func TestAnalyzeProductionOSVClientKernelQueryCoverage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	key := "linux-image-6.1.0-27-amd64@6.1.119-1"
	prevFP := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	prev := models.Finding{
		Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2024-0001"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1",
			"kernel_package": true, "running": true,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	t.Run("linux-meta filtered", func(t *testing.T) {
		var queried []string
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			mu.Lock()
			for _, q := range payload.Queries {
				queried = append(queried, q.Package.Name+"@"+q.Version+"|"+q.Package.Ecosystem)
			}
			mu.Unlock()
			results := make([]osvBatchResult, len(payload.Queries))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		}))
		defer server.Close()

		packages := []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux-meta"},
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
			{Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"},
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
		snap := models.Snapshot{ID: "snap_meta", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
		client := NewOSVClient(server.URL, server.Client())
		res := New(client).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		if res.OSVFailed || !res.OSVEvaluated || res.KernelQuerySucceeded {
			t.Fatalf("flags = failed:%t evaluated:%t kernel:%t, want failed:false evaluated:true kernel:false", res.OSVFailed, res.OSVEvaluated, res.KernelQuerySucceeded)
		}
		mu.Lock()
		for _, query := range queried {
			if strings.HasPrefix(query, key+"|") {
				t.Errorf("linux-meta source kernel package was queried: %v", queried)
			}
		}
		mu.Unlock()

		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, KernelQuerySucceeded: res.KernelQuerySucceeded,
		})
		carried := mustRule(t, res.Findings, RuleCVEPackage)
		if carried.Fingerprint != prevFP || carried.Evidence["evidence_snapshot_id"] != "snap_prev" || carried.Evidence["evidence_carried_forward"] != true {
			t.Fatalf("kernel CVE not carried forward = %+v", carried)
		}
	})

	t.Run("unconfigured airgap", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			http.Error(w, "unexpected network query", http.StatusInternalServerError)
		}))
		defer server.Close()

		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
		snap := models.Snapshot{ID: "snap_airgap", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
		client := NewOSVClient(server.URL, server.Client())
		client.SetOfflineBundle(nil, true)
		if client.CanEvaluateQueries() {
			t.Fatal("unconfigured airgap client reported query capability")
		}
		res := New(client).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		if res.OSVFailed || res.OSVEvaluated || res.KernelQuerySucceeded {
			t.Fatalf("flags = failed:%t evaluated:%t kernel:%t, want all false", res.OSVFailed, res.OSVEvaluated, res.KernelQuerySucceeded)
		}
		if calls.Load() != 0 {
			t.Fatalf("unconfigured airgap made %d network calls", calls.Load())
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, KernelQuerySucceeded: res.KernelQuerySucceeded,
		})
		carried := mustRule(t, res.Findings, RuleCVEPackage)
		if carried.Fingerprint != prevFP || carried.Evidence["evidence_snapshot_id"] != "snap_prev" || carried.Evidence["evidence_carried_forward"] != true {
			t.Fatalf("airgap kernel CVE not carried forward = %+v", carried)
		}
	})
}

func TestAnalyzeNonRunningKernelCVEOnlyTagsKernelPackage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-27-cloud-amd64", "6.1.119-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_cloud", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux-image-6.1.0-27-cloud-amd64@6.1.119-1": {{
			ID: "CVE-2024-7777", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-7777"}, Fixed: "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	cve := mustRule(t, res.Findings, RuleCVEPackage)
	if cve.Evidence["package"] != "linux-image-6.1.0-27-cloud-amd64" {
		t.Fatalf("cve package = %v", cve.Evidence["package"])
	}
	if cve.Evidence["kernel_package"] != true || cve.Evidence["running"] != false {
		t.Fatalf("non-running kernel evidence = %+v", cve.Evidence)
	}
	reboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, nil, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	reboot = mustRule(t, res.Findings, RuleKernelRebootRequired)
	assertSeverity(t, reboot, models.SeverityMedium)
}

func TestReconcileEquivalentFixedVersionsOrderIndependent(t *testing.T) {
	t.Parallel()
	leftFirst := mergeVulnerabilitiesForEcosystem("Debian:12",
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5"}},
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5-0"}},
	)
	rightFirst := mergeVulnerabilitiesForEcosystem("Debian:12",
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5-0"}},
		[]Vulnerability{{ID: "DSA-1", Severity: models.SeverityHigh, Fixed: "1.5"}},
	)
	if len(leftFirst) != 1 || len(rightFirst) != 1 {
		t.Fatalf("merged counts = %d/%d, want 1", len(leftFirst), len(rightFirst))
	}
	if leftFirst[0].Fixed != rightFirst[0].Fixed || leftFirst[0].Fixed != "1.5" {
		t.Fatalf("equivalent fixed versions order-dependent: left=%q right=%q", leftFirst[0].Fixed, rightFirst[0].Fixed)
	}

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_tie", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	a := Vulnerability{ID: "DSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, Fixed: "6.1.120"}
	b := Vulnerability{ID: "DSA-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001"}, Fixed: "6.1.120-0"}
	run := func(list []Vulnerability) []models.PackageFixRequirement {
		rec := &recordingOSV{vulns: map[string][]Vulnerability{"linux-image-6.1.0-27-amd64@6.1.119-1": list}}
		res := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		cve := mustRule(t, res.Findings, RuleCVEPackage)
		fixes, _ := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
		return fixes
	}
	ab := run([]Vulnerability{a, b})
	ba := run([]Vulnerability{b, a})
	if !reflect.DeepEqual(ab, ba) {
		t.Fatalf("advisory_fixes order-dependent:\nab=%+v\nba=%+v", ab, ba)
	}
	for _, fix := range ab {
		if fix.AdvisoryID == "CVE-2026-9001" && fix.RequiredFixedVersion != "6.1.120" {
			t.Fatalf("shared CVE alias tie-break = %q, want 6.1.120", fix.RequiredFixedVersion)
		}
	}
}

func TestOfflineBundleMatchPackageLinearAllocations(t *testing.T) {
	makeBundle := func(count int) *OfflineBundle {
		advisories := make([]models.TriageAdvisory, count)
		idx := make([]int, count)
		for i := 0; i < count; i++ {
			advisories[i] = models.TriageAdvisory{
				ID:       fmt.Sprintf("DSA-%04d", i),
				Severity: models.SeverityMedium,
				Aliases:  []string{fmt.Sprintf("CVE-2026-%04d", i)},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:       "openssl",
					Ecosystem:  "Debian:12",
					Introduced: "0",
					Fixed:      "3.0.99",
				}},
			}
			idx[i] = i
		}
		return &OfflineBundle{advisories: advisories, byPackage: map[string][]int{"openssl": idx}}
	}
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian:12"}
	b128 := makeBundle(128)
	b256 := makeBundle(256)
	alloc128 := testing.AllocsPerRun(5, func() {
		matched, _ := b128.matchPackage(pkg, nil)
		if len(matched) != 128 {
			t.Fatalf("matched = %d, want 128", len(matched))
		}
	})
	alloc256 := testing.AllocsPerRun(5, func() {
		matched, _ := b256.matchPackage(pkg, nil)
		if len(matched) != 256 {
			t.Fatalf("matched = %d, want 256", len(matched))
		}
	})
	if alloc128 <= 0 || alloc256/alloc128 > 2.4 {
		t.Fatalf("matchPackage alloc scaling non-linear: 128=%.0f 256=%.0f ratio=%.2f", alloc128, alloc256, alloc256/alloc128)
	}
}

func TestAnalyzeWithReportUnconsumedPaginationPreventsKernelCompletion(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	runCase := func(t *testing.T, nextPageToken string) AnalysisResult {
		t.Helper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode querybatch: %v", err)
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				results := make([]osvBatchResult, len(req.Queries))
				for i := range req.Queries {
					results[i] = osvBatchResult{
						Vulns:         []osvVuln{{ID: "OSV-2026-PAG-1"}},
						NextPageToken: nextPageToken,
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			case "/v1/vulns/OSV-2026-PAG-1":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               "OSV-2026-PAG-1",
					Summary:          "paginated kernel vuln",
					Aliases:          []string{"CVE-2026-9999"},
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		an := New(client)
		host := models.Host{ID: "h-pag", Hostname: "kernel-pag", OS: "linux", Distro: "Debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64"}
		obs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
			Host: models.HostMetadata{
				Hostname: "kernel-pag", OS: "linux", Distro: "Debian", DistroVersion: "12",
				Kernel: "6.1.0-27-amd64", KernelVersion: "6.1.0-27-amd64",
				KernelBuild: "6.1.119-1", Arch: "amd64",
				KernelObservation: obs,
				KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
			},
			Packages: []models.PackageInfo{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "debian", Manager: "dpkg", Source: "linux"},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.123-1", Arch: "amd64", Ecosystem: "debian", Manager: "dpkg", Source: "linux"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentObservationSchemaVersion, StartedAt: now, CollectedAt: now, Observation: obs},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentObservationSchemaVersion, StartedAt: now, CollectedAt: now, Observation: obs},
			},
		}
		snap := models.Snapshot{ID: "snap-pag", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: facts}
		return an.AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, host, snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil, AnalyzeOptions{})
	}

	complete := runCase(t, "")
	if !complete.OSVEvaluated || !complete.KernelQuerySucceeded {
		t.Fatalf("complete control = (OSVEvaluated=%v, KernelQuerySucceeded=%v), want (true, true)", complete.OSVEvaluated, complete.KernelQuerySucceeded)
	}
	paginated := runCase(t, "page-2-token")
	if paginated.OSVEvaluated {
		t.Fatal("OSVEvaluated = true despite unconsumed OSV pagination, want false")
	}
	if paginated.KernelQuerySucceeded {
		t.Fatal("KernelQuerySucceeded = true despite unconsumed OSV pagination, want false")
	}
}

func TestOSVQueryBatchReportEcosystemAwareMerge(t *testing.T) {
	t.Parallel()
	// Prove Debian fallback comparator disagrees with Alpine and SemVer on these version pairs.
	if cmp, err := pkgversion.CompareEcosystem("debian", "1.0_alpha1", "1.0"); err != nil || cmp <= 0 {
		t.Fatalf("expected debian comparator 1.0_alpha1 > 1.0, got (%d, %v)", cmp, err)
	}
	if cmp, err := pkgversion.CompareEcosystem("alpine", "1.0_alpha1", "1.0"); err != nil || cmp >= 0 {
		t.Fatalf("expected alpine comparator 1.0_alpha1 < 1.0, got (%d, %v)", cmp, err)
	}
	if cmp, err := pkgversion.CompareEcosystem("debian", "1.0.0-alpha.1", "1.0.0"); err != nil || cmp <= 0 {
		t.Fatalf("expected debian comparator 1.0.0-alpha.1 > 1.0.0, got (%d, %v)", cmp, err)
	}
	if cmp, err := pkgversion.CompareEcosystem("npm", "1.0.0-alpha.1", "1.0.0"); err != nil || cmp >= 0 {
		t.Fatalf("expected npm comparator 1.0.0-alpha.1 < 1.0.0, got (%d, %v)", cmp, err)
	}

	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{
			{
				ID:       "ALP-DUP-1",
				Summary:  "alpine first",
				Severity: models.SeverityHigh,
				Aliases:  []string{"CVE-2026-1001"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "busybox", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "1.0_alpha1",
				}},
			},
			{
				ID:       "NPM-DUP-1",
				Summary:  "npm first",
				Severity: models.SeverityHigh,
				Aliases:  []string{"CVE-2026-2001"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "left-pad", Ecosystem: "npm", Introduced: "0", Fixed: "1.0.0-alpha.1",
				}},
			},
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "busybox" {
					results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "ALP-DUP-1"}}}
				} else {
					results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "NPM-DUP-1"}}}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/ALP-DUP-1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:               "ALP-DUP-1",
				Summary:          "alpine second",
				Aliases:          []string{"CVE-2026-1002"},
				DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Name: "busybox", Ecosystem: "Alpine:v3.20"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0"}}}},
				}},
			})
		case "/v1/vulns/NPM-DUP-1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID:               "NPM-DUP-1",
				Summary:          "npm second",
				Aliases:          []string{"CVE-2026-2002"},
				DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				Affected: []osvAffected{{
					Package: osvAffectedPackage{Name: "left-pad", Ecosystem: "npm"},
					Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	client.SetOfflineBundle(bundle, false)
	pkgs := []models.PackageInfo{
		{Name: "busybox", Version: "0.9", Ecosystem: "Alpine:v3.20", Arch: "x86_64"},
		{Name: "left-pad", Version: "0.9.0", Ecosystem: "npm"},
	}
	out, report, err := client.QueryBatchReport(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatchReport error: %v", err)
	}
	wantFixed := map[string]string{
		"busybox":  "1.0",
		"left-pad": "1.0.0",
	}
	for _, pkg := range pkgs {
		gotMap := out[pkgKey(pkg)]
		if len(gotMap) != 1 || gotMap[0].Fixed != wantFixed[pkg.Name] || gotMap[0].Severity != models.SeverityCritical {
			t.Fatalf("%s map merged vuln = %+v, want fixed %s and critical", pkg.Name, gotMap, wantFixed[pkg.Name])
		}
	}
	if len(report.PerPackage) != 2 {
		t.Fatalf("PerPackage count = %d, want 2: %+v", len(report.PerPackage), report.PerPackage)
	}
	for _, outcome := range report.PerPackage {
		if len(outcome.Vulns) != 1 {
			t.Fatalf("%s PerPackage vulns = %+v", outcome.Name, outcome.Vulns)
		}
		v := outcome.Vulns[0]
		if v.Fixed != wantFixed[outcome.Name] || v.Severity != models.SeverityCritical || len(v.Aliases) != 2 {
			t.Fatalf("%s PerPackage merged vuln = %+v, want fixed %s, critical, 2 aliases", outcome.Name, v, wantFixed[outcome.Name])
		}
	}
}

func TestAnalyzePackageKeyCollisionEcosystemIsolation(t *testing.T) {
	t.Parallel()
	bundle := &OfflineBundle{
		GeneratedAt: time.Now().UTC(),
		Advisories: []models.TriageAdvisory{
			{
				ID:       "USN-2026-CURL",
				Summary:  "ubuntu only advisory",
				Severity: models.SeverityHigh,
				Aliases:  []string{"CVE-2026-4444"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
				}},
			},
		},
	}
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)
	an := New(client)
	now := time.Now().UTC()
	host := models.Host{ID: "h-coll", Hostname: "coll-host", OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04"}
	snap := models.Snapshot{
		ID: "snap-coll", HostID: host.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Ecosystem: "Alpine:3.20"},
				{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	res := an.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	if res.OSVFailed {
		t.Fatal("OSVFailed = true on complete PerPackage collision, want false")
	}
	var cves []models.Finding
	for _, f := range res.Findings {
		if f.RuleID == RuleCVEPackage {
			cves = append(cves, f)
		}
	}
	if len(cves) != 1 {
		t.Fatalf("RuleCVEPackage findings = %d, want 1 (Ubuntu only): %+v", len(cves), cves)
	}
	if eco, _ := cves[0].Evidence["ecosystem"].(string); eco != "Ubuntu:24.04" {
		t.Fatalf("emitted ecosystem = %q, want Ubuntu:24.04", eco)
	}

	t.Run("exact ecosystem fingerprint beats prefix and toxic service stays distinct", func(t *testing.T) {
		multiBundle := &OfflineBundle{
			GeneratedAt: now,
			Advisories: []models.TriageAdvisory{
				{
					ID: "USN-24", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-2404"},
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
				},
				{
					ID: "USN-22", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-2204"},
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}},
				},
				{
					ID: "USN-KSRC", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-9990"},
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-src", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "9.0"}},
				},
				{
					ID: "ALP-KSRC", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9991"},
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-src", Ecosystem: "Alpine:3.20", Introduced: "0", Fixed: "9.0"}},
				},
				{
					ID: "ALP-KBIN", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-9992"},
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.8.0-1-generic", Ecosystem: "Alpine:3.20", Introduced: "0", Fixed: "9.0"}},
				},
			},
		}
		c := NewOSVClient("http://127.0.0.1:1", nil)
		c.SetOfflineBundle(multiBundle, true)
		a := New(c)
		h := models.Host{ID: "h-multi", Hostname: "multi-host", OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Kernel: "6.8.0-1-generic"}
		s := models.Snapshot{
			ID: "snap-multi", HostID: h.ID, CreatedAt: now, CollectedAt: now,
			Facts: models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
				Host: models.HostMetadata{
					OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Kernel: "6.8.0-1-generic", KernelVersion: "Linux version 6.8.0-1-generic", KernelBuild: "1", Arch: "amd64",
					KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
					KernelLivepatch:   &models.KernelLivepatchInfo{State: models.ObservationStateAbsent},
				},
				CollectorReports: map[string]models.CollectorReport{
					"host":      lane4aKernelTestReport(now, models.CapabilityKernelPosture),
					"packages":  lane4aKernelTestReport(now),
					"ports":     lane4aKernelTestReport(now),
					"processes": lane4aKernelTestReport(now),
				},
				Ports:     []models.ListeningSocket{{Port: 80, Protocol: "tcp", BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}},
				Processes: []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
				Firewall:  models.FirewallPosture{Active: false},
				Packages: []models.PackageInfo{
					{Name: "nginx", Version: "1.0", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"},
					{Name: "nginx", Version: "1.0", Ecosystem: "dpkg", Manager: "dpkg"},
					{Name: "linux-image-6.8.0-1-generic", Version: "6.8.0-1.1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-src"},
					{Name: "linux-image-6.8.0-2-generic", Version: "6.8.0-2.1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-src"},
					{Name: "linux-image-6.8.0-1-generic", Version: "6.8.0-1.1", Arch: "amd64", Ecosystem: "Alpine:3.20"},
					{Name: "linux-src", Version: "6.8.0-1.1", Ecosystem: "Alpine:3.20"},
				},
			},
		}
		got := a.Analyze(context.Background(), models.DefaultWorkspaceID, h, s, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		nginxFPs := make(map[string]struct{})
		toxicFPs := make(map[string]string)
		ubuntuKernelCVEs := 0
		sawReboot := false
		for _, f := range got.Findings {
			if f.RuleID == RuleCVEPackage && f.Service == "nginx" {
				nginxFPs[f.Fingerprint] = struct{}{}
			}
			if f.RuleID == RuleCVEPackage && f.Service == "linux-image-6.8.0-1-generic" {
				eco, _ := f.Evidence["ecosystem"].(string)
				if strings.EqualFold(eco, "Ubuntu:24.04") {
					ubuntuKernelCVEs++
					if slices.Contains(f.CVEIDs, "CVE-2026-9991") || slices.Contains(f.CVEIDs, "CVE-2026-9992") {
						t.Fatalf("unrelated Alpine advisory reassigned to Ubuntu running kernel: %+v", f)
					}
					if !slices.Contains(f.CVEIDs, "CVE-2026-9990") {
						t.Fatalf("Ubuntu kernel source alias advisory missing (vacuous fixture): %+v", f)
					}
				}
			}
			if f.RuleID == RuleKernelRebootRequired {
				sawReboot = true
				if f.Severity != models.SeverityMedium {
					t.Fatalf("Alpine critical binary collision falsely elevated reboot severity to %q, want medium", f.Severity)
				}
			}
			if f.RuleID == RuleToxicPublicService && f.Service == "nginx" {
				eco, _ := f.Evidence["ecosystem"].(string)
				toxicFPs[f.Fingerprint] = eco
			}
		}
		if !sawReboot {
			t.Fatal("expected kernel-reboot-required finding")
		}
		if ubuntuKernelCVEs != 1 {
			t.Fatalf("Ubuntu running-kernel CVE findings = %d, want 1", ubuntuKernelCVEs)
		}
		if len(nginxFPs) != 2 {
			t.Fatalf("nginx CVE fingerprints = %d, want 2 distinct fingerprints (Ubuntu:22.04 vs dpkg->Ubuntu:24.04)", len(nginxFPs))
		}
		if len(toxicFPs) != 1 {
			t.Fatalf("nginx toxic fingerprints = %+v, want 1 deduplicated fingerprint per (service, port)", toxicFPs)
		}
		var wantToxicFP string
		for fp, eco := range toxicFPs {
			if eco == "" {
				t.Fatalf("toxic finding %s missing ecosystem evidence", fp)
			}
			wantToxicFP = fp
		}

		// Adding/removing sibling ecosystems or partial advisories must keep the RuleToxicPublicService fingerprint 100% stable.
		singleAdvBundle := &OfflineBundle{
			GeneratedAt: now,
			Advisories:  multiBundle.Advisories[:1],
		}
		c.SetOfflineBundle(singleAdvBundle, true)
		gotSingle := a.Analyze(context.Background(), models.DefaultWorkspaceID, h, s, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		singleCount := 0
		for _, f := range gotSingle.Findings {
			if f.RuleID == RuleToxicPublicService && f.Service == "nginx" {
				singleCount++
				if f.Fingerprint != wantToxicFP {
					t.Fatalf("partial advisory toxic fingerprint = %q, want %q", f.Fingerprint, wantToxicFP)
				}
			}
		}
		if singleCount != 1 {
			t.Fatalf("partial advisory toxic finding count = %d, want 1", singleCount)
		}
		nonCollSnap := s
		nonCollSnap.Facts.Packages = []models.PackageInfo{
			{Name: "nginx", Version: "1.0", Ecosystem: "dpkg", Manager: "dpkg"},
		}
		gotOrdinary := a.Analyze(context.Background(), models.DefaultWorkspaceID, h, nonCollSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		ordinaryCount := 0
		for _, f := range gotOrdinary.Findings {
			if f.RuleID == RuleToxicPublicService && f.Service == "nginx" {
				ordinaryCount++
				if f.Fingerprint != wantToxicFP {
					t.Fatalf("single-ecosystem toxic fingerprint = %q, want %q (sibling removal must not churn fingerprint)", f.Fingerprint, wantToxicFP)
				}
			}
		}
		if ordinaryCount != 1 {
			t.Fatalf("single-ecosystem toxic finding count = %d, want 1", ordinaryCount)
		}
	})
}

func TestOSVBatchReportDetailFetchBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		count, limit int
		primed       []int
	}{
		{name: "cold default", count: 1050},
		{name: "cached before and after limit", count: 9, limit: 5, primed: []int{0, 3, 7, 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := models.PackageInfo{Name: "budget", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
			minimal := make([]osvVuln, tc.count)
			for i := range minimal {
				minimal[i].ID = fmt.Sprintf("OSV-BUDGET-%04d", i)
			}
			var batches, details atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					http.Error(w, "expected HTTP/2", http.StatusHTTPVersionNotSupported)
					return
				}
				if r.URL.Path == "/v1/querybatch" {
					batches.Add(1)
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: minimal}}})
					return
				}
				details.Add(1)
				id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				_ = json.NewEncoder(w).Encode(priorityTestCompleteOSVVuln(id, pkg.Name))
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			client := NewOSVClient(server.URL, nil)
			client.httpClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			client.detailLimit = tc.limit
			for _, i := range tc.primed {
				if _, err := client.GetAdvisory(t.Context(), minimal[i].ID); err != nil {
					t.Fatalf("prime detail %d: %v", i, err)
				}
			}
			details.Store(0)
			for _, phase := range []string{"first query", "package cache hit"} {
				out, report, err := client.QueryBatchReport(t.Context(), []models.PackageInfo{pkg})
				got := out[pkgKey(pkg)]
				if err != nil || report.DetailCapTruncated || report.Incomplete() || report.DetailsTruncated || len(got) != tc.count {
					t.Fatalf("%s: count=%d cap=%v incomplete=%v truncated=%v err=%v", phase, len(got), report.DetailCapTruncated, report.Incomplete(), report.DetailsTruncated, err)
				}
				for i, v := range got {
					if v.ID != minimal[i].ID || v.Summary != "summary "+v.ID || v.Fixed != "2.0" || v.FixUnknown {
						t.Fatalf("%s: detail %d = %+v", phase, i, v)
					}
				}
				if batches.Load() != 1 || int(details.Load()) != tc.count-len(tc.primed) {
					t.Fatalf("%s: batches=%d details=%d, want 1 and %d", phase, batches.Load(), details.Load(), tc.count-len(tc.primed))
				}
			}
		})
	}
}

func TestOSVBatchReportDetailCapVsFixUnknown(t *testing.T) {
	t.Parallel()
	const limit = 10
	minimal := make([]osvVuln, 15)
	for i := range minimal {
		minimal[i].ID = fmt.Sprintf("OSV-CAP-%03d", i)
	}
	var batches, details atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			batches.Add(1)
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			priorityTestWriteOSVBatch(t, w, req, func(q osvQuerySpec) osvBatchResult {
				if q.Package.Name == "capped-pkg" {
					return osvBatchResult{Vulns: minimal}
				}
				return osvBatchResult{Vulns: []osvVuln{{ID: "OSV-FIX-UNKNOWN", Summary: "known advisory without affected ranges"}}}
			})
			return
		}
		details.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		_ = json.NewEncoder(w).Encode(priorityTestCompleteOSVVuln(id, "capped-pkg"))
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	client.detailLimit = limit
	fixUnknownPkg := []models.PackageInfo{{Name: "ordinary-pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
	for range 2 {
		_, rep, err := client.QueryBatchReport(t.Context(), fixUnknownPkg)
		if err != nil || !rep.DetailsTruncated || rep.DetailCapTruncated || rep.Incomplete() || batches.Load() != 1 {
			t.Fatalf("ordinary FixUnknown report = %+v, err=%v batches=%d", rep, err, batches.Load())
		}
	}

	batches.Store(0)
	pkg := models.PackageInfo{Name: "capped-pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	key := osvCacheKey(osvEcosystem(pkg), pkg)
	out, rep, err := client.QueryBatchReport(t.Context(), []models.PackageInfo{pkg})
	if err != nil || !rep.DetailsTruncated || !rep.DetailCapTruncated || !rep.Incomplete() || rep.DetailFetchFailed {
		t.Fatalf("capped report = %+v, err=%v", rep, err)
	}
	client.mu.RLock()
	cached := client.cache.entries[key] != nil
	rawCount := len(client.rawDetails.entries)
	historyCount := len(client.pkgVulnIDSet[key])
	client.mu.RUnlock()
	if cached || rawCount != limit || historyCount != limit || details.Load() != limit || batches.Load() != 1 {
		t.Fatalf("first pass cached=%v raw=%d history=%d details=%d batches=%d", cached, rawCount, historyCount, details.Load(), batches.Load())
	}
	got := out[pkgKey(pkg)]
	if len(got) != len(minimal) || got[limit-1].FixUnknown || !got[limit].FixUnknown {
		t.Fatalf("first pass lost detail boundary: %+v", got)
	}
	for _, phase := range []string{"retry", "package cache hit"} {
		out, rep, err := client.QueryBatchReport(t.Context(), []models.PackageInfo{pkg})
		got := out[pkgKey(pkg)]
		if err != nil || rep.DetailCapTruncated || rep.Incomplete() || rep.DetailsTruncated || len(got) != len(minimal) {
			t.Fatalf("%s report = %+v, err=%v", phase, rep, err)
		}
		for i, v := range got {
			if v.ID != minimal[i].ID || v.Summary != "summary "+v.ID || v.Fixed != "2.0" || v.FixUnknown {
				t.Fatalf("%s: detail %d = %+v", phase, i, v)
			}
		}
		client.mu.RLock()
		cached = client.cache.entries[key] != nil
		client.mu.RUnlock()
		if !cached || batches.Load() != 2 || int(details.Load()) != len(minimal) {
			t.Fatalf("%s: cached=%v batches=%d details=%d", phase, cached, batches.Load(), details.Load())
		}
	}
}

func TestOSVRefreshDetachesInFlightAndCachesConcurrentDetails(t *testing.T) {
	t.Parallel()
	t.Run("concurrent refresh details cache independently", func(t *testing.T) {
		var detailCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				vulns := make([]osvVuln, 6)
				for i := range vulns {
					vulns[i] = osvVuln{ID: fmt.Sprintf("OSV-MULTI-%d", i)}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: vulns}}})
			default:
				detailCalls.Add(1)
				id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               id,
					Summary:          "detail " + id,
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
				})
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkg := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
		_, report, err := client.RefreshBatchReport(context.Background(), pkg)
		if err != nil || report.Incomplete() {
			t.Fatalf("RefreshBatchReport err=%v incomplete=%v", err, report.Incomplete())
		}
		if got := detailCalls.Load(); got != 6 {
			t.Fatalf("detailCalls after refresh = %d, want 6", got)
		}
		for i := range 6 {
			if _, err := client.GetAdvisory(context.Background(), fmt.Sprintf("OSV-MULTI-%d", i)); err != nil {
				t.Fatalf("GetAdvisory %d: %v", i, err)
			}
		}
		if got := detailCalls.Load(); got != 6 {
			t.Fatalf("detailCalls after GetAdvisory = %d, want 6 (all concurrent refresh details cached)", got)
		}
	})

	t.Run("failed refresh detaches pre-refresh package flight and prevents stale repopulation", func(t *testing.T) {
		flight1Entered := make(chan struct{}, 1)
		releaseFlight1 := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseFlight1) })
		var batchSeq atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			seq := batchSeq.Add(1)
			switch seq {
			case 1:
				flight1Entered <- struct{}{}
				<-releaseFlight1
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: nil}}})
			case 2:
				http.Error(w, "refresh failed", http.StatusInternalServerError)
			default:
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
					Vulns: []osvVuln{{
						ID:               "CVE-2026-FRESH",
						Summary:          "fresh advisory",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					}},
				}}})
			}
		}))
		defer server.Close()
		defer releaseOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
		f1Done := make(chan error, 1)
		go func() {
			_, _, err := client.QueryBatchReport(context.Background(), pkgs)
			f1Done <- err
		}()
		select {
		case <-flight1Entered:
		case <-time.After(2 * time.Second):
			t.Fatal("flight 1 did not enter OSV handler")
		}
		if _, report, err := client.RefreshBatchReport(context.Background(), pkgs); err == nil || !report.Incomplete() {
			t.Fatalf("RefreshBatchReport err=%v incomplete=%v, want error + incomplete", err, report.Incomplete())
		}
		postVulns, postReport, err := client.QueryBatchReport(context.Background(), pkgs)
		if err != nil || postReport.Incomplete() {
			t.Fatalf("post-refresh QueryBatchReport err=%v incomplete=%v", err, postReport.Incomplete())
		}
		if got := postVulns["openssl@3.0.12"]; len(got) != 1 || got[0].ID != "CVE-2026-FRESH" {
			t.Fatalf("post-refresh vulns = %+v, want CVE-2026-FRESH (must not join pre-refresh flight)", got)
		}
		releaseOnce()
		if err := <-f1Done; err != nil {
			t.Fatalf("flight 1 err: %v", err)
		}
		cachedVulns, _, err := client.QueryBatchReport(context.Background(), pkgs)
		if err != nil {
			t.Fatalf("cached QueryBatchReport err: %v", err)
		}
		if got := cachedVulns["openssl@3.0.12"]; len(got) != 1 || got[0].ID != "CVE-2026-FRESH" {
			t.Fatalf("cache after flight 1 completion = %+v, want CVE-2026-FRESH (stale flight must not overwrite)", got)
		}
	})

	t.Run("failed detail refresh detaches pre-refresh detail flight", func(t *testing.T) {
		detail1Entered := make(chan struct{}, 1)
		releaseDetail1 := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseDetail1) })
		var detailSeq atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
					Vulns: []osvVuln{{ID: "OSV-DET-1"}},
				}}})
			case "/v1/vulns/OSV-DET-1":
				seq := detailSeq.Add(1)
				switch seq {
				case 1:
					detail1Entered <- struct{}{}
					<-releaseDetail1
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-DET-1",
						Summary:          "stale detail",
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					})
				case 2:
					http.Error(w, "detail refresh failed", http.StatusServiceUnavailable)
				default:
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-DET-1",
						Summary:          "fresh detail",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					})
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		defer releaseOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
		advDone := make(chan error, 1)
		go func() {
			_, err := client.GetAdvisory(context.Background(), "OSV-DET-1")
			advDone <- err
		}()
		select {
		case <-detail1Entered:
		case <-time.After(2 * time.Second):
			t.Fatal("detail flight 1 did not enter handler")
		}
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkgs); err != nil || !rep.DetailFetchFailed || !rep.Incomplete() {
			t.Fatalf("RefreshBatchReport err=%v report=%+v, want DetailFetchFailed + Incomplete", err, rep)
		}
		postVulns, postRep, err := client.QueryBatchReport(context.Background(), pkgs)
		if err != nil || postRep.Incomplete() {
			t.Fatalf("post-eviction QueryBatchReport err=%v incomplete=%v", err, postRep.Incomplete())
		}
		if got := postVulns["openssl@3.0.12"]; len(got) != 1 || got[0].Severity != models.SeverityCritical {
			t.Fatalf("post-eviction vulns = %+v, want CRITICAL (must not join pre-refresh detail flight)", got)
		}
		releaseOnce()
		if err := <-advDone; err != nil {
			t.Fatalf("pre-refresh GetAdvisory err: %v", err)
		}
		adv, err := client.GetAdvisory(context.Background(), "OSV-DET-1")
		if err != nil {
			t.Fatalf("post-completion GetAdvisory err: %v", err)
		}
		if adv.Severity != models.SeverityCritical {
			t.Fatalf("GetAdvisory severity = %q, want critical (pre-refresh flight must not pollute caches)", adv.Severity)
		}
	})

	t.Run("empty affected detail payload is rejected as invalid", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) > 0 && req.Queries[0].Package.Name == "inline-bad" {
					_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-INLINE-BAD","summary":"inline summary","affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"inline-bad"},"ranges":[{}]}]}]}]}`)
					return
				}
				if len(req.Queries) > 0 && req.Queries[0].Package.Name == "empty-vuln" {
					_, _ = io.WriteString(w, `{"results":[{"vulns":[{}]}]}`)
					return
				}
				if len(req.Queries) > 0 && req.Queries[0].Package.Name == "empty-aff-summary" {
					_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-EMPTY-AFF-SUM","summary":"has summary","affected":[{}]}]}]}`)
					return
				}
				if len(req.Queries) > 0 && req.Queries[0].Package.Name == "named-no-ranges" {
					_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-NAMED-NO-RANGES","summary":"has summary","affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"other-pkg"}}]}]}]}`)
					return
				}
				id := "OSV-EMPTY-AFF"
				if len(req.Queries) > 0 && req.Queries[0].Package.Name == "curl" {
					id = "OSV-BAD-RANGE"
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
					Vulns: []osvVuln{{ID: id}},
				}}})
			case "/v1/vulns/OSV-EMPTY-AFF":
				_, _ = io.WriteString(w, `{"id":"OSV-EMPTY-AFF","affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"openssl"}}]}`)
			case "/v1/vulns/OSV-BAD-RANGE":
				_, _ = io.WriteString(w, `{"id":"OSV-BAD-RANGE","summary":"has summary","affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"curl"},"ranges":[{}]}]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		_, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport err: %v", err)
		}
		if !rep.DetailFetchFailed || !rep.Incomplete() {
			t.Fatalf("empty affected report = %+v, want DetailFetchFailed=true and Incomplete=true", rep)
		}
		_, rangeRep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "curl", Version: "7.88.1", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport bad range err: %v", err)
		}
		if !rangeRep.DetailFetchFailed || !rangeRep.Incomplete() {
			t.Fatalf("bad range report = %+v, want DetailFetchFailed=true and Incomplete=true", rangeRep)
		}
		_, inlineRep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "inline-bad", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport inline bad range err: %v", err)
		}
		if !inlineRep.DetailFetchFailed || !inlineRep.Incomplete() {
			t.Fatalf("inline bad range report = %+v, want DetailFetchFailed=true and Incomplete=true", inlineRep)
		}
		_, emptyVulnRep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "empty-vuln", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport empty vuln err: %v", err)
		}
		if !emptyVulnRep.DetailFetchFailed || !emptyVulnRep.Incomplete() {
			t.Fatalf("empty vuln report = %+v, want DetailFetchFailed=true and Incomplete=true", emptyVulnRep)
		}
		_, emptyAffSumRep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "empty-aff-summary", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport empty affected with summary err: %v", err)
		}
		if !emptyAffSumRep.DetailFetchFailed || !emptyAffSumRep.Incomplete() {
			t.Fatalf("empty affected with summary report = %+v, want DetailFetchFailed=true and Incomplete=true", emptyAffSumRep)
		}
		_, namedNoRangeRep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "named-no-ranges", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil {
			t.Fatalf("QueryBatchReport named affected lacking ranges/versions err: %v", err)
		}
		if !namedNoRangeRep.DetailFetchFailed || !namedNoRangeRep.Incomplete() {
			t.Fatalf("named affected lacking ranges/versions report = %+v, want DetailFetchFailed=true and Incomplete=true", namedNoRangeRep)
		}
		nullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"results":[null]}`)
		}))
		defer nullSrv.Close()
		nullClient := NewOSVClient(nullSrv.URL, nullSrv.Client())
		if _, nullRep, err := nullClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "null-res", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}); err == nil || !nullRep.Incomplete() {
			t.Fatalf("results:[null] err=%v report=%+v, want error + Incomplete=true", err, nullRep)
		}
	})

	t.Run("delayed older inline refresh cannot overwrite newer refresh or repopulate after ClearCache", func(t *testing.T) {
		r1Entered := make(chan struct{}, 1)
		releaseR1 := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseR1) })
		var seq atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				switch seq.Add(1) {
				case 1:
					r1Entered <- struct{}{}
					<-releaseR1
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
						ID:               "OSV-RACE-INLINE",
						Summary:          "stale older refresh",
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					}}}}})
				default:
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
						ID:               "OSV-RACE-INLINE",
						Summary:          "newer refresh",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					}}}}})
				}
			case "/v1/vulns/OSV-RACE-INLINE":
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               "OSV-RACE-INLINE",
					Summary:          "canonical critical",
					DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		defer releaseOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkgA := []models.PackageInfo{{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgB := []models.PackageInfo{{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		r1Done := make(chan OSVBatchReport, 1)
		go func() {
			_, rep, _ := client.RefreshBatchReport(context.Background(), pkgA)
			r1Done <- rep
		}()
		select {
		case <-r1Entered:
		case <-time.After(2 * time.Second):
			t.Fatal("refresh 1 did not enter handler")
		}
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkgB); err != nil || rep.Incomplete() {
			t.Fatalf("refresh 2 err=%v incomplete=%v", err, rep.Incomplete())
		}
		releaseOnce()
		r1Rep := <-r1Done
		if !r1Rep.DetailFetchFailed || !r1Rep.Incomplete() {
			t.Fatalf("stale delayed inline refresh report = %+v, want DetailFetchFailed=true and Incomplete=true", r1Rep)
		}
		adv, err := client.GetAdvisory(context.Background(), "OSV-RACE-INLINE")
		if err != nil || adv.Severity != models.SeverityCritical {
			t.Fatalf("GetAdvisory after delayed older refresh = %+v, %v; want critical", adv, err)
		}
		// pkgA must NOT have cached stale LOW inline result; next query hits OSV and gets CRITICAL.
		gotA, repA, err := client.QueryBatchReport(context.Background(), pkgA)
		if err != nil || repA.Incomplete() {
			t.Fatalf("post-stale QueryBatchReport(pkgA) err=%v incomplete=%v", err, repA.Incomplete())
		}
		if list := gotA["pkg-a@1.0"]; len(list) != 1 || list[0].Severity != models.SeverityCritical {
			t.Fatalf("pkgA vulns after stale refresh = %+v, want CRITICAL (stale LOW must not be cached)", list)
		}
	})

	t.Run("ClearCache isolates pre-clear minimal refresh and allows fresh ordinary queries", func(t *testing.T) {
		r1Entered := make(chan struct{}, 1)
		releaseR1 := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseR1) })
		var batchSeq atomic.Int32
		var detailCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				switch batchSeq.Add(1) {
				case 1:
					r1Entered <- struct{}{}
					<-releaseR1
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "OSV-POST-CLEAR"}}}}})
				default:
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "OSV-POST-CLEAR"}}}}})
				}
			case "/v1/vulns/OSV-POST-CLEAR":
				if detailCalls.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-POST-CLEAR",
						Summary:          "post-clear fresh",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					})
				} else {
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-POST-CLEAR",
						Summary:          "stale pre-clear refresh",
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					})
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		defer releaseOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkg := []models.PackageInfo{{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		r1Done := make(chan struct{}, 1)
		go func() {
			_, _, _ = client.RefreshBatchReport(context.Background(), pkg)
			r1Done <- struct{}{}
		}()
		select {
		case <-r1Entered:
		case <-time.After(2 * time.Second):
			t.Fatal("pre-clear refresh did not enter handler")
		}
		client.ClearCache()
		// Fresh ordinary query after ClearCache while pre-clear refresh is still blocked must succeed completely and cache.
		gotOrd, repOrd, err := client.QueryBatchReport(context.Background(), pkg)
		if err != nil || repOrd.Incomplete() {
			t.Fatalf("post-ClearCache ordinary QueryBatchReport err=%v report=%+v, want complete", err, repOrd)
		}
		if list := gotOrd["openssl@1.0"]; len(list) != 1 || list[0].Severity != models.SeverityCritical {
			t.Fatalf("post-ClearCache ordinary vulns = %+v, want CRITICAL", list)
		}
		releaseOnce()
		<-r1Done
		adv, err := client.GetAdvisory(context.Background(), "OSV-POST-CLEAR")
		if err != nil || adv.Severity != models.SeverityCritical {
			t.Fatalf("GetAdvisory after pre-clear minimal refresh completed = %+v, %v; want CRITICAL", adv, err)
		}
		if calls := detailCalls.Load(); calls != 1 {
			t.Fatalf("detailCalls = %d, want 1 (superseded pre-clear minimal refresh must not fetch or evict)", calls)
		}
	})

	t.Run("mixed inline and minimal shared advisory in same refresh succeeds and caches cleanly", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]osvBatchResult, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-inline" {
						results[i] = osvBatchResult{Vulns: []osvVuln{{
							ID:               "OSV-SHARED-MIX",
							Summary:          "inline copy",
							DatabaseSpecific: map[string]any{"severity": "HIGH"},
						}}}
					} else {
						results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-SHARED-MIX"}}}
					}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			case "/v1/vulns/OSV-SHARED-MIX":
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               "OSV-SHARED-MIX",
					Summary:          "canonical detail",
					DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkgs := []models.PackageInfo{
			{Name: "pkg-inline", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "pkg-minimal", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		}
		out, rep, err := client.RefreshBatchReport(context.Background(), pkgs)
		if err != nil || rep.Incomplete() {
			t.Fatalf("mixed inline+minimal RefreshBatchReport err=%v report=%+v, want complete", err, rep)
		}
		if got := out["pkg-inline@1.0"]; len(got) != 1 || got[0].Severity != models.SeverityHigh {
			t.Fatalf("pkg-inline@1.0 severity = %+v, want isolated inline HIGH", got)
		}
		if got := out["pkg-minimal@1.0"]; len(got) != 1 || got[0].Severity != models.SeverityCritical {
			t.Fatalf("pkg-minimal@1.0 severity = %+v, want canonical CRITICAL matching GetAdvisory", got)
		}
		if adv, err := client.GetAdvisory(context.Background(), "OSV-SHARED-MIX"); err != nil || adv.Severity != models.SeverityCritical {
			t.Fatalf("GetAdvisory(OSV-SHARED-MIX) = %+v, %v; want CRITICAL", adv, err)
		}
	})

	t.Run("refresh evicts package cached earlier with stale shared inline advisory", func(t *testing.T) {
		var serveCritical atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			sev := "LOW"
			if serveCritical.Load() {
				sev = "CRITICAL"
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
				ID:               "OSV-EVICT-SHARED",
				Summary:          "shared advisory",
				DatabaseSpecific: map[string]any{"severity": sev},
			}}}}})
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkgA := []models.PackageInfo{{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgB := []models.PackageInfo{{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		if _, _, err := client.QueryBatchReport(context.Background(), pkgA); err != nil {
			t.Fatalf("seed pkgA: %v", err)
		}
		serveCritical.Store(true)
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkgB); err != nil || rep.Incomplete() {
			t.Fatalf("refresh pkgB err=%v rep=%+v", err, rep)
		}
		gotA, repA, err := client.QueryBatchReport(context.Background(), pkgA)
		if err != nil || repA.Incomplete() {
			t.Fatalf("post-refresh pkgA err=%v rep=%+v", err, repA)
		}
		if list := gotA["pkg-a@1.0"]; len(list) != 1 || list[0].Severity != models.SeverityCritical {
			t.Fatalf("pkgA vulns after pkgB refreshed shared ID = %+v, want CRITICAL", list)
		}
	})

	t.Run("failed batch refresh evicts cached raw details for previously cached package vulns", func(t *testing.T) {
		var failBatch atomic.Bool
		var detailCallsX, detailCallsY atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				if failBatch.Load() {
					http.Error(w, "batch unavailable", http.StatusServiceUnavailable)
					return
				}
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]osvBatchResult, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "libssl" {
						results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-EVICT-X"}, {ID: "OSV-EVICT-Y"}}}
					} else {
						results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-EVICT-X"}}}
					}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			case "/v1/vulns/OSV-EVICT-X":
				sev := "LOW"
				if detailCallsX.Add(1) > 1 {
					sev = "CRITICAL"
				}
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               "OSV-EVICT-X",
					Summary:          "detail X",
					DatabaseSpecific: map[string]any{"severity": sev},
				})
			case "/v1/vulns/OSV-EVICT-Y":
				sev := "LOW"
				if detailCallsY.Add(1) > 1 {
					sev = "CRITICAL"
				}
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID:               "OSV-EVICT-Y",
					Summary:          "detail Y",
					DatabaseSpecific: map[string]any{"severity": sev},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkgA := []models.PackageInfo{{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgB := []models.PackageInfo{{Name: "libssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		if _, _, err := client.QueryBatchReport(context.Background(), pkgA); err != nil {
			t.Fatalf("seed pkgA QueryBatchReport: %v", err)
		}
		if _, _, err := client.QueryBatchReport(context.Background(), pkgB); err != nil {
			t.Fatalf("seed pkgB QueryBatchReport: %v", err)
		}
		failBatch.Store(true)
		if _, rep, err := client.RefreshBatchReport(context.Background(), append(append([]models.PackageInfo{}, pkgA...), pkgB...)); err == nil || !rep.Incomplete() {
			t.Fatalf("failed RefreshBatchReport err=%v rep=%+v, want err + incomplete", err, rep)
		}
		failBatch.Store(false)
		gotB, repB, err := client.QueryBatchReport(context.Background(), pkgB)
		if err != nil || repB.Incomplete() {
			t.Fatalf("retry pkgB QueryBatchReport err=%v rep=%+v", err, repB)
		}
		sevs := map[string]models.Severity{}
		for _, v := range gotB["libssl@1.0"] {
			sevs[v.ID] = v.Severity
		}
		if sevs["OSV-EVICT-X"] != models.SeverityCritical || sevs["OSV-EVICT-Y"] != models.SeverityCritical {
			t.Fatalf("retry pkgB severities = %+v, want BOTH X and Y evicted and refreshed to CRITICAL", sevs)
		}

		// Separate refresh of pkgA (evicting shared pkgB) followed by failed refresh of pkgB must still evict Y.
		detailCallsX.Store(0)
		detailCallsY.Store(0)
		client.ClearCache()
		if _, _, err := client.QueryBatchReport(context.Background(), pkgA); err != nil {
			t.Fatalf("re-seed pkgA: %v", err)
		}
		if _, _, err := client.QueryBatchReport(context.Background(), pkgB); err != nil {
			t.Fatalf("re-seed pkgB: %v", err)
		}
		if _, repA, err := client.RefreshBatchReport(context.Background(), pkgA); err != nil || repA.Incomplete() {
			t.Fatalf("separate refresh pkgA err=%v rep=%+v", err, repA)
		}
		failBatch.Store(true)
		if _, repB, err := client.RefreshBatchReport(context.Background(), pkgB); err == nil || !repB.Incomplete() {
			t.Fatalf("subsequent failed refresh pkgB err=%v rep=%+v", err, repB)
		}
		failBatch.Store(false)
		gotB2, repB2, err := client.QueryBatchReport(context.Background(), pkgB)
		if err != nil || repB2.Incomplete() {
			t.Fatalf("retry pkgB2 err=%v rep=%+v", err, repB2)
		}
		sevs2 := map[string]models.Severity{}
		for _, v := range gotB2["libssl@1.0"] {
			sevs2[v.ID] = v.Severity
		}
		if sevs2["OSV-EVICT-Y"] != models.SeverityCritical {
			t.Fatalf("retry pkgB2 severities = %+v, want Y evicted and refreshed to CRITICAL after separate refresh of A", sevs2)
		}
	})

	t.Run("duplicate inline advisory IDs in one refresh merge deterministically", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.Name {
				case "pkg-high":
					results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID: "OSV-DUP-INLINE", Summary: "high", Aliases: []string{"CVE-2026-1111"},
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					}}}
				case "pkg-dup":
					results[i] = osvBatchResult{Vulns: []osvVuln{
						{
							ID: "OSV-DUP-INLINE", Summary: "low", Aliases: []string{"CVE-2026-2222"},
							DatabaseSpecific: map[string]any{"severity": "LOW"},
						},
						{
							ID: "OSV-DUP-INLINE", Summary: "high", Aliases: []string{"CVE-2026-1111"},
							DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
						},
					}}
				default:
					results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID: "OSV-DUP-INLINE", Summary: "low", Aliases: []string{"CVE-2026-2222"},
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkgs := []models.PackageInfo{
			{Name: "pkg-high", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "pkg-low", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "pkg-dup", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		}
		out, rep, err := client.RefreshBatchReport(context.Background(), pkgs)
		if err != nil || rep.Incomplete() {
			t.Fatalf("RefreshBatchReport err=%v rep=%+v", err, rep)
		}
		if got := out["pkg-high@1.0"]; len(got) != 1 || got[0].Severity != models.SeverityCritical || !reflect.DeepEqual(got[0].Aliases, []string{"CVE-2026-1111"}) {
			t.Fatalf("pkg-high@1.0 vuln = %+v, want isolated CRITICAL with CVE-2026-1111", got)
		}
		if got := out["pkg-low@1.0"]; len(got) != 1 || got[0].Severity != models.SeverityLow || !reflect.DeepEqual(got[0].Aliases, []string{"CVE-2026-2222"}) {
			t.Fatalf("pkg-low@1.0 vuln = %+v, want isolated LOW with CVE-2026-2222", got)
		}
		if got := out["pkg-dup@1.0"]; len(got) != 1 || got[0].Severity != models.SeverityCritical || !reflect.DeepEqual(got[0].Aliases, []string{"CVE-2026-1111", "CVE-2026-2222"}) {
			t.Fatalf("pkg-dup@1.0 merged inline vuln = %+v, want CRITICAL with 2 sorted aliases", got)
		}
	})

	t.Run("refresh evicts cached empty result whose unmatched advisory later includes the package", func(t *testing.T) {
		var includeA atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			affected := []osvAffected{{
				Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "pkg-b"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}},
			}}
			if includeA.Load() {
				affected = append(affected, osvAffected{
					Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: "pkg-a"},
					Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}},
				})
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
				ID:               "OSV-EXPAND-AFF",
				Summary:          "expanded advisory",
				DatabaseSpecific: map[string]any{"severity": "HIGH"},
				Affected:         affected,
			}}}}})
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkgA := []models.PackageInfo{{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgB := []models.PackageInfo{{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		gotA0, _, err := client.QueryBatchReport(context.Background(), pkgA)
		if err != nil || len(gotA0["pkg-a@1.0"]) != 0 {
			t.Fatalf("initial pkgA = %+v, %v; want empty unmatched cache entry", gotA0, err)
		}
		includeA.Store(true)
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkgB); err != nil || rep.Incomplete() {
			t.Fatalf("refresh pkgB err=%v rep=%+v", err, rep)
		}
		gotA1, repA1, err := client.QueryBatchReport(context.Background(), pkgA)
		if err != nil || repA1.Incomplete() {
			t.Fatalf("post-refresh pkgA err=%v rep=%+v", err, repA1)
		}
		if list := gotA1["pkg-a@1.0"]; len(list) != 1 || list[0].ID != "OSV-EXPAND-AFF" {
			t.Fatalf("pkgA after shared advisory expanded = %+v, want OSV-EXPAND-AFF", list)
		}
	})

	t.Run("ordinary inline query starting during another package refresh cannot cache stale shared ID", func(t *testing.T) {
		refreshEntered := make(chan struct{}, 1)
		releaseRefresh := make(chan struct{})
		releaseRefreshOnce := sync.OnceFunc(func() { close(releaseRefresh) })
		ordEntered := make(chan struct{}, 1)
		releaseOrd := make(chan struct{})
		releaseOrdOnce := sync.OnceFunc(func() { close(releaseOrd) })
		var seq atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			switch seq.Add(1) {
			case 1:
				refreshEntered <- struct{}{}
				<-releaseRefresh
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
					ID:               "OSV-CROSS-PKG",
					Summary:          "fresh critical",
					DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				}}}}})
			case 2:
				ordEntered <- struct{}{}
				<-releaseOrd
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
					ID:               "OSV-CROSS-PKG",
					Summary:          "stale low",
					DatabaseSpecific: map[string]any{"severity": "LOW"},
				}}}}})
			default:
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
					ID:               "OSV-CROSS-PKG",
					Summary:          "fresh critical",
					DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
				}}}}})
			}
		}))
		defer server.Close()
		defer releaseOrdOnce()
		defer releaseRefreshOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkgA := []models.PackageInfo{{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgB := []models.PackageInfo{{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		refDone := make(chan error, 1)
		go func() {
			_, _, err := client.RefreshBatchReport(context.Background(), pkgB)
			refDone <- err
		}()
		select {
		case <-refreshEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("refresh did not start")
		}
		ordDone := make(chan OSVBatchReport, 1)
		go func() {
			_, rep, _ := client.QueryBatchReport(context.Background(), pkgA)
			ordDone <- rep
		}()
		select {
		case <-ordEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("ordinary query did not start")
		}
		releaseRefreshOnce()
		if err := <-refDone; err != nil {
			t.Fatalf("refresh err: %v", err)
		}
		releaseOrdOnce()
		ordRep := <-ordDone
		if !ordRep.DetailFetchFailed || !ordRep.Incomplete() {
			t.Fatalf("ordinary inline racing refresh report = %+v, want DetailFetchFailed + Incomplete", ordRep)
		}
		gotA, repA, err := client.QueryBatchReport(context.Background(), pkgA)
		if err != nil || repA.Incomplete() {
			t.Fatalf("follow-up QueryBatchReport(pkgA) err=%v rep=%+v", err, repA)
		}
		if list := gotA["pkg-a@1.0"]; len(list) != 1 || list[0].Severity != models.SeverityCritical {
			t.Fatalf("pkgA vulns = %+v, want CRITICAL (stale LOW must not have been cached)", list)
		}
	})

	t.Run("superseded refresh returning obsolete minimal ID cannot fetch or evict valid detail", func(t *testing.T) {
		r1Entered := make(chan struct{}, 1)
		releaseR1 := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseR1) })
		var batchSeq atomic.Int32
		var detailFetches atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				switch batchSeq.Add(1) {
				case 1:
					r1Entered <- struct{}{}
					<-releaseR1
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "OSV-OBS-MIN"}}}}})
				default:
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: nil}}})
				}
			case "/v1/vulns/OSV-OBS-MIN":
				detailFetches.Add(1)
				http.Error(w, "would evict if called", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		defer releaseOnce()

		client := NewOSVClient(server.URL, server.Client())
		client.rawDetails.put("OSV-OBS-MIN", osvVuln{
			ID:               "OSV-OBS-MIN",
			Summary:          "valid detail",
			DatabaseSpecific: map[string]any{"severity": "HIGH"},
		}, time.Now().Add(time.Hour), client.cacheLimit())
		pkg := []models.PackageInfo{{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		r1Done := make(chan struct{}, 1)
		go func() {
			_, _, _ = client.RefreshBatchReport(context.Background(), pkg)
			r1Done <- struct{}{}
		}()
		select {
		case <-r1Entered:
		case <-time.After(2 * time.Second):
			t.Fatal("refresh 1 did not start")
		}
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkg); err != nil || rep.Incomplete() {
			t.Fatalf("clean refresh 2 err=%v rep=%+v", err, rep)
		}
		releaseOnce()
		<-r1Done
		if got := detailFetches.Load(); got != 0 {
			t.Fatalf("obsolete minimal detail fetches = %d, want 0", got)
		}
		if adv, err := client.GetAdvisory(context.Background(), "OSV-OBS-MIN"); err != nil || adv.Severity != models.SeverityHigh {
			t.Fatalf("GetAdvisory(OSV-OBS-MIN) = %+v, %v; want cached HIGH preserved", adv, err)
		}
	})

	t.Run("inline refresh updates or evicts cached details and advisories", func(t *testing.T) {
		var mode atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				switch mode.Load() {
				case 0:
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{ID: "OSV-INLINE-REF"}}}}})
				case 1:
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: []osvVuln{{
						ID:               "OSV-INLINE-REF",
						Summary:          "upgraded inline",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					}}}}})
				default:
					_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-INLINE-REF","summary":"bad","affected":[{"ranges":[{}]}]}]}]}`)
				}
			case "/v1/vulns/OSV-INLINE-REF":
				switch mode.Load() {
				case 2:
					http.Error(w, "unavailable after malformed refresh", http.StatusServiceUnavailable)
				case 1:
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-INLINE-REF",
						Summary:          "upgraded canonical detail",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					})
				default:
					_ = json.NewEncoder(w).Encode(osvVuln{
						ID:               "OSV-INLINE-REF",
						Summary:          "initial low detail",
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					})
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client := NewOSVClient(server.URL, server.Client())
		pkg := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
		if _, _, err := client.QueryBatchReport(context.Background(), pkg); err != nil {
			t.Fatalf("seed QueryBatchReport: %v", err)
		}
		adv0, err := client.GetAdvisory(context.Background(), "OSV-INLINE-REF")
		if err != nil || adv0.Severity != models.SeverityLow {
			t.Fatalf("seed GetAdvisory = %+v, %v; want low", adv0, err)
		}
		mode.Store(1)
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkg); err != nil || rep.Incomplete() {
			t.Fatalf("inline refresh err=%v incomplete=%v", err, rep.Incomplete())
		}
		adv1, err := client.GetAdvisory(context.Background(), "OSV-INLINE-REF")
		if err != nil || adv1.Severity != models.SeverityCritical {
			t.Fatalf("refreshed GetAdvisory = %+v, %v; want critical", adv1, err)
		}
		mode.Store(2)
		if _, rep, err := client.RefreshBatchReport(context.Background(), pkg); err != nil || !rep.DetailFetchFailed || !rep.Incomplete() {
			t.Fatalf("malformed inline refresh err=%v rep=%+v, want incomplete", err, rep)
		}
		if _, err := client.GetAdvisory(context.Background(), "OSV-INLINE-REF"); err == nil {
			t.Fatal("GetAdvisory succeeded from stale cache after malformed inline refresh, want eviction + error")
		}
	})

	t.Run("ordinary miss started during refresh cannot overwrite or evict refresh cache", func(t *testing.T) {
		refreshEntered := make(chan struct{}, 1)
		releaseRefresh := make(chan struct{})
		releaseRefreshOnce := sync.OnceFunc(func() { close(releaseRefresh) })
		ordinaryEntered := make(chan struct{}, 1)
		releaseOrdinary := make(chan struct{})
		releaseOrdinaryOnce := sync.OnceFunc(func() { close(releaseOrdinary) })
		var seq atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			switch seq.Add(1) {
			case 1:
				refreshEntered <- struct{}{}
				<-releaseRefresh
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
					Vulns: []osvVuln{{
						ID:               "CVE-2026-REFRESHED",
						Summary:          "authoritative refresh",
						DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
					}},
				}}})
			case 2:
				ordinaryEntered <- struct{}{}
				<-releaseOrdinary
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: nil}}})
			default:
				http.Error(w, "unexpected extra query", http.StatusInternalServerError)
			}
		}))
		defer server.Close()
		defer releaseOrdinaryOnce()
		defer releaseRefreshOnce()

		client := NewOSVClient(server.URL, server.Client())
		pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
		refreshDone := make(chan error, 1)
		go func() {
			_, rep, err := client.RefreshBatchReport(context.Background(), pkgs)
			if err == nil && rep.Incomplete() {
				err = fmt.Errorf("unexpected incomplete refresh")
			}
			refreshDone <- err
		}()
		select {
		case <-refreshEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("refresh did not enter handler")
		}
		ordinaryDone := make(chan error, 1)
		go func() {
			_, _, err := client.QueryBatchReport(context.Background(), pkgs)
			ordinaryDone <- err
		}()
		select {
		case <-ordinaryEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("ordinary miss did not enter handler")
		}
		releaseRefreshOnce()
		if err := <-refreshDone; err != nil {
			t.Fatalf("refresh err: %v", err)
		}
		releaseOrdinaryOnce()
		if err := <-ordinaryDone; err != nil {
			t.Fatalf("ordinary err: %v", err)
		}
		cached, rep, err := client.QueryBatchReport(context.Background(), pkgs)
		if err != nil || rep.Incomplete() {
			t.Fatalf("cached check err=%v incomplete=%v", err, rep.Incomplete())
		}
		if got := cached["openssl@3.0.12"]; len(got) != 1 || got[0].ID != "CVE-2026-REFRESHED" {
			t.Fatalf("cached vulns = %+v, want CVE-2026-REFRESHED (ordinary miss must not overwrite)", got)
		}
	})
}

func TestAnalyzeEmptyEcosystemRPMAndDPKGKeepDistinctFindings(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	bundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{
				ID: "USN-2026-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7001"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu", Introduced: "0", Fixed: "9.0"}},
			},
			{
				ID: "RHSA-2026-1", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-7002"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "2.0"}},
			},
			{
				ID: "RHSA-2026-2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-7003"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "2.0", Fixed: "9.0"}},
			},
		},
	}
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)
	an := New(client)
	host := models.Host{ID: "h-distroless", Hostname: "distroless", OS: "linux"}
	snap := models.Snapshot{
		ID: "snap-distroless", HostID: host.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "1.0", Manager: "dpkg"},
				{Name: "openssl", Version: "1.0", Manager: "rpm"},
				{Name: "openssl", Version: "2.0", Manager: "rpm"},
			},
		},
	}
	res := an.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	byEcoVer := make(map[string]models.Finding)
	fps := make(map[string]struct{})
	for _, f := range res.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if _, dup := fps[f.Fingerprint]; dup {
			t.Fatalf("duplicate CVE fingerprint emitted: %s (%+v)", f.Fingerprint, f)
		}
		fps[f.Fingerprint] = struct{}{}
		eco, _ := f.Evidence["ecosystem"].(string)
		ver, _ := f.Evidence["version"].(string)
		byEcoVer[eco+"@"+ver] = f
	}
	if len(byEcoVer) != 3 {
		t.Fatalf("emitted findings = %+v, want 3 distinct findings (Ubuntu@1.0, Red Hat@1.0, Red Hat@2.0)", byEcoVer)
	}
	if rh1 := byEcoVer["Red Hat@1.0"]; rh1.Severity != models.SeverityMedium || !slices.Contains(rh1.CVEIDs, "CVE-2026-7002") {
		t.Fatalf("Red Hat@1.0 finding = %+v, want medium with CVE-2026-7002 preserved", rh1)
	}
	if rh2 := byEcoVer["Red Hat@2.0"]; rh2.Severity != models.SeverityCritical || !slices.Contains(rh2.CVEIDs, "CVE-2026-7003") {
		t.Fatalf("Red Hat@2.0 finding = %+v, want critical with CVE-2026-7003", rh2)
	}
	if ub := byEcoVer["Ubuntu@1.0"]; ub.Severity != models.SeverityHigh {
		t.Fatalf("Ubuntu severity = %q, want high", ub.Severity)
	}
	// Removing older Red Hat@1.0 retains Red Hat@2.0's fingerprint through CarryForward without losing identity.
	singleRPMSnap := snap
	singleRPMSnap.Facts.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Manager: "dpkg"},
		{Name: "openssl", Version: "2.0", Manager: "rpm"},
	}
	prevRPM := map[string]models.Finding{byEcoVer["Red Hat@2.0"].Fingerprint: byEcoVer["Red Hat@2.0"]}
	resSingleRPM := an.Analyze(context.Background(), models.DefaultWorkspaceID, host, singleRPMSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&resSingleRPM, singleRPMSnap.Facts, prevRPM, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
	})
	foundRPM2 := 0
	for _, f := range resSingleRPM.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["ecosystem"] == "Red Hat" {
			foundRPM2++
			if f.Fingerprint != byEcoVer["Red Hat@2.0"].Fingerprint {
				t.Fatalf("Red Hat@2.0 fingerprint drifted from %q to %q after removing 1.0", byEcoVer["Red Hat@2.0"].Fingerprint, f.Fingerprint)
			}
		}
	}
	if foundRPM2 != 1 {
		t.Fatalf("Red Hat@2.0 findings = %d, want 1", foundRPM2)
	}
	// If Red Hat@2.0 remains installed (even after dpkg@2.0 with empty ecosystem) while its advisory disappears, Red Hat@1.0 must NOT inherit Red Hat@2.0's primary fingerprint.
	orderedSnap := snap
	orderedSnap.Facts.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Manager: "rpm"},
		{Name: "openssl", Version: "2.0", Manager: "dpkg"},
		{Name: "openssl", Version: "2.0", Manager: "rpm"},
	}
	rpm1OnlyBundle := &OfflineBundle{GeneratedAt: now, Advisories: []models.TriageAdvisory{
		bundle.Advisories[0],
		bundle.Advisories[1],
		{
			ID: "RHSA-2026-2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-7003"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "2.0"}},
		},
	}}
	client.SetOfflineBundle(rpm1OnlyBundle, true)
	prevAll := make(map[string]models.Finding, len(byEcoVer))
	for _, f := range byEcoVer {
		prevAll[f.Fingerprint] = f
	}
	resRPM1Only := an.Analyze(context.Background(), models.DefaultWorkspaceID, host, orderedSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&resRPM1Only, orderedSnap.Facts, prevAll, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
	})
	foundRPM1 := 0
	for _, f := range resRPM1Only.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["ecosystem"] == "Red Hat" {
			foundRPM1++
			if f.Fingerprint != byEcoVer["Red Hat@1.0"].Fingerprint {
				t.Fatalf("Red Hat@1.0 fingerprint drifted from %q to %q when 2.0 advisory disappeared", byEcoVer["Red Hat@1.0"].Fingerprint, f.Fingerprint)
			}
			if f.Fingerprint == byEcoVer["Red Hat@2.0"].Fingerprint {
				t.Fatalf("Red Hat@1.0 inherited Red Hat@2.0 primary fingerprint %q", f.Fingerprint)
			}
		}
	}
	if foundRPM1 != 1 {
		t.Fatalf("Red Hat@1.0 findings = %d, want 1", foundRPM1)
	}
	// Removing Red Hat advisory must not change Ubuntu's fingerprint on a distroless host.
	ubuntuOnly := &OfflineBundle{GeneratedAt: now, Advisories: []models.TriageAdvisory{
		bundle.Advisories[0],
		{
			ID: "RHSA-2026-1", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-7002"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "1.0"}},
		},
		{
			ID: "RHSA-2026-2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-7003"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "1.0"}},
		},
	}}
	client.SetOfflineBundle(ubuntuOnly, true)
	resUbuntu := an.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&resUbuntu, snap.Facts, prevAll, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
	})
	foundUbuntu := 0
	for _, f := range resUbuntu.Findings {
		if f.RuleID == RuleCVEPackage {
			foundUbuntu++
			if f.Fingerprint != byEcoVer["Ubuntu@1.0"].Fingerprint {
				t.Fatalf("Ubuntu fingerprint drifted from %q to %q after removing Red Hat advisory", byEcoVer["Ubuntu@1.0"].Fingerprint, f.Fingerprint)
			}
		}
	}
	if foundUbuntu != 1 {
		t.Fatalf("Ubuntu findings = %d, want 1", foundUbuntu)
	}

	// Native Debian host with empty ecosystem + dpkg manager keeps legacy empty fingerprint.
	debHost := models.Host{ID: "h-deb", Hostname: "deb12", OS: "linux", Distro: "Debian", DistroVersion: "12"}
	debSnap := models.Snapshot{
		ID: "snap-deb", HostID: debHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "Debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0", Manager: "dpkg"}},
		},
	}
	debBundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-DEB-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7010"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "9.0"}},
		}},
	}
	client.SetOfflineBundle(debBundle, true)
	resDeb := an.Analyze(context.Background(), models.DefaultWorkspaceID, debHost, debSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	wantLegacyFP := Fingerprint(debHost.ID, RuleCVEPackage, "package", "openssl", "")
	foundDeb := false
	for _, f := range resDeb.Findings {
		if f.RuleID == RuleCVEPackage {
			foundDeb = true
			if f.Fingerprint != wantLegacyFP {
				t.Fatalf("Debian native empty-ecosystem dpkg fingerprint = %q, want legacy %q", f.Fingerprint, wantLegacyFP)
			}
		}
	}
	if !foundDeb {
		t.Fatal("expected CVE finding for Debian native empty-ecosystem dpkg package")
	}

	// Case-distinct package names sharing version/ecosystem must stay distinct findings with distinct fingerprints.
	var dropLowerAdv atomic.Bool
	caseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]osvBatchResult, len(req.Queries))
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "OpenSSL":
				results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2026-UPPER", Summary: "upper", DatabaseSpecific: map[string]any{"severity": "CRITICAL"}}}}
			case "NetworkManager":
				results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2026-NM", Summary: "nm", DatabaseSpecific: map[string]any{"severity": "HIGH"}}}}
			default:
				if !dropLowerAdv.Load() {
					results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2026-LOWER", Summary: "lower", DatabaseSpecific: map[string]any{"severity": "HIGH"}}}}
				}
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer caseSrv.Close()
	caseClient := NewOSVClient(caseSrv.URL, caseSrv.Client())
	caseAn := New(caseClient)
	caseSnap := models.Snapshot{
		ID: "snap-case", HostID: host.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
				{Name: "OpenSSL", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	caseRes := caseAn.Analyze(context.Background(), models.DefaultWorkspaceID, host, caseSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	caseByPkg := make(map[string]models.Finding)
	caseFPs := make(map[string]struct{})
	for _, f := range caseRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if _, dup := caseFPs[f.Fingerprint]; dup {
			t.Fatalf("duplicate fingerprint for case-distinct packages: %s", f.Fingerprint)
		}
		caseFPs[f.Fingerprint] = struct{}{}
		name, _ := f.Evidence["package"].(string)
		caseByPkg[name] = f
	}
	if len(caseByPkg) != 2 || !slices.Contains(caseByPkg["openssl"].CVEIDs, "CVE-2026-LOWER") || !slices.Contains(caseByPkg["OpenSSL"].CVEIDs, "CVE-2026-UPPER") {
		t.Fatalf("case-distinct findings = %+v, want separate openssl and OpenSSL findings", caseByPkg)
	}
	// When both openssl and OpenSSL remain installed and openssl's advisory disappears, OpenSSL must keep its disambiguated fingerprint through reconciliation.
	dropLowerAdv.Store(true)
	caseClient.ClearCache()
	casePrev := map[string]models.Finding{
		caseByPkg["openssl"].Fingerprint: caseByPkg["openssl"],
		caseByPkg["OpenSSL"].Fingerprint: caseByPkg["OpenSSL"],
	}
	upperOnlyRes := caseAn.Analyze(context.Background(), models.DefaultWorkspaceID, host, caseSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&upperOnlyRes, caseSnap.Facts, casePrev, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
	})
	foundUpper := 0
	for _, f := range upperOnlyRes.Findings {
		if f.RuleID == RuleCVEPackage {
			foundUpper++
			if f.Fingerprint != caseByPkg["OpenSSL"].Fingerprint {
				t.Fatalf("OpenSSL fingerprint drifted from %q to %q when openssl advisory disappeared", caseByPkg["OpenSSL"].Fingerprint, f.Fingerprint)
			}
			if f.Fingerprint == caseByPkg["openssl"].Fingerprint {
				t.Fatalf("OpenSSL inherited lowercase openssl fingerprint %q", f.Fingerprint)
			}
		}
	}
	if foundUpper != 1 {
		t.Fatalf("OpenSSL findings = %d, want 1", foundUpper)
	}
	// Single unambiguous mixed-case package (e.g. NetworkManager) must preserve its legacy lowercase fingerprint.
	nmSnap := models.Snapshot{
		ID: "snap-nm", HostID: host.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "NetworkManager", Version: "1.46.0", Ecosystem: "Red Hat"}},
		},
	}
	nmRes := caseAn.Analyze(context.Background(), models.DefaultWorkspaceID, host, nmSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	wantNMFP := Fingerprint(host.ID, RuleCVEPackage, "package", "networkmanager", "red hat")
	foundNM := false
	for _, f := range nmRes.Findings {
		if f.RuleID == RuleCVEPackage {
			foundNM = true
			if f.Fingerprint != wantNMFP {
				t.Fatalf("unambiguous NetworkManager fingerprint = %q, want legacy %q", f.Fingerprint, wantNMFP)
			}
		}
	}
	if !foundNM {
		t.Fatal("expected CVE finding for NetworkManager")
	}

	// Paginated kernel OSV response must not emit reboot-only remediation or partial advisory_fixes.
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]osvBatchResult, len(req.Queries))
		for i := range req.Queries {
			results[i] = osvBatchResult{
				NextPageToken: "page-2",
				Vulns: []osvVuln{{
					ID:               "DSA-2026-KPAG",
					Summary:          "page 1 kernel vuln",
					Aliases:          []string{"CVE-2026-9901"},
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
					Affected: []osvAffected{{
						Package: osvAffectedPackage{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12"},
						Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "6.1.120-1"}}}},
					}},
				}},
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer pagSrv.Close()
	pagHost := models.Host{ID: "h-kpag", Hostname: "kpag", OS: "linux", Distro: "Debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64"}
	pagSnap := models.Snapshot{
		ID: "snap-kpag", HostID: pagHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
			Host: models.HostMetadata{
				OS: "linux", Distro: "Debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", KernelVersion: "6.1.0-27-amd64", KernelBuild: "6.1.119-1", Arch: "amd64",
				KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
				KernelLivepatch:   &models.KernelLivepatchInfo{State: models.ObservationStateAbsent},
			},
			CollectorReports: map[string]models.CollectorReport{
				"host":     lane4aKernelTestReport(now, models.CapabilityKernelPosture),
				"packages": lane4aKernelTestReport(now),
			},
			Packages: []models.PackageInfo{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		},
	}
	pagRes := New(NewOSVClient(pagSrv.URL, pagSrv.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, pagHost, pagSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	if !pagRes.OSVFailed {
		t.Fatal("paginated kernel analysis OSVFailed = false, want true")
	}
	foundPagKernel := 0
	for _, f := range pagRes.Findings {
		if f.RuleID == RuleCVEPackage {
			foundPagKernel++
			if f.RemediationCmd == "sudo reboot" {
				t.Fatalf("paginated kernel CVE falsely recommended reboot-only remediation: %+v", f)
			}
			if _, hasFixes := f.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("paginated kernel CVE falsely emitted advisory_fixes: %+v", f.Evidence)
			}
		}
	}
	if foundPagKernel != 1 {
		t.Fatalf("paginated kernel CVE findings = %d, want 1", foundPagKernel)
	}

	// Livepatch shifts older kernel-core to ver:; carry-forward keeps both versions distinct.
	lpHost := models.Host{ID: "h-lp", Hostname: "lp-host", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}
	lpBundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{
				ID: "RHSA-2026-LP1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "kernel-core", Ecosystem: "Red Hat", Introduced: "0", Fixed: "5.14.0-504.el9"}},
			},
			{
				ID: "RHSA-2026-LP2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-8802"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "kernel-core", Ecosystem: "Red Hat", Introduced: "5.14.0-504.el9", Fixed: "5.14.0-505.el9"}},
			},
		},
	}
	lpClient := NewOSVClient("http://127.0.0.1:1", nil)
	lpClient.SetOfflineBundle(lpBundle, true)
	lpAn := New(lpClient)
	makeLPSnap := func(livepatch bool) models.Snapshot {
		lpInfo := &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent}
		if livepatch {
			lpInfo = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent}
		}
		return models.Snapshot{
			ID: "snap-lp", HostID: lpHost.ID, CreatedAt: now, CollectedAt: now,
			Facts: models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
				Host: models.HostMetadata{
					OS: "linux", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", KernelVersion: "5.14.0-503.el9.x86_64", Arch: "x86_64",
					KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
					KernelLivepatch:   lpInfo,
				},
				CollectorReports: map[string]models.CollectorReport{
					"host":      lane4aKernelTestReport(now, models.CapabilityKernelPosture),
					"packages":  lane4aKernelTestReport(now),
					"ports":     lane4aKernelTestReport(now),
					"processes": lane4aKernelTestReport(now),
				},
				Packages: []models.PackageInfo{
					{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
					{Name: "kernel-core", Version: "5.14.0-504.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
				},
			},
		}
	}
	prevSnap := makeLPSnap(false)
	prevRes := lpAn.Analyze(context.Background(), models.DefaultWorkspaceID, lpHost, prevSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	prevByFP := make(map[string]models.Finding, len(prevRes.Findings))
	var prev503FP string
	for _, f := range prevRes.Findings {
		f.ID = "fnd_prev_" + f.RuleID
		if f.RuleID == RuleCVEPackage {
			prev503FP = f.Fingerprint
		}
		prevByFP[f.Fingerprint] = f
	}
	lpSnap := makeLPSnap(true)
	lpRes := lpAn.Analyze(context.Background(), models.DefaultWorkspaceID, lpHost, lpSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&lpRes, lpSnap.Facts, prevByFP, CarryForwardOptions{
		Host:                 lpHost,
		ReferenceNow:         now,
		OSVEvaluated:         true,
		KernelQuerySucceeded: true,
	})
	seenVers := make(map[string]int)
	seenFPs := make(map[string]int)
	for _, f := range lpRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		ver, _ := f.Evidence["version"].(string)
		seenVers[ver]++
		seenFPs[f.Fingerprint]++
		if ver == "5.14.0-503.el9" && (f.Fingerprint != prev503FP || f.ID != "fnd_prev_cve-pkg") {
			t.Fatalf("carried 5.14.0-503.el9 lost original fp/id: got fp=%q id=%q, want fp=%q id=fnd_prev_cve-pkg", f.Fingerprint, f.ID, prev503FP)
		}
		if ver == "5.14.0-504.el9" && (f.Fingerprint == prev503FP || f.ID == "fnd_prev_cve-pkg") {
			t.Fatalf("newly emitted 5.14.0-504.el9 inherited 503 fp/id: fp=%q id=%q", f.Fingerprint, f.ID)
		}
	}
	if seenVers["5.14.0-503.el9"] != 1 || seenVers["5.14.0-504.el9"] != 1 || len(seenFPs) != 2 {
		t.Fatalf("livepatch carry-forward versions=%v fps=%d, want 1 each with 2 distinct fingerprints", seenVers, len(seenFPs))
	}

	// Missing older kernel under livepatch keeps carried 503 on its original FP and re-keys 504.
	lpOnlyNewBundle := &OfflineBundle{GeneratedAt: now, Advisories: lpBundle.Advisories[1:]}
	lpClient.SetOfflineBundle(lpOnlyNewBundle, true)
	lpMissRes := lpAn.Analyze(context.Background(), models.DefaultWorkspaceID, lpHost, lpSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&lpMissRes, lpSnap.Facts, prevByFP, CarryForwardOptions{
		Host:                 lpHost,
		ReferenceNow:         now,
		OSVEvaluated:         true,
		KernelQuerySucceeded: true,
	})
	missVers := make(map[string]int)
	missFPs := make(map[string]int)
	for _, f := range lpMissRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		ver, _ := f.Evidence["version"].(string)
		missVers[ver]++
		missFPs[f.Fingerprint]++
		if ver == "5.14.0-503.el9" && f.Fingerprint != prev503FP {
			t.Fatalf("unmatched carried 5.14.0-503.el9 drifted fp=%q, want %q", f.Fingerprint, prev503FP)
		}
		if ver == "5.14.0-504.el9" && (f.Fingerprint == prev503FP || f.ID == "fnd_prev_cve-pkg") {
			t.Fatalf("5.14.0-504.el9 stole 503 fp=%q id=%q", f.Fingerprint, f.ID)
		}
	}
	if missVers["5.14.0-503.el9"] != 1 || missVers["5.14.0-504.el9"] != 1 || len(missFPs) != 2 {
		t.Fatalf("livepatch unmatched carry-forward versions=%v fps=%d, want 1 each with 2 distinct fingerprints", missVers, len(missFPs))
	}

	// Livepatch with prev 503 removed and two newer kernels 504+505 must not let 503 overwrite 505.
	lp504505Bundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{
				ID: "RHSA-2026-LP504", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8804"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "kernel-core", Ecosystem: "Red Hat", Introduced: "5.14.0-504.el9", Fixed: "5.14.0-505.el9"}},
			},
			{
				ID: "RHSA-2026-LP505", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-8805"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "kernel-core", Ecosystem: "Red Hat", Introduced: "5.14.0-505.el9", Fixed: "5.14.0-506.el9"}},
			},
		},
	}
	lpClient.SetOfflineBundle(lp504505Bundle, true)
	lp504505Snap := makeLPSnap(true)
	lp504505Snap.Facts.Packages = []models.PackageInfo{
		{Name: "kernel-core", Version: "5.14.0-504.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
		{Name: "kernel-core", Version: "5.14.0-505.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
	}
	lp504505Res := lpAn.Analyze(context.Background(), models.DefaultWorkspaceID, lpHost, lp504505Snap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&lp504505Res, lp504505Snap.Facts, prevByFP, CarryForwardOptions{
		Host:                 lpHost,
		ReferenceNow:         now,
		OSVEvaluated:         true,
		KernelQuerySucceeded: true,
	})
	triVers := make(map[string]int)
	triFPs := make(map[string]int)
	for _, f := range lp504505Res.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		ver, _ := f.Evidence["version"].(string)
		triVers[ver]++
		triFPs[f.Fingerprint]++
	}
	if triVers["5.14.0-503.el9"] != 1 || triVers["5.14.0-504.el9"] != 1 || triVers["5.14.0-505.el9"] != 1 || len(triFPs) != 3 {
		t.Fatalf("livepatch 503->504+505 versions=%v fps=%d, want all 3 with 3 distinct fingerprints", triVers, len(triFPs))
	}

	// Sequential incomplete scans (OpenSSL@1 -> +openssl@1 -> +openssl@2) must never drop a protected finding.
	seqHost := models.Host{ID: "h-seq", Hostname: "seq-host", OS: "linux", Distro: "rhel", DistroVersion: "9.4"}
	seqBundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{ID: "ADV-U1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8811"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "OpenSSL", Ecosystem: "Red Hat", Introduced: "0", Fixed: "9.0"}}},
			{ID: "ADV-L1", Severity: models.SeverityMedium, Aliases: []string{"CVE-2026-8812"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "9.0"}}},
		},
	}
	seqClient := NewOSVClient("http://127.0.0.1:1", nil)
	seqClient.SetOfflineBundle(seqBundle, true)
	seqAn := New(seqClient)
	runSeq := func(pkgs []models.PackageInfo, prev map[string]models.Finding) map[string]models.Finding {
		s := models.Snapshot{ID: "snap-seq", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now, Facts: models.SnapshotFacts{Packages: pkgs}}
		r := seqAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, s, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		CarryForwardUnverifiedFindingsWithOptions(&r, s.Facts, prev, CarryForwardOptions{Host: seqHost, ReferenceNow: now, OSVEvaluated: true, OSVFailed: true})
		out := make(map[string]models.Finding, len(r.Findings))
		for _, f := range r.Findings {
			if f.RuleID == RuleCVEPackage {
				out[f.Fingerprint] = f
			}
		}
		return out
	}
	seq1 := runSeq([]models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Ecosystem: "Red Hat"}}, nil)
	seq2 := runSeq([]models.PackageInfo{{Name: "OpenSSL", Version: "1.0", Ecosystem: "Red Hat"}, {Name: "openssl", Version: "1.0", Ecosystem: "Red Hat"}}, seq1)
	seq3 := runSeq([]models.PackageInfo{
		{Name: "OpenSSL", Version: "1.0", Ecosystem: "Red Hat"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat"},
		{Name: "openssl", Version: "2.0", Ecosystem: "Red Hat"},
	}, seq2)
	if len(seq3) != 3 {
		t.Fatalf("sequential incomplete OpenSSL@1/openssl@1/openssl@2 findings = %d, want 3: %+v", len(seq3), seq3)
	}

	// Complete scan after installing v2 alongside suppressed v1 retains v1's primary FP/suppression and keeps v2 open.
	v1v2Bundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{ID: "ADV-V1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8821"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "2.0"}}},
			{ID: "ADV-V2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-8822"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Red Hat", Introduced: "2.0", Fixed: "3.0"}}},
		},
	}
	v1v2Client := NewOSVClient("http://127.0.0.1:1", nil)
	v1v2Client.SetOfflineBundle(v1v2Bundle, true)
	v1v2An := New(v1v2Client)
	sV1 := models.Snapshot{ID: "s-v1", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now, Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Ecosystem: "Red Hat"}}}}
	rV1 := v1v2An.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, sV1, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	prevV1 := make(map[string]models.Finding, 1)
	var v1PrimaryFP string
	for _, f := range rV1.Findings {
		if f.RuleID == RuleCVEPackage {
			f.ID = "fnd_v1_suppressed"
			f.Status = models.FindingStatusSuppressed
			v1PrimaryFP = f.Fingerprint
			prevV1[f.Fingerprint] = f
		}
	}
	v1Sup := []models.Suppression{{ID: "sup_v1", WorkspaceID: models.DefaultWorkspaceID, HostID: seqHost.ID, Fingerprint: v1PrimaryFP, Reason: "accepted v1"}}
	sV1V2 := models.Snapshot{ID: "s-v1v2", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now, Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "curl", Version: "1.0", Ecosystem: "Red Hat"},
			{Name: "curl", Version: "2.0", Ecosystem: "Red Hat"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now, CoverageVersion: models.CurrentCoverageVersion},
		},
	}}
	sV1V2.Facts.CollectorReports["host"] = lane4aKernelTestReport(now)
	rV1V2 := v1v2An.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, sV1V2, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&rV1V2, sV1V2.Facts, prevV1, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
		ApplySuppressions: true, Suppressions: v1Sup, SuppressionNow: now,
	})
	var seenV1, seenV2 int
	for _, f := range rV1V2.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if f.Evidence["version"] == "1.0" {
			seenV1++
			if f.Fingerprint != v1PrimaryFP || f.Status != models.FindingStatusSuppressed {
				t.Fatalf("complete scan v1 = (fp=%q status=%q), want retained fp=%q suppressed", f.Fingerprint, f.Status, v1PrimaryFP)
			}
		}
		if f.Evidence["version"] == "2.0" {
			seenV2++
			if f.Fingerprint == v1PrimaryFP || f.Status != models.FindingStatusOpen {
				t.Fatalf("complete scan v2 = (fp=%q status=%q), want distinct open finding", f.Fingerprint, f.Status)
			}
		}
	}
	if seenV1 != 1 || seenV2 != 1 {
		t.Fatalf("complete scan emitted v1=%d v2=%d, want 1/1", seenV1, seenV2)
	}
	// If suppressed v1 loses its advisory while still installed and v2 becomes vulnerable, v2 must not inherit v1's primary FP or suppression.
	v2OnlyBundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{ID: "ADV-V1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8821"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Red Hat", Introduced: "0", Fixed: "1.0"}}},
			v1v2Bundle.Advisories[1],
		},
	}
	v1v2Client.SetOfflineBundle(v2OnlyBundle, true)
	rV2Only := v1v2An.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, sV1V2, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&rV2Only, sV1V2.Facts, prevV1, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
		ApplySuppressions: true, Suppressions: v1Sup, SuppressionNow: now,
	})
	seenV2Only := 0
	for _, f := range rV2Only.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		seenV2Only++
		if f.Evidence["version"] != "2.0" || f.Fingerprint == v1PrimaryFP || f.Status != models.FindingStatusOpen {
			t.Fatalf("v1-cleared v2 finding = %+v, want open 2.0 with distinct fp from %q", f, v1PrimaryFP)
		}
	}
	if seenV2Only != 1 {
		t.Fatalf("v1-cleared v2 count = %d, want 1", seenV2Only)
	}
	// Across three scans (v1 suppressed -> intermediate clean scan resolves v1 -> v2 becomes vulnerable while v1 stays installed), v2 still never inherits v1's active primary suppression.
	rV2AfterClean := v1v2An.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, sV1V2, nil, models.DefaultPolicy(models.DefaultWorkspaceID), v1Sup)
	CarryForwardUnverifiedFindingsWithOptions(&rV2AfterClean, sV1V2.Facts, nil, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: true, OSVFailed: false,
		ApplySuppressions: true, Suppressions: v1Sup, SuppressionNow: now,
		SuppressedHistory: prevV1,
	})
	seenV2ThreeScan := 0
	for _, f := range rV2AfterClean.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		seenV2ThreeScan++
		if f.Evidence["version"] != "2.0" || f.Fingerprint == v1PrimaryFP || f.Status != models.FindingStatusOpen {
			t.Fatalf("3-scan v2 finding = %+v, want open 2.0 distinct from suppressed primary fp %q", f, v1PrimaryFP)
		}
	}
	if seenV2ThreeScan != 1 {
		t.Fatalf("3-scan v2 count = %d, want 1", seenV2ThreeScan)
	}

	// Per-package incomplete OSV lookup preserves the failed package while allowing unrelated host packages to upgrade severity.
	var failPkgA atomic.Bool
	perPkgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]osvBatchResult, len(req.Queries))
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "pkg-fail":
				if failPkgA.Load() {
					results[i] = osvBatchResult{NextPageToken: "more", Vulns: []osvVuln{{ID: "OSV-FA-LOW", Summary: "partial", DatabaseSpecific: map[string]any{"severity": "LOW"}}}}
				} else {
					results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-FA-HIGH", Summary: "initial", Aliases: []string{"CVE-2026-8901"}, DatabaseSpecific: map[string]any{"severity": "HIGH"}}}}
				}
			case "pkg-ok":
				sev := "LOW"
				cve := "CVE-2026-8902"
				if failPkgA.Load() {
					sev = "CRITICAL"
					cve = "CVE-2026-8903"
				}
				results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-OK", Summary: "ok pkg", Aliases: []string{cve}, DatabaseSpecific: map[string]any{"severity": sev}}}}
			case "pkg-info":
				results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-INFO", Summary: "info only", DatabaseSpecific: map[string]any{"severity": "INFO"}}}}
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer perPkgSrv.Close()
	perPkgClient := NewOSVClient(perPkgSrv.URL, perPkgSrv.Client())
	perPkgAn := New(perPkgClient)
	perPkgSnap := models.Snapshot{
		ID: "s-perpkg", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
			Packages: []models.PackageInfo{
				{Name: "pkg-fail", Version: "1.0", Ecosystem: "Red Hat"},
				{Name: "pkg-ok", Version: "1.0", Ecosystem: "Red Hat"},
				{Name: "pkg-info", Version: "1.0", Ecosystem: "Red Hat"},
			},
		},
	}
	perPkgBase := perPkgAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, perPkgSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	perPkgPrev := make(map[string]models.Finding, len(perPkgBase.Findings))
	for _, f := range perPkgBase.Findings {
		perPkgPrev[f.Fingerprint] = f
	}
	failPkgA.Store(true)
	perPkgClient.ClearCache()
	perPkgNext := perPkgAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, perPkgSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&perPkgNext, perPkgSnap.Facts, perPkgPrev, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: perPkgNext.OSVEvaluated, OSVFailed: perPkgNext.OSVFailed,
	})
	var seenFail, seenOK, seenInfo int
	for _, f := range perPkgNext.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		switch f.Evidence["package"] {
		case "pkg-fail":
			seenFail++
			if f.Severity != models.SeverityHigh || !slices.Contains(f.CVEIDs, "CVE-2026-8901") {
				t.Fatalf("failed pkg-fail was overwritten: %+v", f)
			}
		case "pkg-ok":
			seenOK++
			if f.Severity != models.SeverityCritical || !slices.Contains(f.CVEIDs, "CVE-2026-8903") {
				t.Fatalf("unrelated pkg-ok severity upgrade blocked by pkg-fail: %+v", f)
			}
		case "pkg-info":
			seenInfo++
			if f.Severity != models.SeverityInfo {
				t.Fatalf("INFO-only pkg-info severity = %q, want info", f.Severity)
			}
		}
	}
	if seenFail != 1 || seenOK != 1 || seenInfo != 1 {
		t.Fatalf("per-package isolation counts = (fail=%d ok=%d info=%d), want 1/1/1", seenFail, seenOK, seenInfo)
	}
	// In-place upgrade to a paginated v2 lookup must protect validated v1 evidence.
	upgSnap := models.Snapshot{
		ID: "s-upg", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "pkg-fail", Version: "2.0", Ecosystem: "Red Hat"}}},
	}
	upgNext := perPkgAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, upgSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&upgNext, upgSnap.Facts, perPkgPrev, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: upgNext.OSVEvaluated, OSVFailed: upgNext.OSVFailed,
	})
	seenUpg := 0
	for _, f := range upgNext.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "pkg-fail" {
			seenUpg++
			if f.Severity != models.SeverityHigh || !slices.Contains(f.CVEIDs, "CVE-2026-8901") {
				t.Fatalf("paginated in-place upgrade overwrote validated v1 finding: %+v", f)
			}
		}
	}
	if seenUpg != 1 {
		t.Fatalf("paginated in-place upgrade pkg-fail count = %d, want 1", seenUpg)
	}
	// Empty paginated v2 upgrade response emits no finding yet must still carry forward validated v1 evidence.
	emptyUpgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{NextPageToken: "page-2"}}})
	}))
	defer emptyUpgSrv.Close()
	emptyUpgAn := New(NewOSVClient(emptyUpgSrv.URL, emptyUpgSrv.Client()))
	emptyUpgRes := emptyUpgAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, upgSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&emptyUpgRes, upgSnap.Facts, perPkgPrev, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: emptyUpgRes.OSVEvaluated, OSVFailed: emptyUpgRes.OSVFailed,
	})
	seenEmptyUpg := 0
	for _, f := range emptyUpgRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "pkg-fail" {
			seenEmptyUpg++
			if f.Severity != models.SeverityHigh || !slices.Contains(f.CVEIDs, "CVE-2026-8901") {
				t.Fatalf("empty paginated upgrade lost validated v1 finding: %+v", f)
			}
		}
	}
	if seenEmptyUpg != 1 {
		t.Fatalf("empty paginated upgrade carried count = %d, want 1", seenEmptyUpg)
	}
	// Alpine:3.20 vs Alpine:v3.20 spellings must share carry-forward identity on an empty paginated upgrade.
	alpPrev := map[string]models.Finding{
		"fp-alp-v1": {
			ID: "fnd_alp_v1", Fingerprint: "fp-alp-v1", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			CVEIDs:   []string{"CVE-2026-8910"},
			Evidence: map[string]any{"package": "musl", "version": "1.2.4", "ecosystem": "Alpine:3.20"},
		},
	}
	alpSnap := models.Snapshot{
		ID: "s-alp-upg", HostID: seqHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "musl", Version: "1.2.5", Ecosystem: "Alpine:v3.20", Manager: "apk"}}},
	}
	alpRes := emptyUpgAn.Analyze(context.Background(), models.DefaultWorkspaceID, seqHost, alpSnap, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&alpRes, alpSnap.Facts, alpPrev, CarryForwardOptions{
		Host: seqHost, ReferenceNow: now, OSVEvaluated: alpRes.OSVEvaluated, OSVFailed: alpRes.OSVFailed,
	})
	seenAlp := 0
	for _, f := range alpRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "musl" {
			seenAlp++
		}
	}
	if seenAlp != 1 {
		t.Fatalf("Alpine:3.20 -> Alpine:v3.20 empty paginated upgrade carried = %d, want 1", seenAlp)
	}

	// Unrelated package-key collision preserves raw evidence["ecosystem"] across both Ubuntu and apk packages.
	rawHost := models.Host{ID: "h-raw-eco", Hostname: "raw-eco", OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Arch: "amd64"}
	rawBundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{
			{ID: "USN-RAW-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8831"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "9.0"}}},
			{ID: "APK-RAW-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8832"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "busybox", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "9.0"}}},
		},
	}
	rawClient := NewOSVClient("http://127.0.0.1:1", nil)
	rawClient.SetOfflineBundle(rawBundle, true)
	rawAn := New(rawClient)
	rawPlain := rawAn.Analyze(context.Background(), models.DefaultWorkspaceID, rawHost, models.Snapshot{
		ID: "s-raw1", HostID: rawHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "busybox", Version: "1.0", Arch: "amd64", Ecosystem: "apk", Manager: "apk"},
			},
		},
	}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	rawColl := rawAn.Analyze(context.Background(), models.DefaultWorkspaceID, rawHost, models.Snapshot{
		ID: "s-raw2", HostID: rawHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "busybox", Version: "1.0", Arch: "amd64", Ecosystem: "apk", Manager: "apk"},
				{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Alpine:3.20"},
				{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	cveEcoFor := func(findings []models.Finding, pkg string) string {
		for _, f := range findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == pkg {
				s, _ := f.Evidence["ecosystem"].(string)
				return s
			}
		}
		return ""
	}
	if plainEco, collEco := cveEcoFor(rawPlain.Findings, "curl"), cveEcoFor(rawColl.Findings, "curl"); plainEco != "Ubuntu" || collEco != "Ubuntu" {
		t.Fatalf("unrelated collision changed Ubuntu evidence ecosystem: plain=%q coll=%q", plainEco, collEco)
	}
	apkHost := models.Host{ID: "h-apk-eco", Hostname: "apk-eco", OS: "linux", Distro: "Alpine", DistroVersion: "3.20", Arch: "amd64"}
	apkPlain := rawAn.Analyze(context.Background(), models.DefaultWorkspaceID, apkHost, models.Snapshot{
		ID: "s-apk1", HostID: apkHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "Alpine", DistroVersion: "3.20", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "busybox", Version: "1.0", Arch: "amd64", Ecosystem: "apk", Manager: "apk"}},
		},
	}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	apkColl := rawAn.Analyze(context.Background(), models.DefaultWorkspaceID, apkHost, models.Snapshot{
		ID: "s-apk2", HostID: apkHost.ID, CreatedAt: now, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "Alpine", DistroVersion: "3.20", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "busybox", Version: "1.0", Arch: "amd64", Ecosystem: "apk", Manager: "apk"},
				{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Alpine:3.20"},
				{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	if plainEco, collEco := cveEcoFor(apkPlain.Findings, "busybox"), cveEcoFor(apkColl.Findings, "busybox"); plainEco != "apk" || collEco != "apk" {
		t.Fatalf("unrelated collision changed apk evidence ecosystem: plain=%q coll=%q, want both apk", plainEco, collEco)
	}

	// Distinct Red Hat releases (bare Red Hat on RHEL 9 vs Red Hat:8, and bare Red Hat without host release vs Red Hat:9) must not cross-match in carry-forward.
	ecoPrev := map[string]models.Finding{
		"fp-rh-base": {
			ID: "fnd_rh_base", Fingerprint: "fp-rh-base", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityCritical,
			Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Red Hat"},
		},
	}
	ecoRes := AnalysisResult{Findings: []models.Finding{{
		Fingerprint: "fp-rh-8", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityMedium,
		Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Red Hat:8"},
	}}}
	CarryForwardUnverifiedFindingsWithOptions(&ecoRes, models.SnapshotFacts{Packages: []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat:8"},
	}}, ecoPrev, CarryForwardOptions{Host: seqHost, ReferenceNow: now, OSVEvaluated: true, OSVFailed: true})
	if len(ecoRes.Findings) != 2 {
		t.Fatalf("Red Hat (RHEL 9) vs Red Hat:8 carry-forward count = %d, want 2: %+v", len(ecoRes.Findings), ecoRes.Findings)
	}
	ecoResUnqual := AnalysisResult{Findings: []models.Finding{{
		Fingerprint: "fp-rh-9", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityMedium,
		Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Red Hat:9"},
	}}}
	CarryForwardUnverifiedFindingsWithOptions(&ecoResUnqual, models.SnapshotFacts{Packages: []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat:9"},
	}}, ecoPrev, CarryForwardOptions{Host: models.Host{ID: "h-seq-norel"}, ReferenceNow: now, OSVEvaluated: true, OSVFailed: true})
	if len(ecoResUnqual.Findings) != 2 {
		t.Fatalf("unresolved Red Hat vs Red Hat:9 carry-forward count = %d, want 2: %+v", len(ecoResUnqual.Findings), ecoResUnqual.Findings)
	}
}

func TestOSVHistoryExpiryNotShortenedByNearlyExpiredDetail(t *testing.T) {
	t.Parallel()
	var failBatch atomic.Bool
	var paginateXOnly atomic.Bool
	var xFetches atomic.Int32
	var yFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			if failBatch.Load() {
				http.Error(w, "upstream down", http.StatusServiceUnavailable)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i := range req.Queries {
				if paginateXOnly.Load() {
					results[i] = osvBatchResult{NextPageToken: "page-2", Vulns: []osvVuln{{ID: "OSV-2026-X"}}}
				} else {
					results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-2026-X"}, {ID: "OSV-2026-Y"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/OSV-2026-X":
			xFetches.Add(1)
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID: "OSV-2026-X", Summary: "detail x",
				DatabaseSpecific: map[string]any{"severity": "MEDIUM"},
			})
		case "/v1/vulns/OSV-2026-Y":
			n := yFetches.Add(1)
			sev := "MEDIUM"
			if n >= 2 {
				sev = "CRITICAL"
			}
			_ = json.NewEncoder(w).Encode(osvVuln{
				ID: "OSV-2026-Y", Summary: "detail y",
				DatabaseSpecific: map[string]any{"severity": sev},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, srv.Client())
	pkgs := []models.PackageInfo{{Name: "openssl", Version: "3.0.12", Ecosystem: "Ubuntu:24.04"}}
	pkgCacheKey := osvPackageKey{name: "openssl", version: "3.0.12", ecosystem: "ubuntu:24.04"}

	// Seed X with half-TTL expiry while Y is absent so Y is freshly fetched with full TTL.
	shortExp := time.Now().Add(osvCacheTTL / 3)
	client.mu.Lock()
	client.rawDetails.put("OSV-2026-X", osvVuln{
		ID: "OSV-2026-X", Summary: "detail x", DatabaseSpecific: map[string]any{"severity": "MEDIUM"},
	}, shortExp, client.cacheLimit())
	client.mu.Unlock()

	if _, rep, err := client.QueryBatchReport(context.Background(), pkgs); err != nil || rep.Incomplete() {
		t.Fatalf("initial QueryBatchReport err=%v incomplete=%v", err, rep.Incomplete())
	}
	if xFetches.Load() != 0 {
		t.Fatalf("expected seeded X cache hit, got %d HTTP fetches", xFetches.Load())
	}
	client.mu.Lock()
	el := client.pkgVulnIDs.entries[pkgCacheKey]
	if el == nil {
		client.mu.Unlock()
		t.Fatal("pkgVulnIDs entry missing after lookup")
	}
	histExp := el.Value.(ttlEntry[osvPackageKey, []string]).expires
	if !histExp.After(time.Now().Add(osvCacheTTL / 2)) {
		client.mu.Unlock()
		t.Fatalf("pkgVulnIDs expiry %v was shortened to nearly-expired detail X", histExp)
	}
	// Deterministically expire X and the package cache entry while keeping Y and pkgVulnIDs live.
	past := time.Now().Add(-time.Second)
	if xEl := client.rawDetails.entries["OSV-2026-X"]; xEl != nil {
		e := xEl.Value.(ttlEntry[string, osvVuln])
		e.expires = past
		xEl.Value = e
	}
	if cEl := client.cache.entries[pkgCacheKey]; cEl != nil {
		e := cEl.Value.(ttlEntry[osvPackageKey, []Vulnerability])
		e.expires = past
		cEl.Value = e
	}
	client.mu.Unlock()

	paginateXOnly.Store(true)
	if _, rep, err := client.QueryBatchReport(context.Background(), pkgs); err != nil || !rep.UnconsumedPagination {
		t.Fatalf("paginated ordinary retry err=%v rep=%+v, want unconsumed pagination", err, rep)
	}
	paginateXOnly.Store(false)
	failBatch.Store(true)
	if _, _, err := client.RefreshBatchReport(context.Background(), pkgs); err == nil {
		t.Fatal("expected RefreshBatchReport error")
	}
	failBatch.Store(false)
	out, rep, err := client.QueryBatchReport(context.Background(), pkgs)
	if err != nil || rep.Incomplete() {
		t.Fatalf("retry QueryBatchReport err=%v incomplete=%v", err, rep.Incomplete())
	}
	if yFetches.Load() < 2 {
		t.Fatalf("OSV-2026-Y fetches = %d, want >= 2 (stale Y must be evicted by failed refresh after paginated retry)", yFetches.Load())
	}
	foundCriticalY := false
	for _, v := range out["openssl@3.0.12"] {
		if v.ID == "OSV-2026-Y" && v.Severity == models.SeverityCritical {
			foundCriticalY = true
		}
	}
	if !foundCriticalY {
		t.Fatalf("retry results = %+v, want refreshed CRITICAL OSV-2026-Y", out["openssl@3.0.12"])
	}
}

func TestOSVOrdinaryColdMixedInlineMinimalAndQueuedClearCache(t *testing.T) {
	t.Parallel()
	if !osvDetailPayloadValid("OSV-NESTED", osvVuln{ID: "OSV-NESTED", DatabaseSpecific: map[string]any{"severity": map[string]any{"severity": "LOW"}}}) {
		t.Fatal("osvDetailPayloadValid rejected nested database_specific.severity.severity")
	}

	// Delayed ordinary mixed batch must not commit stale inline metadata after a concurrent refresh updates the shared ID.
	batchInFlight := make(chan struct{})
	releaseBatch := make(chan struct{})
	var releaseBatchOnce sync.Once
	unlockBatch := func() { releaseBatchOnce.Do(func() { close(releaseBatch) }) }
	var delayedMode atomic.Bool
	delayedMode.Store(true)
	delSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Queries) == 2 && delayedMode.Load() {
				close(batchInFlight)
				<-releaseBatch
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{
					{Vulns: []osvVuln{{ID: "OSV-2026-DELAY"}}},
					{Vulns: []osvVuln{{ID: "OSV-2026-DELAY", Summary: "stale inline", DatabaseSpecific: map[string]any{"severity": "LOW"}}}},
				}})
				return
			}
			results := make([]osvBatchResult, len(req.Queries))
			for i := range req.Queries {
				results[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-2026-DELAY"}}}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/OSV-2026-DELAY":
			_ = json.NewEncoder(w).Encode(osvVuln{ID: "OSV-2026-DELAY", Summary: "fresh detail", DatabaseSpecific: map[string]any{"severity": "HIGH"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer delSrv.Close()
	defer unlockBatch()
	delClient := NewOSVClient(delSrv.URL, delSrv.Client())
	delDone := make(chan OSVBatchReport, 1)
	go func() {
		_, rep, _ := delClient.QueryBatchReport(context.Background(), []models.PackageInfo{
			{Name: "del-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
			{Name: "del-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		})
		delDone <- rep
	}()
	<-batchInFlight
	if _, _, err := delClient.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: "del-c", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}); err != nil {
		t.Fatalf("concurrent refresh failed: %v", err)
	}
	unlockBatch()
	delRep := <-delDone
	if !delRep.DetailFetchFailed {
		t.Fatalf("delayed mixed ordinary batch report = %+v, want DetailFetchFailed=true after concurrent refresh", delRep)
	}
	delClient.mu.Lock()
	cachedAVulns, _, cachedA := delClient.getCachedLocked(osvPackageKey{name: "del-a", version: "1.0", ecosystem: "ubuntu:24.04"}, time.Now())
	_, cachedB := delClient.cache.entries[osvPackageKey{name: "del-b", version: "1.0", ecosystem: "ubuntu:24.04"}]
	delClient.mu.Unlock()
	if cachedB {
		t.Fatalf("delayed mixed ordinary batch cached stale inline del-b")
	}
	if cachedA && (len(cachedAVulns) != 1 || cachedAVulns[0].Severity != models.SeverityHigh) {
		t.Fatalf("delayed minimal del-a cached unexpected vulns = %+v, want freshly refreshed HIGH", cachedAVulns)
	}

	// Queued ordinary detail worker must not populate rawDetails after ClearCache.
	started := make(chan struct{}, osvDetailWorkers)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	var queuedHit atomic.Bool
	qSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			vulns := make([]osvVuln, osvDetailWorkers+1)
			for i := range vulns {
				vulns[i] = osvVuln{ID: fmt.Sprintf("OSV-2026-Q%d", i+1)}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: vulns}}})
		default:
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			if id == fmt.Sprintf("OSV-2026-Q%d", osvDetailWorkers+1) {
				queuedHit.Store(true)
			} else {
				started <- struct{}{}
				<-release
			}
			_ = json.NewEncoder(w).Encode(osvVuln{ID: id, Summary: "queued", DatabaseSpecific: map[string]any{"severity": "MEDIUM"}})
		}
	}))
	defer qSrv.Close()
	defer unlock()

	qClient := NewOSVClient(qSrv.URL, qSrv.Client())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = qClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
	}()
	for range osvDetailWorkers {
		<-started
	}
	qClient.ClearCache()
	unlock()
	<-done
	if queuedHit.Load() {
		t.Fatal("queued ordinary detail worker executed HTTP fetch after ClearCache")
	}
	qClient.mu.RLock()
	_, cached := qClient.rawDetails.entries[fmt.Sprintf("OSV-2026-Q%d", osvDetailWorkers+1)]
	qClient.mu.RUnlock()
	if cached {
		t.Fatal("queued ordinary detail worker populated rawDetails after ClearCache")
	}
}

func TestCarryForwardPassCNoCaseSuppressionTransferAndZypperZeroEpoch(t *testing.T) {
	t.Parallel()
	host := models.Host{ID: "h-r48", Hostname: "r48-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	now := time.Now().UTC()
	pol := models.DefaultPolicy(models.DefaultWorkspaceID)
	mkSnap := func(id string, hostID string, pkgs ...models.PackageInfo) models.Snapshot {
		return models.Snapshot{
			ID: id, HostID: hostID, CreatedAt: now, CollectedAt: now,
			Facts: models.SnapshotFacts{
				Packages:              pkgs,
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				CollectorReports: map[string]models.CollectorReport{
					"packages": lane4aKernelTestReport(now),
				},
			},
		}
	}
	lowerPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	upperV1 := models.PackageInfo{Name: "OpenSSL", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	upperV2 := models.PackageInfo{Name: "OpenSSL", Version: "2.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	an1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@1.0": {{ID: "CVE-2026-4801", Severity: models.SeverityHigh}},
	}})
	an2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@1.0": {{ID: "CVE-2026-4801", Severity: models.SeverityHigh}},
		"OpenSSL@1.0": {{ID: "CVE-2026-4802", Severity: models.SeverityHigh}},
	}})
	an3 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"OpenSSL@2.0": {{ID: "CVE-2026-4803", Severity: models.SeverityHigh}},
	}})

	// Scan 1: lowercase openssl@1.0 is suppressed.
	scan1 := an1.Analyze(context.Background(), models.DefaultWorkspaceID, host, mkSnap("s1", host.ID, lowerPkg), nil, pol, nil)
	var lowerFP string
	for _, f := range scan1.Findings {
		if f.RuleID == RuleCVEPackage {
			lowerFP = f.Fingerprint
		}
	}
	if lowerFP == "" {
		t.Fatalf("expected RuleCVEPackage in scan1, got %+v", scan1.Findings)
	}
	suppressions := []models.Suppression{{
		ID:          "sup-lower",
		HostID:      host.ID,
		Fingerprint: lowerFP,
		Reason:      "accepted risk on lowercase openssl",
	}}
	ApplySuppressions(scan1.Findings, host.ID, suppressions, now)

	// Scan 2: both case variants coexist.
	prev1 := map[string]models.Finding{}
	for _, f := range scan1.Findings {
		prev1[f.Fingerprint] = f
	}
	snap2 := mkSnap("s2", host.ID, lowerPkg, upperV1)
	scan2 := an2.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap2, nil, pol, nil)
	CarryForwardUnverifiedFindingsWithOptions(&scan2, snap2.Facts, prev1, CarryForwardOptions{
		Host:              host,
		OSVEvaluated:      true,
		ApplySuppressions: true,
		Suppressions:      suppressions,
		SuppressionNow:    now,
		ReferenceNow:      now,
	})
	prev2 := map[string]models.Finding{}
	for _, f := range scan2.Findings {
		prev2[f.Fingerprint] = f
	}

	// Scan 3: only OpenSSL@1.0 remains (openssl@1.0 resolved and removed from previous).
	an2Only := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"OpenSSL@1.0": {{ID: "CVE-2026-4802", Severity: models.SeverityHigh}},
	}})
	snap3Only := mkSnap("s3-only-v1", host.ID, upperV1)
	scan3Only := an2Only.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap3Only, nil, pol, nil)
	CarryForwardUnverifiedFindingsWithOptions(&scan3Only, snap3Only.Facts, prev2, CarryForwardOptions{
		Host:              host,
		OSVEvaluated:      true,
		ApplySuppressions: true,
		Suppressions:      suppressions,
		SuppressionNow:    now,
		ReferenceNow:      now,
	})
	prev3 := map[string]models.Finding{}
	for _, f := range scan3Only.Findings {
		prev3[f.Fingerprint] = f
	}

	// Scan 4 (both complete and incomplete, from both prev2 and prev3): only OpenSSL@2.0 remains; it must never inherit lowerFP or its suppression, even on Scan 5 (OpenSSL@3.0).
	upperV3 := models.PackageInfo{Name: "OpenSSL", Version: "3.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	an4 := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"OpenSSL@3.0": {{ID: "CVE-2026-4804", Severity: models.SeverityHigh}},
	}})
	for _, tc := range []struct {
		name      string
		prev      map[string]models.Finding
		osvFailed bool
	}{
		{name: "from_both_complete", prev: prev2, osvFailed: false},
		{name: "from_both_incomplete", prev: prev2, osvFailed: true},
		{name: "after_lower_resolved_complete", prev: prev3, osvFailed: false},
		{name: "after_lower_resolved_incomplete", prev: prev3, osvFailed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap4 := mkSnap("s4-"+tc.name, host.ID, upperV2)
			scan4 := an3.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap4, nil, pol, nil)
			CarryForwardUnverifiedFindingsWithOptions(&scan4, snap4.Facts, tc.prev, CarryForwardOptions{
				Host:              host,
				OSVEvaluated:      !tc.osvFailed,
				OSVFailed:         tc.osvFailed,
				ApplySuppressions: true,
				Suppressions:      suppressions,
				SuppressionNow:    now,
				ReferenceNow:      now,
			})
			var foundUpper *models.Finding
			for i := range scan4.Findings {
				f := &scan4.Findings[i]
				if f.RuleID == RuleCVEPackage && graphEvidenceString(f.Evidence, "package") == "OpenSSL" {
					foundUpper = f
				}
			}
			if foundUpper == nil {
				t.Fatalf("expected OpenSSL finding in scan4, got %+v", scan4.Findings)
			}
			if foundUpper.Fingerprint == lowerFP {
				t.Fatalf("OpenSSL@2.0 reused suppressed lowercase fingerprint %q", lowerFP)
			}
			if foundUpper.Status == models.FindingStatusSuppressed {
				t.Fatalf("OpenSSL@2.0 inherited lowercase suppression: %+v", *foundUpper)
			}
			prev4 := map[string]models.Finding{}
			for _, f := range scan4.Findings {
				prev4[f.Fingerprint] = f
			}
			snap5 := mkSnap("s5-"+tc.name, host.ID, upperV3)
			scan5 := an4.Analyze(context.Background(), models.DefaultWorkspaceID, host, snap5, nil, pol, nil)
			CarryForwardUnverifiedFindingsWithOptions(&scan5, snap5.Facts, prev4, CarryForwardOptions{
				Host:              host,
				OSVEvaluated:      !tc.osvFailed,
				OSVFailed:         tc.osvFailed,
				ApplySuppressions: true,
				Suppressions:      suppressions,
				SuppressionNow:    now,
				ReferenceNow:      now,
			})
			foundScan5 := false
			for _, f := range scan5.Findings {
				if f.RuleID == RuleCVEPackage && graphEvidenceString(f.Evidence, "package") == "OpenSSL" {
					foundScan5 = true
					if f.Fingerprint == lowerFP || f.Status == models.FindingStatusSuppressed {
						t.Fatalf("OpenSSL@3.0 inherited lowercase suppression on scan5: %+v", f)
					}
				}
			}
			if !foundScan5 {
				t.Fatalf("expected OpenSSL finding in scan5, got %+v", scan5.Findings)
			}
		})
	}

	// Zypper 0:1.0 and 1.0 must canonicalize identically during incomplete multi-version scans.
	zHost := models.Host{ID: "h-zyp", Hostname: "suse-host", OS: "linux", Distro: "opensuse", DistroVersion: "15.6"}
	zV1NoEpoch := models.PackageInfo{Name: "curl", Version: "1.0", Manager: "zypper"}
	zV1ZeroEpoch := models.PackageInfo{Name: "curl", Version: "0:1.0", Manager: "zypper"}
	zV2 := models.PackageInfo{Name: "curl", Version: "2.0", Manager: "zypper"}
	zAnPrev := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@1.0": {{ID: "CVE-2026-4810", Severity: models.SeverityHigh}},
		"curl@2.0": {{ID: "CVE-2026-4811", Severity: models.SeverityHigh}},
	}})
	zAnCurr := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"curl@0:1.0": {{ID: "CVE-2026-4810", Severity: models.SeverityHigh}},
		"curl@2.0":   {{ID: "CVE-2026-4811", Severity: models.SeverityHigh}},
	}})
	zSnapPrev := mkSnap("sz1", zHost.ID, zV1NoEpoch, zV2)
	zPrevRes := zAnPrev.Analyze(context.Background(), models.DefaultWorkspaceID, zHost, zSnapPrev, nil, pol, nil)
	zPrev := map[string]models.Finding{}
	for _, f := range zPrevRes.Findings {
		if f.RuleID == RuleCVEPackage {
			zPrev[f.Fingerprint] = f
		}
	}
	zSnapCurr := mkSnap("sz2", zHost.ID, zV1ZeroEpoch, zV2)
	zCurrRes := zAnCurr.Analyze(context.Background(), models.DefaultWorkspaceID, zHost, zSnapCurr, nil, pol, nil)
	CarryForwardUnverifiedFindingsWithOptions(&zCurrRes, zSnapCurr.Facts, zPrev, CarryForwardOptions{
		Host:         zHost,
		OSVEvaluated: false,
		OSVFailed:    true,
		ReferenceNow: now,
	})
	cveCount := 0
	for _, f := range zCurrRes.Findings {
		if f.RuleID == RuleCVEPackage {
			cveCount++
		}
	}
	if cveCount != 2 {
		t.Fatalf("zypper 0:1.0 / 1.0 incomplete carry-forward emitted %d RuleCVEPackage findings, want 2: %+v", cveCount, zCurrRes.Findings)
	}

	// R51 P1 #1: OpenSSL@1 (suppressed) -> openssl@1 + openssl@2 -> openssl@3 must not transfer suppression via intermediate ver: fingerprints.
	t.Run("upper_suppressed_to_multi_ver_lower_to_lower_v3", func(t *testing.T) {
		u1 := models.PackageInfo{Name: "OpenSSL", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		l1 := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		l2 := models.PackageInfo{Name: "openssl", Version: "2.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		l3 := models.PackageInfo{Name: "openssl", Version: "3.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		r1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"OpenSSL@1.0": {{ID: "CVE-2026-5101", Severity: models.SeverityHigh}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, mkSnap("r51-1", host.ID, u1), nil, pol, nil)
		var u1FP string
		for _, f := range r1.Findings {
			if f.RuleID == RuleCVEPackage {
				u1FP = f.Fingerprint
			}
		}
		if u1FP == "" {
			t.Fatal("expected initial OpenSSL@1.0 CVE finding")
		}
		sups := []models.Suppression{{ID: "sup-u1", HostID: host.ID, Fingerprint: u1FP, Reason: "upper only"}}
		ApplySuppressions(r1.Findings, host.ID, sups, now)
		p1 := map[string]models.Finding{}
		for _, f := range r1.Findings {
			p1[f.Fingerprint] = f
		}
		s2 := mkSnap("r51-2", host.ID, l1, l2)
		r2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"openssl@1.0": {{ID: "CVE-2026-5102", Severity: models.SeverityHigh}},
			"openssl@2.0": {{ID: "CVE-2026-5103", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, host, s2, nil, pol, nil)
		CarryForwardUnverifiedFindingsWithOptions(&r2, s2.Facts, p1, CarryForwardOptions{
			Host: host, OSVEvaluated: true, ApplySuppressions: true, Suppressions: sups, SuppressionNow: now, ReferenceNow: now,
		})
		p2 := map[string]models.Finding{}
		for _, f := range r2.Findings {
			p2[f.Fingerprint] = f
		}
		s3 := mkSnap("r51-3", host.ID, l3)
		r3 := New(&fakeOSV{vulns: map[string][]Vulnerability{"openssl@3.0": {{ID: "CVE-2026-5104", Severity: models.SeverityHigh}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, s3, nil, pol, nil)
		CarryForwardUnverifiedFindingsWithOptions(&r3, s3.Facts, p2, CarryForwardOptions{
			Host: host, OSVEvaluated: true, ApplySuppressions: true, Suppressions: sups, SuppressionNow: now, ReferenceNow: now,
		})
		found := false
		for _, f := range r3.Findings {
			if f.RuleID == RuleCVEPackage && graphEvidenceString(f.Evidence, "package") == "openssl" {
				found = true
				if f.Fingerprint == u1FP || f.Status == models.FindingStatusSuppressed {
					t.Fatalf("openssl@3.0 inherited OpenSSL@1.0 suppression: %+v", f)
				}
			}
		}
		if !found {
			t.Fatalf("expected openssl@3.0 finding")
		}
	})

	// R51 P1 #2: OpenSSL@1 (Ubuntu) -> openssl@1 (Ubuntu) -> openssl@1 (Ubuntu:24.04) -> openssl@2 (Ubuntu) must preserve case_disambiguated across ecosystem changes.
	t.Run("case_disambiguated_preserved_across_ecosystem_update", func(t *testing.T) {
		uRaw := models.PackageInfo{Name: "OpenSSL", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"}
		lRaw1 := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"}
		lFull1 := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		lRaw2 := models.PackageInfo{Name: "openssl", Version: "2.0", Ecosystem: "Ubuntu", Manager: "dpkg"}
		r1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"OpenSSL@1.0": {{ID: "CVE-2026-5111", Severity: models.SeverityHigh}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, mkSnap("e1", host.ID, uRaw), nil, pol, nil)
		var uFP string
		for _, f := range r1.Findings {
			if f.RuleID == RuleCVEPackage {
				uFP = f.Fingerprint
			}
		}
		if uFP == "" {
			t.Fatal("expected initial OpenSSL@1.0 CVE finding")
		}
		sups := []models.Suppression{{ID: "sup-uraw", HostID: host.ID, Fingerprint: uFP, Reason: "upper raw"}}
		ApplySuppressions(r1.Findings, host.ID, sups, now)
		prev := map[string]models.Finding{}
		for _, f := range r1.Findings {
			prev[f.Fingerprint] = f
		}
		for idx, step := range []struct {
			pkg models.PackageInfo
			cve string
		}{
			{lRaw1, "CVE-2026-5112"},
			{lFull1, "CVE-2026-5112"},
			{lRaw2, "CVE-2026-5113"},
		} {
			s := mkSnap(fmt.Sprintf("e%d", idx+2), host.ID, step.pkg)
			res := New(&fakeOSV{vulns: map[string][]Vulnerability{step.pkg.Name + "@" + step.pkg.Version: {{ID: step.cve, Severity: models.SeverityHigh}}}}).
				Analyze(context.Background(), models.DefaultWorkspaceID, host, s, nil, pol, nil)
			CarryForwardUnverifiedFindingsWithOptions(&res, s.Facts, prev, CarryForwardOptions{
				Host: host, OSVEvaluated: true, ApplySuppressions: true, Suppressions: sups, SuppressionNow: now, ReferenceNow: now,
			})
			prev = map[string]models.Finding{}
			found := false
			for _, f := range res.Findings {
				prev[f.Fingerprint] = f
				if f.RuleID == RuleCVEPackage && graphEvidenceString(f.Evidence, "package") == "openssl" {
					found = true
					if f.Fingerprint == uFP || f.Status == models.FindingStatusSuppressed {
						t.Fatalf("step %d (%+v) inherited OpenSSL suppression: %+v", idx+2, step.pkg, f)
					}
				}
			}
			if !found {
				t.Fatalf("step %d missing openssl finding", idx+2)
			}
		}
	})
}

type r73StubBatchReporter struct {
	out    map[string][]Vulnerability
	report OSVBatchReport
	err    error
}

func (s *r73StubBatchReporter) QueryBatch(_ context.Context, _ []models.PackageInfo) (map[string][]Vulnerability, error) {
	return s.out, s.err
}

func (s *r73StubBatchReporter) QueryBatchReport(_ context.Context, _ []models.PackageInfo) (map[string][]Vulnerability, OSVBatchReport, error) {
	return s.out, s.report, s.err
}

func TestR100Regressions(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	obs := func(at time.Time) *models.Observation {
		ts := at
		return &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &ts}
	}
	freshRep := func(at time.Time) models.CollectorReport {
		return models.CollectorReport{
			Status: models.CollectorStatusComplete, Authoritative: true,
			StartedAt: at.Add(-2 * time.Second), CollectedAt: at,
			CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
			Observation: obs(at),
		}
	}
	freshPortsRep := func(at time.Time) models.CollectorReport {
		rep := freshRep(at)
		cf := true
		rep.PortsCompleteFamilies = &cf
		return rep
	}

	t.Run("R100_1_raw_legacy_fp_preserved", func(t *testing.T) {
		host := models.Host{ID: "h", Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"},
				{Name: "widget", Version: "2.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages": freshRep(now),
				"host":     freshRep(now),
			},
		}
		v := []Vulnerability{{ID: "DSA-R100-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10001"}, Fixed: "3.0"}}
		a := New(&r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1.0": v, "widget@2.0": v},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Vulns: v},
					{Name: "widget", Version: "2.0", Arch: "i386", Ecosystem: "Debian:12", Vulns: v},
				},
			},
		})
		res := a.AnalyzeWithOptions(context.Background(), "ws1", host, models.Snapshot{ID: "s1", CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
		fps := map[string]models.Finding{}
		for _, f := range res.Findings {
			if f.RuleID == RuleCVEPackage {
				fps[fmt.Sprint(f.Evidence["version"])] = f
			}
		}
		if fps["1.0"].Fingerprint != "2f3401dff26bd54371909ee6" || fps["2.0"].Fingerprint != "ea2553d6ee45607898582094" {
			t.Fatalf("R100 #1 fingerprints churned: v1=%q v2=%q", fps["1.0"].Fingerprint, fps["2.0"].Fingerprint)
		}
		if !evidenceBool(fps["1.0"].Evidence, "version_disambiguated") || !evidenceBool(fps["2.0"].Evidence, "version_disambiguated") {
			t.Fatalf("R100 #1 lost canonical version_disambiguated metadata: v1=%+v v2=%+v", fps["1.0"].Evidence, fps["2.0"].Evidence)
		}
	})

	t.Run("R100_3_stale_start_and_zero_collected_at", func(t *testing.T) {
		staleStartRep := freshRep(now)
		staleStartRep.StartedAt = now.Add(-48 * time.Hour)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h3", OS: "linux", Distro: "debian", DistroVersion: "12"},
			CollectorReports:      map[string]models.CollectorReport{"packages": staleStartRep},
		}
		if ok, _ := models.EvaluateCollectorAuthority(facts, "packages", models.CollectorAuthorityOptions{ReferenceNow: now, RequireRawReport: true, RequireSchemaVer: models.CurrentEvidenceSchemaVersion}); ok {
			t.Fatal("R100 #3 stale StartedAt established collector authority")
		}
		evRes := models.ValidateSnapshotEvidence(models.Snapshot{CreatedAt: now, CollectedAt: now, Facts: facts}, models.EvidenceValidationOptions{
			Now: now, RequiredCollectors: []string{"packages"}, RequireRawReports: true, MaxFreshnessAge: models.DefaultMaxFreshnessAge,
		})
		if evRes.Valid {
			t.Fatalf("R100 #3 ValidateSnapshotEvidence accepted 48h-old StartedAt: %+v", evRes)
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10003", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.1"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h3", Hostname: "h3", Distro: "debian", DistroVersion: "12"},
			Snapshot: &models.Snapshot{ID: "s3", CreatedAt: now, CollectedAt: now, Facts: facts},
		}})
		if err != nil || tr.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R100 #3 stale StartedAt yielded not_affected: err=%v res=%+v", err, tr.Hosts[0])
		}
		zeroLegacyFacts := models.SnapshotFacts{
			Host:             models.HostMetadata{Hostname: "h3-zero", OS: "linux", Distro: "debian", DistroVersion: "12"},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true}},
		}
		trZero, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h3z", Hostname: "h3-zero", Distro: "debian", DistroVersion: "12"},
			Snapshot: &models.Snapshot{ID: "s3z", CreatedAt: now, CollectedAt: now, Facts: zeroLegacyFacts},
		}})
		if err != nil || trZero.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R100 #3 legacy zero CollectedAt yielded not_affected via snapshot fallback: err=%v res=%+v", err, trZero.Hosts[0])
		}
	})

	t.Run("R100_5_loaded_lib_toxic_uses_both_clocks", func(t *testing.T) {
		futureAt := now.Add(6 * time.Minute)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h5", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{{Name: "libssl3", Version: "3.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         freshRep(now),
				"ports":            freshPortsRep(now),
				"processes":        freshRep(now),
				"loaded_libraries": freshRep(futureAt),
			},
		}
		prev := map[string]models.Finding{
			"fp-toxic-lib": {
				RuleID: RuleToxicPublicService, Category: models.CategoryCVE, Fingerprint: "fp-toxic-lib",
				Status: models.FindingStatusOpen, Service: "libssl3",
				Evidence: map[string]any{"package": "libssl3", "version": "3.0.1", "ecosystem": "Debian:12", "exposure_linkage": ExposureLinkageLoadedLibrary},
			},
		}
		res := AnalysisResult{OSVEvaluated: true}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, prev, CarryForwardOptions{
			Host:               models.Host{ID: "h5", Hostname: "h5", Distro: "debian", DistroVersion: "12"},
			OSVEvaluated:       true,
			ReferenceNow:       futureAt,
			IngestReferenceNow: now,
			CheckFreshness:     true,
		})
		if len(res.Findings) != 1 || res.Findings[0].Fingerprint != "fp-toxic-lib" {
			t.Fatalf("R100 #5 future-timestamped empty loaded_libraries resolved toxic finding on +6m reeval: %+v", res.Findings)
		}
	})

	t.Run("R100_7_future_or_carried_host_fw_scope", func(t *testing.T) {
		futureAt := now.Add(6 * time.Minute)
		host := models.Host{ID: "h7", Hostname: "h7", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.7"}}
		sock := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}
		factsFutureHost := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h7", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.7"}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"host":     freshRep(futureAt),
				"firewall": freshRep(now),
			},
		}
		if scope := classifyExposureScopeWithOptions(sock, host, factsFutureHost, newFirewallIndex(factsFutureHost.Firewall), futureAt, now, nil, true); scope == ExposureScopePublicHostIP {
			t.Fatalf("R100 #7 future host report confirmed public_host_ip at +6m reeval: %q", scope)
		}
		factsFresh := factsFutureHost
		factsFresh.CollectorReports = map[string]models.CollectorReport{"host": freshRep(now), "firewall": freshRep(now)}
		if scope := classifyExposureScopeWithOptions(sock, host, factsFresh, newFirewallIndex(factsFresh.Firewall), now, now, map[string]bool{"host": true}, true); scope == ExposureScopePublicHostIP {
			t.Fatalf("R100 #7 carried host collector confirmed public_host_ip: %q", scope)
		}
		if scope := classifyExposureScopeWithOptions(sock, host, factsFresh, newFirewallIndex(factsFresh.Firewall), now, now, map[string]bool{"firewall": true}, true); scope != ExposureScopeUnverifiedFirewall {
			t.Fatalf("R100 #7 carried firewall collector = %q, want %q", scope, ExposureScopeUnverifiedFirewall)
		}
	})

	t.Run("R100_10_conflicting_image_digests_block_distro_inference", func(t *testing.T) {
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h10", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerID: "c1", Image: "app:latest", ImageDigest: "sha256:aaa", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
				{ContainerID: "c1", Image: "app:latest", ImageDigest: "sha256:bbb", Name: "libc6", Version: "2.39-0ubuntu8", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           freshRep(now),
				"container_packages": freshRep(now),
				"docker":             freshRep(now),
			},
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10010", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian", Introduced: "0", Fixed: "2.0"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h10", Hostname: "h10", Distro: "ubuntu", DistroVersion: "24.04"},
			Snapshot: &models.Snapshot{ID: "s10", CreatedAt: now, CollectedAt: now, Facts: facts},
		}})
		if err != nil || tr.Hosts[0].Verdict == models.VerdictNotAffected || len(tr.Hosts[0].MatchedAssets) == 0 {
			t.Fatalf("R100 #10 conflicting image digests contaminated distro inference: err=%v res=%+v", err, tr.Hosts[0])
		}
	})

	t.Run("R100_13_container_pid_excluded_from_host_lib_ownership", func(t *testing.T) {
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h13", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.13"}},
			Packages:              []models.PackageInfo{{Name: "libssl3", Version: "3.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Processes:             []models.ProcessInfo{{PID: 4242, Comm: "nginx", StartTimeTicks: 99, InContainerNS: true}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 4242, Process: "nginx", Public: true}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 4242, ProcessStart: 99, Device: "fd:01", Inode: 1001, SONAME: "libssl.so.3", PackageName: "libssl3", Version: "3.0.1", Architecture: "amd64", Provenance: "dpkg_owner"}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         freshRep(now),
				"ports":            freshPortsRep(now),
				"processes":        freshRep(now),
				"loaded_libraries": freshRep(now),
				"host":             freshRep(now),
				"firewall":         freshRep(now),
			},
		}
		snap := models.Snapshot{ID: "s13", CreatedAt: now, CollectedAt: now, Facts: facts}
		reach := EvaluateReachability(ReachabilityRequest{Snapshot: &snap, PackageName: "libssl3", PackageVersion: "3.0.1", Architecture: "amd64", Now: now})
		if reach.State == models.Reachable || reach.HighestStage == models.ReachabilityStageLoaded {
			t.Fatalf("R100 #13 container PID confirmed host library reachability: %+v", reach)
		}
		fwIdx := newFirewallIndex(facts.Firewall)
		reachIdx := newReachabilityIndexWithFirewall(facts, fwIdx)
		expSocks, loadedSocks, _, _, _ := verifiedLoadedLibrarySocketsWithCase(&snap, facts, fwIdx, reachIdx, now, "libssl3", "3.0.1", "amd64", false)
		if len(expSocks) > 0 || len(loadedSocks) > 0 {
			t.Fatalf("R100 #13 container PID confirmed host loaded library sockets: exposed=%+v loaded=%+v", expSocks, loadedSocks)
		}
	})

	t.Run("R100_14_graph_rejects_unverified_and_stale_docker", func(t *testing.T) {
		staleAt := now.Add(-1 * time.Hour)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h14", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.14"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 100, Process: "nginx", Public: true}, {Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 200, Process: "docker-proxy", Public: true}},
			Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c14", Name: "web", Image: "nginx:1", State: "running", Privileged: true, Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}}}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: now, SchemaVersion: models.CurrentEvidenceSchemaVersion, CoverageVersion: models.CurrentCoverageVersion},
				"ports":    freshPortsRep(now),
				"docker":   freshRep(staleAt),
				"host":     freshRep(now),
				"firewall": freshRep(now),
			},
		}
		open := []models.Finding{
			{ID: "f1", HostID: "h14", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Severity: models.SeverityCritical, Service: "nginx", CVEIDs: []string{"CVE-2026-10014"}, Evidence: map[string]any{"package": "nginx", "version": "1.0", "evidence_unverified": true, "evidence_carried_forward": true}},
			{ID: "f2", HostID: "h14", RuleID: RuleDockerPrivileged, Category: models.CategoryDocker, Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Service: "web", Evidence: map[string]any{"container": "web", "container_id": "c14", "privileged": true}},
		}
		graph := BuildHostRiskExplanation(GraphHostInput{Host: models.Host{ID: "h14", Hostname: "h14", IPs: []string{"198.51.100.14"}}, Snapshot: &models.Snapshot{ID: "s14", CreatedAt: now, CollectedAt: now, Facts: facts}, Findings: open}, GraphOptions{Now: now})
		for _, path := range graph.AttackPaths {
			if strings.Contains(strings.ToLower(path.Title), "nginx") || strings.Contains(strings.ToLower(path.Title), "risky container") {
				t.Fatalf("R100 #14 graph built definitive path from unverified/stale evidence: %+v", path)
			}
		}
	})

	t.Run("R100_15_complete_non_authoritative_packages_rejected", func(t *testing.T) {
		nonAuthPkgs := freshRep(now)
		nonAuthPkgs.Authoritative = false
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h15", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.15"}},
			Packages:              []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 100, Process: "nginx", Public: true}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": nonAuthPkgs,
				"ports":    freshPortsRep(now),
				"host":     freshRep(now),
				"firewall": freshRep(now),
			},
		}
		a := New(&r73StubBatchReporter{
			out:    map[string][]Vulnerability{"nginx@1.0": {{ID: "DSA-R100-15", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10015"}, Fixed: "2.0"}}},
			report: OSVBatchReport{OSVEvaluated: true},
		})
		res := a.AnalyzeWithOptions(context.Background(), "ws1", models.Host{ID: "h15", Hostname: "h15", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "s15", CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
		for _, f := range res.Findings {
			if f.RuleID == RuleCVEPackage {
				if evidenceBool(f.Evidence, "exposed") || evidenceBool(f.Evidence, "running") || !evidenceBool(f.Evidence, "evidence_unverified") {
					t.Fatalf("R100 #15 complete non-authoritative packages emitted verified exposure: %+v", f.Evidence)
				}
			}
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10015", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h15", Hostname: "h15", Distro: "debian", DistroVersion: "12"},
			Snapshot: &models.Snapshot{ID: "s15", CreatedAt: now, CollectedAt: now, Facts: facts},
		}})
		if err != nil || tr.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("R100 #15 complete non-authoritative packages returned exploitable_now: err=%v res=%+v", err, tr.Hosts[0])
		}
	})

	t.Run("R100_16_carry_masks_propagate_to_reachability", func(t *testing.T) {
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h16", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.16"}},
			Packages:              []models.PackageInfo{{Name: "libssl3", Version: "3.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Processes:             []models.ProcessInfo{{PID: 515, Comm: "nginx", StartTimeTicks: 77}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 515, Process: "nginx", Public: true}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 515, ProcessStart: 77, Device: "fd:01", Inode: 1002, SONAME: "libssl.so.3", PackageName: "libssl3", Version: "3.0.1", Architecture: "amd64", Provenance: "dpkg_owner"}},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         freshRep(now),
				"ports":            freshPortsRep(now),
				"processes":        freshRep(now),
				"loaded_libraries": freshRep(now),
				"host":             freshRep(now),
				"firewall":         freshRep(now),
			},
		}
		a := New(&r73StubBatchReporter{
			out:    map[string][]Vulnerability{"libssl3@3.0.1": {{ID: "DSA-R100-16", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10016"}, Fixed: "3.0.2"}}},
			report: OSVBatchReport{OSVEvaluated: true},
		})
		resLib := a.AnalyzeWithOptions(context.Background(), "ws1", models.Host{ID: "h16", Hostname: "h16", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "s16", CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now, CarriedCollectors: map[string]bool{"loaded_libraries": true}})
		for _, f := range resLib.Findings {
			if f.RuleID == RuleCVEPackage {
				if evidenceBool(f.Evidence, "running") || evidenceBool(f.Evidence, "exposed") || (f.Reachability != nil && f.Reachability.State == models.Reachable) {
					t.Fatalf("R100 #16 masked loaded_libraries confirmed running/exposed/reachable: ev=%+v reach=%+v", f.Evidence, f.Reachability)
				}
			}
		}
		resPorts := a.AnalyzeWithOptions(context.Background(), "ws1", models.Host{ID: "h16", Hostname: "h16", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "s16", CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now, CarriedCollectors: map[string]bool{"ports": true}})
		for _, f := range resPorts.Findings {
			if f.RuleID == RuleCVEPackage && f.Reachability != nil && f.Reachability.HighestStage == models.ReachabilityStageExposed {
				t.Fatalf("R100 #16 masked ports yielded reachable/exposed: %+v", f.Reachability)
			}
		}
	})

	t.Run("R100_17_stale_inactive_image_and_service_triage", func(t *testing.T) {
		staleAt := now.Add(-30 * time.Hour)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h17", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c17", Name: "app", Image: "myapp:1.0", State: "exited"}}},
			Services:              []models.ServiceInfo{{Unit: "myapp.service", ActiveState: "inactive", Process: "myapp"}},
			CollectorReports: map[string]models.CollectorReport{
				"docker":   freshRep(staleAt),
				"services": freshRep(staleAt),
			},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true})
		imgResp, err := eng.Evaluate(context.Background(), models.TriageRequest{Image: "myapp:1.0"}, []TriageHostInput{{
			Host:     models.Host{ID: "h17", Hostname: "h17"},
			Snapshot: &models.Snapshot{ID: "s17", CreatedAt: staleAt, CollectedAt: staleAt, Facts: facts},
		}})
		if err != nil || imgResp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R100 #17 stale exited image verdict = %+v (err=%v), want unknown", imgResp.Hosts[0], err)
		}
		svcResp, err := eng.Evaluate(context.Background(), models.TriageRequest{Service: "myapp"}, []TriageHostInput{{
			Host:     models.Host{ID: "h17", Hostname: "h17"},
			Snapshot: &models.Snapshot{ID: "s17", CreatedAt: staleAt, CollectedAt: staleAt, Facts: facts},
		}})
		if err != nil || svcResp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R100 #17 stale inactive service verdict = %+v (err=%v), want unknown", svcResp.Hosts[0], err)
		}
	})

	t.Run("R101_2_nested_observations_checked_against_both_clocks", func(t *testing.T) {
		futureAt := now.Add(6 * time.Minute)
		absObs := &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &futureAt}
		fullID := strings.Repeat("a", 64)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h101-2", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "c101", FullID: fullID, Runtime: "docker", Name: "app", State: "running",
					PreloadObservation: absObs,
				}},
			},
			Processes: []models.ProcessInfo{{PID: 777, Comm: "sh", StartTimeTicks: 55, ExeObservation: absObs}},
			FIM:       []models.FIMEntry{{Path: ldSoPreloadPath, Exists: false, Observation: absObs}},
			CollectorReports: map[string]models.CollectorReport{
				"docker":    freshRep(now),
				"processes": freshRep(now),
				"fim":       freshRep(now),
			},
		}
		prev := map[string]models.Finding{
			"fp-ctr-preload": {RuleID: RuleContainerLdSoPreload, Category: models.CategoryDocker, Fingerprint: "fp-ctr-preload", Status: models.FindingStatusOpen, Evidence: map[string]any{"container_full_id": fullID, "container_runtime": "docker"}},
			"fp-proc-masq":   {RuleID: RuleProcessMasquerade, Category: models.CategoryRuntime, Fingerprint: "fp-proc-masq", Status: models.FindingStatusOpen, Evidence: map[string]any{"pid": 777, "start_time_ticks": uint64(55)}},
			"fp-fim-preload": {RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM, Fingerprint: "fp-fim-preload", Status: models.FindingStatusOpen, Evidence: map[string]any{"path": ldSoPreloadPath}},
		}
		res := AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, prev, CarryForwardOptions{
			Host:               models.Host{ID: "h101-2", Hostname: "h101-2"},
			ReferenceNow:       futureAt,
			IngestReferenceNow: now,
			CheckFreshness:     true,
		})
		if len(res.Findings) != 3 {
			t.Fatalf("R101 #2 future nested observations resolved findings at +6m: got %d want 3 (%+v)", len(res.Findings), res.Findings)
		}
	})

	t.Run("R101_6_docker_vs_pkg_digest_conflict_blocks_distro_inference", func(t *testing.T) {
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h101-6", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Docker: models.DockerPosture{
				Available:  true,
				Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:latest", ImageDigest: "sha256:bbb", State: "running"}},
			},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerID: "c1", ContainerName: "app", Image: "app:latest", ImageDigest: "sha256:aaa", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
				{ContainerID: "c1", ContainerName: "app", Image: "app:latest", ImageDigest: "sha256:aaa", Name: "libc6", Version: "2.39-0ubuntu8", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           freshRep(now),
				"container_packages": freshRep(now),
				"docker":             freshRep(now),
			},
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10106", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian", Introduced: "0", Fixed: "2.0"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h101-6", Hostname: "h101-6", Distro: "ubuntu", DistroVersion: "24.04"},
			Snapshot: &models.Snapshot{ID: "s101-6", CreatedAt: now, CollectedAt: now, Facts: facts},
		}})
		if err != nil || tr.Hosts[0].Verdict == models.VerdictNotAffected || len(tr.Hosts[0].MatchedAssets) == 0 {
			t.Fatalf("R101 #6 docker/package digest conflict allowed Ubuntu inference: err=%v res=%+v", err, tr.Hosts[0])
		}
	})

	t.Run("R101_7_same_version_collapsed_rows_preserve_head_fp", func(t *testing.T) {
		host := models.Host{ID: "h", Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"}
		v := []Vulnerability{{ID: "DSA-R101-7", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10107"}, Fixed: "3.0"}}
		for _, tc := range []struct {
			name string
			pkgs []models.PackageInfo
		}{
			{
				name: "mixed_arch_i386_first",
				pkgs: []models.PackageInfo{
					{Name: "widget", Version: "1.0", Arch: "i386", Ecosystem: "Debian", Manager: "dpkg"},
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				},
			},
			{
				name: "same_arch_amd64",
				pkgs: []models.PackageInfo{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"},
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				facts := models.SnapshotFacts{
					EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
					Host:                  models.HostMetadata{Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"},
					Packages:              tc.pkgs,
					CollectorReports:      map[string]models.CollectorReport{"packages": freshRep(now), "host": freshRep(now)},
				}
				a := New(&r73StubBatchReporter{
					out: map[string][]Vulnerability{"widget@1.0": v},
					report: OSVBatchReport{
						OSVEvaluated: true,
						PerPackage: []OSVPackageAdvisoryOutcome{
							{Name: "widget", Version: "1.0", Arch: tc.pkgs[0].Arch, Ecosystem: "Debian:12", Vulns: v},
							{Name: "widget", Version: "1.0", Arch: tc.pkgs[1].Arch, Ecosystem: "Debian:12", Vulns: v},
						},
					},
				})
				res := a.AnalyzeWithOptions(context.Background(), "ws1", host, models.Snapshot{ID: "s101-7", CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now})
				var fp string
				for _, f := range res.Findings {
					if f.RuleID == RuleCVEPackage {
						fp = f.Fingerprint
					}
				}
				if fp != "2f3401dff26bd54371909ee6" {
					t.Fatalf("R101 #7 %s fingerprint = %q, want HEAD 2f3401dff26bd54371909ee6", tc.name, fp)
				}
			})
		}
	})

	t.Run("R101_8_triage_both_clocks_and_untimestamped_host", func(t *testing.T) {
		ingestAt := now.Add(-6 * time.Minute)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h101-8", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.8"}},
			CollectorReports:      map[string]models.CollectorReport{"packages": freshRep(now)},
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10108", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.1"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
			Host:     models.Host{ID: "h101-8", Hostname: "h101-8", Distro: "debian", DistroVersion: "12"},
			Snapshot: &models.Snapshot{ID: "s101-8", CreatedAt: ingestAt, CollectedAt: ingestAt, Facts: facts},
		}})
		if err != nil || tr.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R101 #8 future-at-ingest empty packages yielded not_affected at +6m: err=%v res=%+v", err, tr.Hosts[0])
		}
		legacyUntimestampedHost := models.SnapshotFacts{
			Host:             models.HostMetadata{Hostname: "h101-8u", IPs: []string{"198.51.100.8"}},
			CollectorReports: map[string]models.CollectorReport{"host": {Status: models.CollectorStatusComplete, Authoritative: true}},
		}
		if hostIPInventoryVerified(legacyUntimestampedHost, now) {
			t.Fatal("R101 #8 untimestamped explicit legacy host report verified IP inventory")
		}
	})

	t.Run("R101_9_reachability_masks_stale_starts_and_triage_trunc_carried", func(t *testing.T) {
		baseFacts := func() models.SnapshotFacts {
			return models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{Hostname: "h101-9", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.9"}},
				Packages:              []models.PackageInfo{{Name: "libssl3", Version: "3.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Processes:             []models.ProcessInfo{{PID: 901, Comm: "nginx", StartTimeTicks: 88}},
				Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 901, Process: "nginx", Public: true}},
				LoadedLibraries:       []models.LoadedLibrary{{PID: 901, ProcessStart: 88, Device: "fd:01", Inode: 1009, SONAME: "libssl.so.3", PackageName: "libssl3", Version: "3.0.1", Architecture: "amd64", Provenance: "dpkg_owner"}},
				Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
				CollectorReports: map[string]models.CollectorReport{
					"packages":         freshRep(now),
					"ports":            freshPortsRep(now),
					"processes":        freshRep(now),
					"loaded_libraries": freshRep(now),
					"host":             freshRep(now),
					"firewall":         freshRep(now),
				},
			}
		}
		a := New(&r73StubBatchReporter{
			out:    map[string][]Vulnerability{"libssl3@3.0.1": {{ID: "DSA-R101-9", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-10109"}, Fixed: "3.0.2"}}},
			report: OSVBatchReport{OSVEvaluated: true},
		})
		resCarriedPkg := a.AnalyzeWithOptions(context.Background(), "ws1", models.Host{ID: "h101-9", Hostname: "h101-9", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "s101-9", CreatedAt: now, CollectedAt: now, Facts: baseFacts()}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: now, CarriedCollectors: map[string]bool{"packages": true}})
		for _, f := range resCarriedPkg.Findings {
			if f.RuleID == RuleCVEPackage && f.Reachability != nil && f.Reachability.State == models.Reachable {
				t.Fatalf("R101 #9 CarriedCollectors[packages]=true yielded reachable: %+v", f.Reachability)
			}
		}
		fStalePortStart := baseFacts()
		pr := fStalePortStart.CollectorReports["ports"]
		pr.StartedAt = now.Add(-48 * time.Hour)
		fStalePortStart.CollectorReports["ports"] = pr
		dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s101-9p", CreatedAt: now, CollectedAt: now, Facts: fStalePortStart}, PackageName: "libssl3", PackageVersion: "3.0.1", Architecture: "amd64", Now: now})
		if dec.HighestStage == models.ReachabilityStageExposed {
			t.Fatalf("R101 #9 48h-old ports StartedAt yielded exposed: %+v", dec)
		}
		adv := models.TriageAdvisory{
			ID: "CVE-2026-10109", Severity: models.SeverityHigh, AttackVector: "network", Source: "static",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "libssl3", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.0.2"}},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{adv.ID: adv}})
		for _, kind := range []string{"truncated_complete", "carried_marked"} {
			fLib := baseFacts()
			lr := fLib.CollectorReports["loaded_libraries"]
			if kind == "truncated_complete" {
				lr.Truncated = true
			} else {
				lr.Status = models.CollectorStatusPartial
				lr.Authoritative = false
				lr.Observation = &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now, Detail: models.FormatCarriedInventoryDetail("s0", now)}
			}
			fLib.CollectorReports["loaded_libraries"] = lr
			tr, err := eng.Evaluate(context.Background(), models.TriageRequest{CVEID: adv.ID}, []TriageHostInput{{
				Host:     models.Host{ID: "h101-9", Hostname: "h101-9", Distro: "debian", DistroVersion: "12"},
				Snapshot: &models.Snapshot{ID: "s101-9-" + kind, CreatedAt: now, CollectedAt: now, Facts: fLib},
			}})
			if err != nil || tr.Hosts[0].Verdict == models.VerdictExploitableNow {
				t.Fatalf("R101 #9 %s loaded_libraries yielded exploitable_now: err=%v res=%+v", kind, err, tr.Hosts[0])
			}
		}
	})

	t.Run("R101_10_11_graph_filters_unverified_canary_and_stale_ssh", func(t *testing.T) {
		staleAt := now.Add(-1 * time.Hour)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h101-10", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.10"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 10, Process: "sshd", Public: true}},
			SSH:                   models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes", EffectiveObserved: true},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"ports":    freshPortsRep(staleAt),
				"ssh":      freshRep(now),
				"host":     freshRep(now),
				"firewall": freshRep(now),
			},
		}
		open := []models.Finding{
			{ID: "f-canary", HostID: "h101-10", RuleID: RuleRuntimeCanaryAccess, Category: models.CategoryRuntime, Status: models.FindingStatusOpen, Severity: models.SeverityCritical, Title: "Canary accessed", Evidence: map[string]any{"evidence_unverified": true}},
			{ID: "f-ssh", HostID: "h101-10", RuleID: RuleSSHRootLogin, Category: models.CategorySSH, Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Service: "ssh"},
		}
		graph := BuildHostRiskExplanation(GraphHostInput{Host: models.Host{ID: "h101-10", Hostname: "h101-10", IPs: []string{"198.51.100.10"}}, Snapshot: &models.Snapshot{ID: "s101-10", CreatedAt: now, CollectedAt: now, Facts: facts}, Findings: open}, GraphOptions{Now: now})
		for _, p := range graph.AttackPaths {
			if p.Kind == models.AttackPathActiveIntrusion || strings.Contains(strings.ToLower(p.Title), "ssh") {
				t.Fatalf("R101 #10/#11 graph emitted path from unverified canary or stale SSH listener: %+v", p)
			}
		}
	})

	t.Run("R101_12_stale_listener_port_and_service_triage_unknown", func(t *testing.T) {
		staleAt := now.Add(-1 * time.Hour)
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h101-12", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 443, PID: 12, Process: "nginx"}},
			CollectorReports:      map[string]models.CollectorReport{"ports": freshPortsRep(staleAt)},
		}
		eng := NewTriageEngine(TriageOptions{OfflineOnly: true})
		pResp, err := eng.Evaluate(context.Background(), models.TriageRequest{Port: 443}, []TriageHostInput{{
			Host:     models.Host{ID: "h101-12", Hostname: "h101-12"},
			Snapshot: &models.Snapshot{ID: "s101-12", CreatedAt: staleAt, CollectedAt: staleAt, Facts: facts},
		}})
		if err != nil || pResp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R101 #12 stale port 443 verdict = %+v (err=%v), want unknown", pResp.Hosts[0], err)
		}
		sResp, err := eng.Evaluate(context.Background(), models.TriageRequest{Service: "nginx"}, []TriageHostInput{{
			Host:     models.Host{ID: "h101-12", Hostname: "h101-12"},
			Snapshot: &models.Snapshot{ID: "s101-12", CreatedAt: staleAt, CollectedAt: staleAt, Facts: facts},
		}})
		if err != nil || sResp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R101 #12 stale service nginx listener verdict = %+v (err=%v), want unknown", sResp.Hosts[0], err)
		}
	})
}
