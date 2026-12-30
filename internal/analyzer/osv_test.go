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
	var batchCalls atomic.Int32
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var maxQueries atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		active := inFlight.Add(1)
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
		time.Sleep(40 * time.Millisecond)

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
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("batch calls = %d, want 2", got)
	}
	if got := detailCalls.Load(); got != osvDetailLimit {
		t.Fatalf("detail calls = %d, want %d", got, osvDetailLimit)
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

	cached, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("cached QueryBatch error: %v", err)
	}
	if len(cached) != len(pkgs) {
		t.Fatalf("cached vulns = %d packages, want %d", len(cached), len(pkgs))
	}
	if got := batchCalls.Load(); got != 2 {
		t.Fatalf("cached batch calls = %d, want 2", got)
	}
	if got := detailCalls.Load(); got != osvDetailLimit {
		t.Fatalf("cached detail calls = %d, want %d", got, osvDetailLimit)
	}
}

func TestOSVQueryBatchParallelFailure(t *testing.T) {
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
	if osvEcosystemMatches("Red Hat:Enterprise Linux:8", "Red Hat:Enterprise Linux:9") {
		t.Fatal("Red Hat 8 and Red Hat 9 ecosystems matched")
	}
	if !osvEcosystemMatches("Red Hat:Enterprise Linux:9", "Red Hat:enterprise_linux:9::appstream") {
		t.Fatal("Red Hat 9 ecosystem variants did not match")
	}
}

func TestOSVOpenRangeMatchesAnyEpochWithoutFix(t *testing.T) {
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
	v := osvVuln{Severity: []osvSeverityScore{{Type: "Ubuntu", Score: "low"}}}
	if got := osvSeverity(v); got != models.SeverityLow {
		t.Fatalf("osvSeverity = %q, want low", got)
	}
}

func TestEPSSBatchCircuitBreakerShortCircuitsAfterThreeFailures(t *testing.T) {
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
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("batch flight waiters for %+v did not reach %d", key, want)
}

func waitForNoOSVBatchFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.mu.RLock()
		n := len(client.pkgInFlight)
		client.mu.RUnlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("OSV batch flights did not drain")
}

func TestOSVQueryBatchCoalescesColdMisses(t *testing.T) {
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
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("detail flight waiters for %q did not reach %d", key, want)
}

func waitForNoDetailFlights(t *testing.T, client *OSVClient) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		client.detailFlights.mu.Lock()
		n := len(client.detailFlights.calls)
		client.detailFlights.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("detail flights did not drain")
}

func TestOSVDetailCoalescingAndCancellation(t *testing.T) {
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

func TestOSVBatchReportDetailCapVsFixUnknown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "capped-pkg" {
					list := make([]map[string]any, 105)
					for j := range list {
						list[j] = map[string]any{"id": fmt.Sprintf("OSV-CAP-%03d", j)}
					}
					results[i] = map[string]any{"vulns": list}
				} else {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id":                "OSV-FIX-UNKNOWN",
						"summary":           "known advisory without affected ranges",
						"aliases":           []string{"CVE-2026-5555"},
						"database_specific": map[string]any{"severity": "HIGH"},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		default:
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                id,
				"summary":           "detail",
				"aliases":           []string{"CVE-2026-6666"},
				"database_specific": map[string]any{"severity": "LOW"},
			})
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	fixUnknownPkg := []models.PackageInfo{{Name: "ordinary-pkg", Version: "1.0", Ecosystem: "Debian:12"}}
	_, fixReport, err := client.QueryBatchReport(context.Background(), fixUnknownPkg)
	if err != nil {
		t.Fatalf("FixUnknown QueryBatchReport: %v", err)
	}
	if !fixReport.DetailsTruncated || fixReport.DetailCapTruncated || fixReport.Incomplete() {
		t.Fatalf("ordinary FixUnknown report = (DetailsTruncated=%v, DetailCapTruncated=%v, Incomplete=%v), want true/false/false",
			fixReport.DetailsTruncated, fixReport.DetailCapTruncated, fixReport.Incomplete())
	}

	cappedPkg := []models.PackageInfo{{Name: "capped-pkg", Version: "1.0", Ecosystem: "Debian:12"}}
	_, capMissReport, err := client.QueryBatchReport(context.Background(), cappedPkg)
	if err != nil {
		t.Fatalf("capped QueryBatchReport miss: %v", err)
	}
	if !capMissReport.DetailCapTruncated || !capMissReport.Incomplete() {
		t.Fatalf("capped miss report = (DetailCapTruncated=%v, Incomplete=%v), want true/true", capMissReport.DetailCapTruncated, capMissReport.Incomplete())
	}
	_, capHitReport, err := client.QueryBatchReport(context.Background(), cappedPkg)
	if err != nil {
		t.Fatalf("capped QueryBatchReport hit: %v", err)
	}
	if !capHitReport.DetailCapTruncated || !capHitReport.Incomplete() {
		t.Fatalf("capped cache-hit report = (DetailCapTruncated=%v, Incomplete=%v), want true/true", capHitReport.DetailCapTruncated, capHitReport.Incomplete())
	}
}

func TestOSVRefreshDetachesInFlightAndCachesConcurrentDetails(t *testing.T) {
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

	// Queued 7th ordinary detail worker must not populate rawDetails after ClearCache.
	started := make(chan struct{}, osvDetailWorkers)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	var seventhHit atomic.Bool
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
				seventhHit.Store(true)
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
	if seventhHit.Load() {
		t.Fatal("queued 7th ordinary detail worker executed HTTP fetch after ClearCache")
	}
	qClient.mu.RLock()
	_, cached := qClient.rawDetails.entries[fmt.Sprintf("OSV-2026-Q%d", osvDetailWorkers+1)]
	qClient.mu.RUnlock()
	if cached {
		t.Fatal("queued 7th ordinary detail worker populated rawDetails after ClearCache")
	}
}

func TestCarryForwardPassCNoCaseSuppressionTransferAndZypperZeroEpoch(t *testing.T) {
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

func TestOSVPerPackageIsolationBundleExplicitLowAndDeterminism(t *testing.T) {
	// Subtest 1: Bundle-only CVEs preserved in both out and PerPackage, explicit LOW beats defaulted MEDIUM, and plain QueryBatch keeps ecosystem siblings.
	t.Run("bundle_and_explicit_low", func(t *testing.T) {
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
			resp := osvBatchResponse{Results: make([]osvBatchResult, len(req.Queries))}
			for i, q := range req.Queries {
				switch q.Package.Name {
				case "pkg-explicit-low":
					resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID:               "ghsa-r48-low",
						Summary:          "explicit low inline",
						Aliases:          []string{"CVE-2026-4820"},
						DatabaseSpecific: map[string]any{"severity": "LOW"},
					}}}
				case "pkg-default-med":
					resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
						ID:      "GHSA-R48-LOW",
						Summary: "unscored inline",
						Aliases: []string{"CVE-2026-4821"},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		}))
		defer srv.Close()

		client := NewOSVClient(srv.URL, srv.Client())
		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{
				ID:      "GHSA-R48-LOW",
				Summary: "bundle default severity",
				Aliases: []string{"CVE-2026-BUNDLE"},
				Source:  "osv",
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "pkg-explicit-low", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
				}},
			},
			{
				ID:       "CVE-2026-4988",
				Summary:  "ubuntu sibling only",
				Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "shared-name", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
				}},
			},
		}}
		bundle.index()
		client.SetOfflineBundle(bundle, false)

		pkgLow := models.PackageInfo{Name: "pkg-explicit-low", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgDef := models.PackageInfo{Name: "pkg-default-med", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgLow, pkgDef})
		if err != nil {
			t.Fatalf("joint QueryBatchReport: %v", err)
		}
		wantAliases := []string{"CVE-2026-4820", "CVE-2026-BUNDLE"}
		gotOut := out["pkg-explicit-low@1.0"]
		if len(gotOut) != 1 || gotOut[0].Severity != models.SeverityLow || fmt.Sprint(gotOut[0].Aliases) != fmt.Sprint(wantAliases) {
			t.Fatalf("out[pkg-explicit-low@1.0] = %+v, want LOW + aliases %v", gotOut, wantAliases)
		}
		var perPkgLow *OSVPackageAdvisoryOutcome
		for i := range rep.PerPackage {
			if rep.PerPackage[i].Name == "pkg-explicit-low" {
				perPkgLow = &rep.PerPackage[i]
			}
		}
		if perPkgLow == nil || len(perPkgLow.Vulns) != 1 || perPkgLow.Vulns[0].Severity != models.SeverityLow || fmt.Sprint(perPkgLow.Vulns[0].Aliases) != fmt.Sprint(wantAliases) {
			t.Fatalf("PerPackage[pkg-explicit-low] = %+v, want LOW + aliases %v", perPkgLow, wantAliases)
		}
		sibOut, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{
			{Name: "shared-name", Version: "1.0", Ecosystem: "Alpine:v3.20"},
			{Name: "shared-name", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		})
		if err != nil || len(sibOut["shared-name@1.0"]) != 1 || sibOut["shared-name@1.0"][0].ID != "CVE-2026-4988" {
			t.Fatalf("plain bundle QueryBatch dropped later ecosystem sibling: %+v err=%v", sibOut, err)
		}
	})

	// Subtest 2: Many duplicate inline copies within one package deduplicate with conservative fixed version and full sorted aliases.
	t.Run("duplicate_inline_dedup_and_conservative_fix", func(t *testing.T) {
		const dupCount = 300
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			copies := make([]osvVuln, dupCount)
			for i := range dupCount {
				fixed := "2.0"
				if i == dupCount-1 {
					fixed = "3.0"
				}
				copies[i] = osvVuln{
					ID:               "GHSA-R48-DUP",
					Summary:          "duplicate inline advisory",
					Aliases:          []string{fmt.Sprintf("CVE-2026-%04d", dupCount-i)},
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
					Affected: []osvAffected{{
						Package: osvAffectedPackage{Name: "dup-pkg", Ecosystem: "Ubuntu:24.04"},
						Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: fixed}}}},
					}},
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{Vulns: copies}}})
		}))
		defer srv.Close()

		client := NewOSVClient(srv.URL, srv.Client())
		pkg := models.PackageInfo{Name: "dup-pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("QueryBatchReport dup inline: %v", err)
		}
		got := out["dup-pkg@1.0"]
		if len(got) != 1 {
			t.Fatalf("expected 1 deduplicated vuln, got %d", len(got))
		}
		if got[0].Fixed != "3.0" || got[0].FixUnknown {
			t.Fatalf("expected conservative Fixed=3.0 FixUnknown=false, got Fixed=%q FixUnknown=%v", got[0].Fixed, got[0].FixUnknown)
		}
		if len(got[0].Aliases) != dupCount {
			t.Fatalf("unexpected sorted alias union len=%d, want %d", len(got[0].Aliases), dupCount)
		}
		if got[0].Aliases[0] != "CVE-2026-0001" || got[0].Aliases[dupCount-1] != fmt.Sprintf("CVE-2026-%04d", dupCount) {
			t.Fatalf("unexpected sorted alias bounds first=%q last=%q", got[0].Aliases[0], got[0].Aliases[len(got[0].Aliases)-1])
		}
		if len(rep.PerPackage) != 1 || len(rep.PerPackage[0].Vulns) != 1 {
			t.Fatalf("unexpected PerPackage: %+v", rep.PerPackage)
		}
	})

	// Subtest 3: Per-package isolation (failed/paginated/nonmatching sibling B never mutates A), failed duplicate minimal aliases & spelling,
	// deterministic Summary vs Details, single-package bundle duplicate empty-alias normalization, and plain vs report multi-arch bundle parity.
	t.Run("isolation_determinism_and_bundle_parity", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				resp := osvBatchResponse{Results: make([]osvBatchResult, len(req.Queries))}
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "iso-a":
						resp.Results[i] = osvBatchResult{Vulns: []osvVuln{{
							ID: "GHSA-ISO-X", Summary: "clean low", Aliases: []string{"CVE-2026-5001"},
							DatabaseSpecific: map[string]any{"severity": "LOW"},
						}}}
					case "iso-b":
						resp.Results[i] = osvBatchResult{
							NextPageToken: "more",
							Vulns: []osvVuln{
								{
									ID: "GHSA-ISO-X", Summary: "failed crit", Aliases: []string{"CVE-2026-5002"},
									DatabaseSpecific: map[string]any{"severity": "CRITICAL"},
								},
								{ID: "test-y", Aliases: []string{"D1"}},
								{ID: "TEST-Y", Aliases: []string{"D2"}},
							},
						}
					case "det-fwd":
						resp.Results[i] = osvBatchResult{Vulns: []osvVuln{
							{ID: "ghsa-det-case"},
							{ID: "GHSA-DET-CASE"},
							{ID: "GHSA-DET-SUM", Summary: "z summary", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
							{ID: "GHSA-DET-SUM", Details: "a details", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
						}}
					case "det-rev":
						resp.Results[i] = osvBatchResult{Vulns: []osvVuln{
							{ID: "GHSA-DET-CASE"},
							{ID: "ghsa-det-case"},
							{ID: "GHSA-DET-SUM", Details: "a details", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
							{ID: "GHSA-DET-SUM", Summary: "z summary", DatabaseSpecific: map[string]any{"severity": "HIGH"}},
						}}
					}
				}
				_ = json.NewEncoder(w).Encode(resp)
			case "/v1/vulns/GHSA-DET-CASE":
				_ = json.NewEncoder(w).Encode(osvVuln{ID: "GHSA-DET-CASE", Summary: "canonical uppercase", DatabaseSpecific: map[string]any{"severity": "LOW"}})
			default:
				http.Error(w, "not found", http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := NewOSVClient(srv.URL, srv.Client())
		pkgA := models.PackageInfo{Name: "iso-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgB := models.PackageInfo{Name: "iso-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		outCold, _, _ := c.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA, pkgB})
		if len(outCold["iso-a@1.0"]) != 1 || outCold["iso-a@1.0"][0].Severity != models.SeverityLow {
			t.Fatalf("failed/paginated iso-b contaminated clean iso-a: %+v", outCold["iso-a@1.0"])
		}
		var foundFailedMin *Vulnerability
		for i := range outCold["iso-b@1.0"] {
			if strings.EqualFold(outCold["iso-b@1.0"][i].ID, "TEST-Y") {
				foundFailedMin = &outCold["iso-b@1.0"][i]
			}
		}
		if foundFailedMin == nil || foundFailedMin.ID != "TEST-Y" || fmt.Sprint(foundFailedMin.Aliases) != "[D1 D2]" {
			t.Fatalf("failed duplicate minimal entry = %+v, want ID=TEST-Y Aliases=[D1 D2]", foundFailedMin)
		}

		cFwd := NewOSVClient(srv.URL, srv.Client())
		cRev := NewOSVClient(srv.URL, srv.Client())
		outFwd, repFwd, errFwd := cFwd.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "det-fwd", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		outRev, repRev, errRev := cRev.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "det-rev", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if errFwd != nil || errRev != nil || repFwd.DetailFetchFailed || repRev.DetailFetchFailed {
			t.Fatalf("case-variant minimal detail lookup failed: fwd=(%v,%+v) rev=(%v,%+v)", errFwd, repFwd, errRev, repRev)
		}
		var sumFwd, sumRev string
		for _, v := range outFwd["det-fwd@1.0"] {
			if v.ID == "GHSA-DET-SUM" {
				sumFwd = v.Summary
			}
		}
		for _, v := range outRev["det-rev@1.0"] {
			if v.ID == "GHSA-DET-SUM" {
				sumRev = v.Summary
			}
		}
		if sumFwd != "a details" || sumRev != "a details" {
			t.Fatalf("Summary vs Details order-dependent: fwd=%q rev=%q, want \"a details\"", sumFwd, sumRev)
		}

		// Single-package bundle duplicate with empty aliases must still normalize [Z A Z] -> [A Z],
		// and plain vs report queries must produce identical coarse fixed versions across multi-arch siblings.
		b := &OfflineBundle{Advisories: []models.TriageAdvisory{
			{
				ID: "CVE-2026-5050", Summary: "dup1", Severity: models.SeverityHigh,
				Aliases: []string{"Z", "A", "Z"},
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.0"},
					{Name: "dup-b", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "1.0_alpha1"},
				},
			},
			{
				ID: "CVE-2026-5050", Summary: "dup2", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.0"},
				},
			},
		}}
		b.index()
		singleOut, err := b.QueryBatch(context.Background(), []models.PackageInfo{{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:24.04"}})
		if err != nil || len(singleOut["dup-b@0.5"]) != 1 || fmt.Sprint(singleOut["dup-b@0.5"][0].Aliases) != "[A Z]" {
			t.Fatalf("single-package bundle duplicate alias normalization failed: %+v err=%v", singleOut["dup-b@0.5"], err)
		}
		tri := []models.PackageInfo{
			{Name: "dup-b", Version: "0.5", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
			{Name: "dup-b", Version: "0.5", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
			{Name: "dup-b", Version: "0.5", Arch: "arm64", Ecosystem: "Ubuntu:24.04"},
		}
		bCache := NewOfflineBundleMatchCache()
		plainOut, err := b.queryBatchWithCache(context.Background(), tri, nil, 1)
		if err != nil {
			t.Fatalf("plain tri bundle: %v", err)
		}
		reportOut, reportOutcomes, _, err := b.queryBatchReportWithCache(context.Background(), tri, nil, 1)
		if err != nil {
			t.Fatalf("report tri bundle: %v", err)
		}
		if plainOut["dup-b@0.5"][0].Fixed != reportOut["dup-b@0.5"][0].Fixed || !plainOut["dup-b@0.5"][0].FixUnknown {
			t.Fatalf("plain vs report multi-arch mixed-eco fixed diverged: plain=%+v report=%+v", plainOut["dup-b@0.5"], reportOut["dup-b@0.5"])
		}
		revTwo := []models.PackageInfo{tri[1], tri[0]}
		revOut, err := b.queryBatchWithCache(context.Background(), revTwo, nil, 1)
		if err != nil || revOut["dup-b@0.5"][0].Fixed != plainOut["dup-b@0.5"][0].Fixed || !revOut["dup-b@0.5"][0].FixUnknown {
			t.Fatalf("reversed mixed-eco bundle fixed=%+v != forward=%+v (err=%v)", revOut["dup-b@0.5"], plainOut["dup-b@0.5"], err)
		}
		var sawUbuntuFix, sawAlpineFix bool
		for _, oc := range reportOutcomes {
			if strings.EqualFold(oc.Ecosystem, "Ubuntu:24.04") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "1.0" && !oc.Vulns[0].FixUnknown {
				sawUbuntuFix = true
			}
			if strings.EqualFold(oc.Ecosystem, "Alpine:v3.20") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "1.0_alpha1" && !oc.Vulns[0].FixUnknown {
				sawAlpineFix = true
			}
		}
		if !sawUbuntuFix || !sawAlpineFix {
			t.Fatalf("per-package exact fixes lost: %+v", reportOutcomes)
		}
		_, _ = b.queryBatchWithCache(context.Background(), []models.PackageInfo{tri[1]}, bCache, 1)
		partWarmB, err := b.queryBatchWithCache(context.Background(), tri[:2], bCache, 1)
		if err != nil || partWarmB["dup-b@0.5"][0].Fixed != plainOut["dup-b@0.5"][0].Fixed {
			t.Fatalf("partially warm bundle fixed=%+v != cold fixed=%+v (err=%v)", partWarmB["dup-b@0.5"], plainOut["dup-b@0.5"], err)
		}

		// Capped minimal ID 101 in a refresh must invalidate cached package B and GetAdvisory(X) without exceeding detail cap.
		var sevX atomic.Value
		sevX.Store("LOW")
		var detailFetches atomic.Int32
		capSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				res := make([]osvBatchResult, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "cap-a" {
						vulns := make([]osvVuln, 0, osvDetailLimit+1)
						for j := 0; j < osvDetailLimit; j++ {
							vulns = append(vulns, osvVuln{ID: fmt.Sprintf("OSV-CAP-%03d", j)})
						}
						vulns = append(vulns, osvVuln{ID: "OSV-CAP-X"})
						res[i] = osvBatchResult{Vulns: vulns}
					} else {
						res[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-CAP-X"}}}
					}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
			default:
				id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				detailFetches.Add(1)
				sev := "MEDIUM"
				if id == "OSV-CAP-X" {
					sev = sevX.Load().(string)
				}
				_ = json.NewEncoder(w).Encode(osvVuln{ID: id, Summary: "detail", DatabaseSpecific: map[string]any{"severity": sev}})
			}
		}))
		defer capSrv.Close()
		capClient := NewOSVClient(capSrv.URL, capSrv.Client())
		pkgCapB := []models.PackageInfo{{Name: "cap-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		pkgCapA := []models.PackageInfo{{Name: "cap-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}
		if _, _, err := capClient.QueryBatchReport(context.Background(), pkgCapB); err != nil {
			t.Fatalf("prime cap-b: %v", err)
		}
		if adv, err := capClient.GetAdvisory(context.Background(), "OSV-CAP-X"); err != nil || adv.Severity != models.SeverityLow {
			t.Fatalf("prime GetAdvisory = (%+v, %v), want LOW", adv, err)
		}
		sevX.Store("CRITICAL")
		detailFetches.Store(0)
		_, repCapA, err := capClient.RefreshBatchReport(context.Background(), pkgCapA)
		if err != nil || !repCapA.DetailCapTruncated {
			t.Fatalf("refresh cap-a = (%+v, %v), want DetailCapTruncated=true", repCapA, err)
		}
		if gotFetches := int(detailFetches.Load()); gotFetches > osvDetailLimit {
			t.Fatalf("refresh cap-a fetched %d details, exceeds cap %d", gotFetches, osvDetailLimit)
		}
		outCapB, repCapB, err := capClient.QueryBatchReport(context.Background(), pkgCapB)
		if err != nil || repCapB.Incomplete() || len(outCapB["cap-b@1.0"]) != 1 || outCapB["cap-b@1.0"][0].Severity != models.SeverityCritical {
			t.Fatalf("post-capped-refresh cap-b = (%+v, %+v, %v), want CRITICAL", outCapB["cap-b@1.0"], repCapB, err)
		}
		if adv, err := capClient.GetAdvisory(context.Background(), "OSV-CAP-X"); err != nil || adv.Severity != models.SeverityCritical {
			t.Fatalf("post-capped-refresh GetAdvisory = (%+v, %v), want CRITICAL", adv, err)
		}

		// Offline bundle plain and report queries must retain compatible third-party alias matches alongside official tuples.
		tpBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-TP-ALIAS", Summary: "alias match", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "openssl", Ecosystem: "Ubuntu:24.04", Versions: []string{"2.0"}},
				{Name: "libssl3", Ecosystem: "", Versions: []string{"1.0"}},
			},
		}}}
		tpBundle.index()
		tpPkgs := []models.PackageInfo{
			{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "Ubuntu"},
			{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "lp-ppa-test"},
		}
		tpPlain, err := tpBundle.QueryBatch(context.Background(), tpPkgs)
		if err != nil {
			t.Fatalf("tpPlain QueryBatch: %v", err)
		}
		tpRepOut, tpOutcomes, _, err := tpBundle.QueryBatchReport(context.Background(), tpPkgs)
		if err != nil {
			t.Fatalf("tpRep QueryBatchReport: %v", err)
		}
		if len(tpPlain["openssl@1.0"]) != 1 || len(tpRepOut["openssl@1.0"]) != 1 || len(tpOutcomes) != 1 || len(tpOutcomes[0].Vulns) != 1 {
			t.Fatalf("third-party plain/report parity failed: plain=%+v repOut=%+v outcomes=%+v", tpPlain, tpRepOut, tpOutcomes)
		}

		// Public CarryForwardUnverifiedFindings wrapper must clear stale suppression state when shifting a fingerprint.
		supHost := models.Host{ID: "sup-clear-host", Hostname: "sup-clear-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		supPrevFP := Fingerprint(supHost.ID, RuleCVEPackage, "package", "openssl", "ubuntu:24.04")
		supObj := models.Suppression{ID: "sup-upper", WorkspaceID: models.DefaultWorkspaceID, HostID: supHost.ID, Fingerprint: supPrevFP}
		supPrev := map[string]models.Finding{
			supPrevFP: {
				Fingerprint: supPrevFP,
				HostID:      supHost.ID,
				RuleID:      RuleCVEPackage,
				Category:    models.CategoryCVE,
				Status:      models.FindingStatusSuppressed,
				Suppression: &supObj,
				Evidence:    map[string]any{"package": "OpenSSL", "version": "1.0", "ecosystem": "Ubuntu:24.04"},
			},
		}
		supFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		}
		supAn := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"openssl@1.0": {{ID: "USN-2026-CLR", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7201"}}},
		}})
		supRes := supAn.Analyze(context.Background(), models.DefaultWorkspaceID, supHost, models.Snapshot{ID: "s-clr", HostID: supHost.ID, Facts: supFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{supObj})
		CarryForwardUnverifiedFindings(&supRes, supFacts, supPrev, false, false)
		var shiftedCVE *models.Finding
		for i := range supRes.Findings {
			if supRes.Findings[i].RuleID == RuleCVEPackage {
				shiftedCVE = &supRes.Findings[i]
				break
			}
		}
		if shiftedCVE == nil || shiftedCVE.Fingerprint == supPrevFP || shiftedCVE.Status != models.FindingStatusOpen || shiftedCVE.Suppression != nil {
			t.Fatalf("public CarryForwardUnverifiedFindings left stale suppression on shifted finding: %+v", shiftedCVE)
		}

		// Delayed minimal response carrying a retired batch alias must not cache after a newer refresh retires it.
		alInFlight := make(chan struct{})
		alRelease := make(chan struct{})
		var alReleaseOnce sync.Once
		unlockAl := func() { alReleaseOnce.Do(func() { close(alRelease) }) }
		var alDelayed atomic.Bool
		alDelayed.Store(true)
		alSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/querybatch":
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "al-a" && alDelayed.CompareAndSwap(true, false) {
					close(alInFlight)
					<-alRelease
					_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{
						{Vulns: []osvVuln{{ID: "OSV-2026-AL", Aliases: []string{"CVE-2026-1001"}}}},
					}})
					return
				}
				res := make([]osvBatchResult, len(req.Queries))
				for i := range req.Queries {
					res[i] = osvBatchResult{Vulns: []osvVuln{{ID: "OSV-2026-AL"}}}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
			case "/v1/vulns/OSV-2026-AL":
				_ = json.NewEncoder(w).Encode(osvVuln{
					ID: "OSV-2026-AL", Summary: "fresh", Aliases: []string{"CVE-2026-1002"},
					DatabaseSpecific: map[string]any{"severity": "HIGH"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer alSrv.Close()
		defer unlockAl()
		alClient := NewOSVClient(alSrv.URL, alSrv.Client())
		alDone := make(chan OSVBatchReport, 1)
		go func() {
			_, rep, _ := alClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "al-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
			alDone <- rep
		}()
		<-alInFlight
		if _, _, err := alClient.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: "al-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}}); err != nil {
			t.Fatalf("refresh al-b: %v", err)
		}
		unlockAl()
		if alRep := <-alDone; !alRep.DetailFetchFailed {
			t.Fatalf("delayed minimal alias report = %+v, want DetailFetchFailed=true", alRep)
		}
		freshAlOut, freshAlRep, err := alClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "al-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil || freshAlRep.Incomplete() || len(freshAlOut["al-a@1.0"]) != 1 || fmt.Sprint(freshAlOut["al-a@1.0"][0].Aliases) != "[CVE-2026-1002]" {
			t.Fatalf("subsequent al-a query = (%+v, %+v, %v), want only [CVE-2026-1002] without retired alias", freshAlOut["al-a@1.0"], freshAlRep, err)
		}

		// Version-disambiguated historical suppression (ver:1.0) must NOT transfer to v2 after v1 is removed,
		// AND exact historical match must take precedence over different-version Pass C when package OSV is authoritative.
		verHost := models.Host{ID: "ver-hist-host", Hostname: "ver-hist-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		verFactsBoth := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
		}
		verResBoth := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
			"curl@2.0": {{ID: "USN-CURL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7302"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-vb", HostID: verHost.ID, Facts: verFactsBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var v1Hist, v2Hist models.Finding
		for _, f := range verResBoth.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
				v1Hist = f
			} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
				v2Hist = f
			}
		}
		if v1Hist.Fingerprint == "" || v2Hist.Fingerprint == "" || v1Hist.Fingerprint == v2Hist.Fingerprint {
			t.Fatalf("expected distinct v1/v2 findings: v1=%+v v2=%+v", v1Hist, v2Hist)
		}
		v1Sup := models.Suppression{ID: "sup-curl-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: verHost.ID, Fingerprint: v1Hist.Fingerprint}
		// After v1 removed and clean scan, v2 alone becoming vulnerable must NOT inherit v1's ver:1.0 suppression.
		verFactsV2Only := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		}
		verResV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@2.0": {{ID: "USN-CURL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7302"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v2", HostID: verHost.ID, Facts: verFactsV2Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
		CarryForwardUnverifiedFindingsWithOptions(&verResV2, verFactsV2Only, nil, CarryForwardOptions{
			Host: verHost, OSVEvaluated: true, Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
		})
		var gotV2 *models.Finding
		for i := range verResV2.Findings {
			if verResV2.Findings[i].RuleID == RuleCVEPackage {
				gotV2 = &verResV2.Findings[i]
			}
		}
		if gotV2 == nil || gotV2.Fingerprint == v1Hist.Fingerprint || gotV2.Status != models.FindingStatusOpen {
			t.Fatalf("v2 alone inherited v1 ver:1.0 suppression: %+v (v1FP=%s)", gotV2, v1Hist.Fingerprint)
		}
		// Replacing vulnerable v2 with vulnerable v1 alone while KernelQuerySucceeded=false must restore v1's exact historical suppression.
		verFactsV1Only := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: time.Now().UTC()},
			},
		}
		verResV1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v1", HostID: verHost.ID, Facts: verFactsV1Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
		CarryForwardUnverifiedFindingsWithOptions(&verResV1, verFactsV1Only, map[string]models.Finding{gotV2.Fingerprint: *gotV2}, CarryForwardOptions{
			Host: verHost, OSVEvaluated: true, KernelQuerySucceeded: false,
			Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
		})
		var gotV1 *models.Finding
		for i := range verResV1.Findings {
			if verResV1.Findings[i].RuleID == RuleCVEPackage {
				gotV1 = &verResV1.Findings[i]
			}
		}
		if gotV1 == nil || gotV1.Fingerprint != v1Hist.Fingerprint || gotV1.Status != models.FindingStatusSuppressed {
			t.Fatalf("returning v1 with KernelQuerySucceeded=false lost exact historical suppression: %+v (want FP=%s suppressed)", gotV1, v1Hist.Fingerprint)
		}
		// Unrelated package OSV failure (OSVFailed=true, OSVEvaluated=false, IncompleteOSVPackages={zlib}) must still let authoritative curl@1.0 restore its exact historical suppression.
		verResV1Partial := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "USN-CURL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7301"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, verHost, models.Snapshot{ID: "s-v1p", HostID: verHost.ID, Facts: verFactsV1Only}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{v1Sup})
		verResV1Partial.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(models.PackageInfo{Name: "zlib", Version: "1.0", Ecosystem: "Ubuntu:24.04"}): {}}
		CarryForwardUnverifiedFindingsWithOptions(&verResV1Partial, verFactsV1Only, map[string]models.Finding{gotV2.Fingerprint: *gotV2}, CarryForwardOptions{
			Host: verHost, OSVFailed: true, OSVEvaluated: false, KernelQuerySucceeded: false,
			Suppressions: []models.Suppression{v1Sup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{v1Hist.Fingerprint: v1Hist},
		})
		var gotV1P *models.Finding
		for i := range verResV1Partial.Findings {
			if verResV1Partial.Findings[i].RuleID == RuleCVEPackage {
				gotV1P = &verResV1Partial.Findings[i]
			}
		}
		if gotV1P == nil || gotV1P.Fingerprint != v1Hist.Fingerprint || gotV1P.Status != models.FindingStatusSuppressed {
			t.Fatalf("returning v1 with unrelated zlib OSV failure lost exact historical suppression: %+v (want FP=%s suppressed)", gotV1P, v1Hist.Fingerprint)
		}

		// Three-tuple cross-family coarse fixes (Ubuntu:22.04=2.0, Ubuntu:24.04=3.0, Alpine:v3.20=3.0) must be order-independent,
		// and hybrid offline-bundle (Ubuntu=2.0) + live OSV (Alpine=3.0) must preserve ecosystem provenance in coarse out.
		tri3Bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-5055", Summary: "tri3", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "dup-b", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"},
				{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "3.0"},
				{Name: "dup-b", Ecosystem: "Alpine:v3.20", Introduced: "0", Fixed: "3.0"},
			},
		}}}
		tri3Bundle.index()
		pU22 := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:22.04"}
		pU24 := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Ubuntu:24.04"}
		pAlp := models.PackageInfo{Name: "dup-b", Version: "0.5", Ecosystem: "Alpine:v3.20"}
		ord1, err1 := tri3Bundle.QueryBatch(context.Background(), []models.PackageInfo{pU22, pU24, pAlp})
		ord2, err2 := tri3Bundle.QueryBatch(context.Background(), []models.PackageInfo{pU22, pAlp, pU24})
		if err1 != nil || err2 != nil || len(ord1["dup-b@0.5"]) != 1 || len(ord2["dup-b@0.5"]) != 1 || !ord1["dup-b@0.5"][0].FixUnknown || !ord2["dup-b@0.5"][0].FixUnknown {
			t.Fatalf("3-tuple mixed-family coarse fix order-dependent: ord1=%+v (err=%v) ord2=%+v (err=%v)", ord1["dup-b@0.5"], err1, ord2["dup-b@0.5"], err2)
		}
		hybridBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-HYBRID", Summary: "hybrid", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dup-b", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
		}}}
		hybridSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			res := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if strings.EqualFold(q.Package.Ecosystem, "Alpine:v3.20") {
					res[i] = osvBatchResult{Vulns: []osvVuln{{
						ID: "CVE-2026-HYBRID", Summary: "hybrid",
						DatabaseSpecific: map[string]any{"severity": "HIGH"},
						Affected: []osvAffected{{
							Package: osvAffectedPackage{Name: "dup-b", Ecosystem: "Alpine:v3.20"},
							Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "3.0"}}}},
						}},
					}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		}))
		defer hybridSrv.Close()
		hybridClient := NewOSVClient(hybridSrv.URL, hybridSrv.Client())
		hybridClient.SetOfflineBundle(hybridBundle, false)
		hybOut, hybRep, err := hybridClient.QueryBatchReport(context.Background(), []models.PackageInfo{pU24, pAlp})
		if err != nil || len(hybOut["dup-b@0.5"]) != 1 || !hybOut["dup-b@0.5"][0].FixUnknown || hybOut["dup-b@0.5"][0].Fixed != "" {
			t.Fatalf("hybrid bundle+live coarse fix = (%+v, err=%v), want FixUnknown=true Fixed=\"\"", hybOut["dup-b@0.5"], err)
		}
		var hybU24OK, hybAlpOK bool
		for _, oc := range hybRep.PerPackage {
			if strings.EqualFold(oc.Ecosystem, "Ubuntu:24.04") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "2.0" && !oc.Vulns[0].FixUnknown {
				hybU24OK = true
			}
			if strings.EqualFold(oc.Ecosystem, "Alpine:v3.20") && len(oc.Vulns) == 1 && oc.Vulns[0].Fixed == "3.0" && !oc.Vulns[0].FixUnknown {
				hybAlpOK = true
			}
		}
		if !hybU24OK || !hybAlpOK {
			t.Fatalf("hybrid exact PerPackage fixes lost: %+v", hybRep.PerPackage)
		}

		// Expired hybrid bundle (airgap=false) must report Incomplete()=true and preserve prior bundle-only findings source-wide.
		expSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			res := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "other-pag" {
					res[i] = osvBatchResult{NextPageToken: "next-page"}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		}))
		defer expSrv.Close()
		expBundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-EXP-HYB", Summary: "bundle only", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
		}}}
		expClient := NewOSVClient(expSrv.URL, expSrv.Client())
		expClient.SetOfflineBundle(expBundle, false)
		expHost := models.Host{ID: "exp-hyb-host", Hostname: "exp-hyb-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		expFacts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				{Name: "other-pag", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
		}
		expRes1 := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp1", HostID: expHost.ID, Facts: expFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		prevExp := map[string]models.Finding{}
		for _, f := range expRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				prevExp[f.Fingerprint] = f
			}
		}
		if len(prevExp) != 1 {
			t.Fatalf("expected 1 bundle-only finding before expiry, got %d", len(prevExp))
		}
		expClient.SetOfflineBundleValidator(func() bool { return false })
		expClient.ClearCache()
		// Expiry-only case (no other-pag pagination) must independently report Incomplete()=true and preserve the prior finding.
		expOnlyFacts := expFacts
		expOnlyFacts.Packages = expFacts.Packages[:1]
		_, expOnlyRep, err := expClient.QueryBatchReport(context.Background(), expOnlyFacts.Packages)
		if err != nil || !expOnlyRep.BundleExpired || !expOnlyRep.Incomplete() || len(expOnlyRep.IncompleteKeys) != 0 {
			t.Fatalf("expiry-only hybrid report = (%+v, %v), want BundleExpired=true Incomplete()=true IncompleteKeys=0", expOnlyRep, err)
		}
		expOnlyRes := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp-only", HostID: expHost.ID, Facts: expOnlyFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		if !expOnlyRes.OSVFailed || len(expOnlyRes.IncompleteOSVPackages) != 0 {
			t.Fatalf("expiry-only hybrid analysis = (OSVFailed=%v IncompleteOSVPackages=%v), want source-wide failure", expOnlyRes.OSVFailed, expOnlyRes.IncompleteOSVPackages)
		}
		CarryForwardUnverifiedFindingsWithOptions(&expOnlyRes, expOnlyFacts, prevExp, CarryForwardOptions{
			Host: expHost, OSVFailed: expOnlyRes.OSVFailed, OSVEvaluated: expOnlyRes.OSVEvaluated,
		})
		carriedExpOnly := 0
		for _, f := range expOnlyRes.Findings {
			if f.RuleID == RuleCVEPackage {
				carriedExpOnly++
			}
		}
		if carriedExpOnly != 1 {
			t.Fatalf("expiry-only hybrid carry-forward dropped prior bundle-only finding: %+v", expOnlyRes.Findings)
		}
		// Mixed-failure case (expiry + unrelated pagination) must still remain source-wide incomplete.
		expClient.ClearCache()
		_, expRep, err := expClient.QueryBatchReport(context.Background(), expFacts.Packages)
		if err != nil || !expRep.BundleExpired || !expRep.Incomplete() {
			t.Fatalf("expired hybrid report = (%+v, %v), want BundleExpired=true Incomplete()=true", expRep, err)
		}
		expRes2 := New(expClient).Analyze(context.Background(), models.DefaultWorkspaceID, expHost, models.Snapshot{ID: "s-exp2", HostID: expHost.ID, Facts: expFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		if !expRes2.OSVFailed || len(expRes2.IncompleteOSVPackages) != 0 {
			t.Fatalf("expired hybrid analysis = (OSVFailed=%v IncompleteOSVPackages=%v), want source-wide failure", expRes2.OSVFailed, expRes2.IncompleteOSVPackages)
		}
		CarryForwardUnverifiedFindingsWithOptions(&expRes2, expFacts, prevExp, CarryForwardOptions{
			Host: expHost, OSVFailed: expRes2.OSVFailed, OSVEvaluated: expRes2.OSVEvaluated,
		})
		carriedExp := 0
		for _, f := range expRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				carriedExp++
			}
		}
		if carriedExp != 1 {
			t.Fatalf("expired hybrid carry-forward dropped prior bundle-only finding: %+v", expRes2.Findings)
		}

		// Metadata-less packages (empty Manager & Ecosystem) must preserve effective OSV lookup identity for partial restoration.
		noMetaHost := models.Host{ID: "nometa-host", Hostname: "nometa-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		noMetaBoth := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0"},
				{Name: "curl", Version: "2.0"},
			},
		}
		nmBothRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7401", Severity: models.SeverityHigh}},
			"curl@2.0": {{ID: "CVE-2026-7402", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmb", HostID: noMetaHost.ID, Facts: noMetaBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var nmV1, nmV2 models.Finding
		for _, f := range nmBothRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
				nmV1 = f
			} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
				nmV2 = f
			}
		}
		if nmV1.Fingerprint == "" || nmV2.Fingerprint == "" || nmV1.Fingerprint == nmV2.Fingerprint {
			t.Fatalf("metadata-less v1/v2 findings missing or collided: v1=%+v v2=%+v", nmV1, nmV2)
		}
		nmSup := models.Suppression{ID: "sup-nm-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: nmV1.Fingerprint}
		for _, ecoVal := range []string{"", " "} {
			nmFactsV1 := models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
				},
				Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Ecosystem: ecoVal}},
			}
			nmResV1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
				"curl@1.0": {{ID: "CVE-2026-7401", Severity: models.SeverityHigh}},
			}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmv1", HostID: noMetaHost.ID, Facts: nmFactsV1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{nmSup})
			nmResV1.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(models.PackageInfo{Name: "zlib", Version: "1.0", Ecosystem: "Ubuntu:24.04"}): {}}
			CarryForwardUnverifiedFindingsWithOptions(&nmResV1, nmFactsV1, map[string]models.Finding{nmV2.Fingerprint: nmV2}, CarryForwardOptions{
				Host: noMetaHost, OSVFailed: true, OSVEvaluated: false, KernelQuerySucceeded: false,
				Suppressions: []models.Suppression{nmSup}, ApplySuppressions: true,
				SuppressedHistory: map[string]models.Finding{nmV1.Fingerprint: nmV1},
			})
			var gotNMV1 *models.Finding
			for i := range nmResV1.Findings {
				if nmResV1.Findings[i].RuleID == RuleCVEPackage {
					gotNMV1 = &nmResV1.Findings[i]
				}
			}
			if gotNMV1 == nil || gotNMV1.Fingerprint != nmV1.Fingerprint || gotNMV1.Status != models.FindingStatusSuppressed {
				t.Fatalf("metadata-less (eco=%q) returning v1 with unrelated zlib failure = %+v, want restored suppressed FP %s", ecoVal, gotNMV1, nmV1.Fingerprint)
			}
		}

		// Exposed metadata-less nginx@1.0 upgrading to nginx@2.0 with empty paginated OSV must preserve both RuleCVEPackage and RuleToxicPublicService.
		nmToxPagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			res := make([]osvBatchResult, len(req.Queries))
			for i := range req.Queries {
				res[i] = osvBatchResult{NextPageToken: "page-2"}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
		}))
		defer nmToxPagSrv.Close()
		nmToxFacts1 := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Ports: []models.ListeningSocket{
				{Port: 443, Protocol: "tcp", BindAddress: "0.0.0.0", Process: "nginx", Public: true},
			},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0"}},
		}
		nmToxRes1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"nginx@1.0": {{ID: "CVE-2026-7450", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmtox1", HostID: noMetaHost.ID, Facts: nmToxFacts1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		prevNMTox := map[string]models.Finding{}
		var sawPkg1, sawTox1 bool
		for _, f := range nmToxRes1.Findings {
			prevNMTox[f.Fingerprint] = f
			if f.RuleID == RuleCVEPackage {
				sawPkg1 = true
			} else if f.RuleID == RuleToxicPublicService {
				sawTox1 = true
			}
		}
		if !sawPkg1 || !sawTox1 {
			t.Fatalf("initial metadata-less exposed nginx findings missing pkg=%v tox=%v", sawPkg1, sawTox1)
		}
		for _, upgCase := range []struct {
			name     string
			eco      string
			nonEmpty bool
		}{
			{"empty_blank", "", false},
			{"empty_explicit_linux", "Linux", false},
			{"nonempty_explicit_linux", "Linux", true},
		} {
			pagSrvCase := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/querybatch" {
					http.NotFound(w, r)
					return
				}
				var req osvBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				res := make([]osvBatchResult, len(req.Queries))
				for i := range req.Queries {
					if upgCase.nonEmpty {
						res[i] = osvBatchResult{
							NextPageToken: "page-2",
							Vulns: []osvVuln{{
								ID:               "CVE-2026-7451",
								Summary:          "partial low",
								DatabaseSpecific: map[string]any{"severity": "LOW"},
							}},
						}
					} else {
						res[i] = osvBatchResult{NextPageToken: "page-2"}
					}
				}
				_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: res})
			}))
			nmToxFacts2 := nmToxFacts1
			nmToxFacts2.Packages = []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: upgCase.eco}}
			nmToxRes2 := New(NewOSVClient(pagSrvCase.URL, pagSrvCase.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-nmtox2-" + upgCase.name, HostID: noMetaHost.ID, Facts: nmToxFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
			pagSrvCase.Close()
			CarryForwardUnverifiedFindingsWithOptions(&nmToxRes2, nmToxFacts2, prevNMTox, CarryForwardOptions{
				Host: noMetaHost, OSVFailed: nmToxRes2.OSVFailed, OSVEvaluated: nmToxRes2.OSVEvaluated,
			})
			var pkgCount, toxCount int
			var pkgVer string
			for _, f := range nmToxRes2.Findings {
				if f.RuleID == RuleCVEPackage {
					pkgCount++
					pkgVer = graphEvidenceString(f.Evidence, "version")
				} else if f.RuleID == RuleToxicPublicService {
					toxCount++
				}
			}
			if pkgCount != 1 || pkgVer != "1.0" || toxCount != 1 {
				t.Fatalf("incomplete metadata-less upgrade (%s) = (pkgCount=%d pkgVer=%q toxCount=%d), want (1, 1.0, 1): %+v", upgCase.name, pkgCount, pkgVer, toxCount, nmToxRes2.Findings)
			}
		}

		// Implicit Linux ("") and explicit Linux ("Linux") coinstalled versions must get distinct versioned fingerprints
		// and never transfer suppressions when v1 switches to explicit Linux alongside implicit v2.
		linBothFacts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0"},
				{Name: "curl", Version: "2.0", Ecosystem: "Linux"},
			},
		}
		linBothRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7511", Severity: models.SeverityHigh}},
			"curl@2.0": {{ID: "CVE-2026-7512", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-linboth", HostID: noMetaHost.ID, Facts: linBothFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		linFPs := map[string]string{}
		for _, f := range linBothRes.Findings {
			if f.RuleID == RuleCVEPackage {
				linFPs[graphEvidenceString(f.Evidence, "version")] = f.Fingerprint
			}
		}
		if len(linFPs) != 2 || linFPs["1.0"] == linFPs["2.0"] {
			t.Fatalf("implicit/explicit Linux coinstalled fingerprints collided: %+v", linFPs)
		}
		linSoleV1Facts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "curl", Version: "1.0"}},
		}
		linSoleV1Res := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@1.0": {{ID: "CVE-2026-7511", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-lins1", HostID: noMetaHost.ID, Facts: linSoleV1Facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var linV1Finding models.Finding
		for _, f := range linSoleV1Res.Findings {
			if f.RuleID == RuleCVEPackage {
				linV1Finding = f
			}
		}
		if linV1Finding.Fingerprint == "" {
			t.Fatal("missing implicit curl@1.0 finding")
		}
		linV1Sup := models.Suppression{ID: "sup-lin-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: linV1Finding.Fingerprint}
		linV1Finding.Status = models.FindingStatusSuppressed
		linV1Finding.Suppression = &linV1Sup
		linRetainV1Facts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
			},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "1.0", Ecosystem: "Linux"},
				{Name: "curl", Version: "2.0"},
			},
		}
		linRetainRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@2.0": {{ID: "CVE-2026-7512", Severity: models.SeverityHigh}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-linret", HostID: noMetaHost.ID, Facts: linRetainV1Facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{linV1Sup})
		CarryForwardUnverifiedFindingsWithOptions(&linRetainRes, linRetainV1Facts, map[string]models.Finding{linV1Finding.Fingerprint: linV1Finding}, CarryForwardOptions{
			Host: noMetaHost, OSVEvaluated: true, Suppressions: []models.Suppression{linV1Sup}, ApplySuppressions: true, SuppressionNow: time.Now().UTC(),
		})
		var gotLinV2 *models.Finding
		for i := range linRetainRes.Findings {
			if linRetainRes.Findings[i].RuleID == RuleCVEPackage {
				gotLinV2 = &linRetainRes.Findings[i]
			}
		}
		if gotLinV2 == nil || gotLinV2.Fingerprint == linV1Finding.Fingerprint || gotLinV2.Status != models.FindingStatusOpen {
			t.Fatalf("implicit v2 inherited suppressed explicit-Linux v1 suppression: %+v (v1FP=%s)", gotLinV2, linV1Finding.Fingerprint)
		}

		// Equivalent RPM zero-epoch targets (0:1.0 vs 1.0) must merge into one target with merged CVEs instead of emitting duplicate fingerprints.
		rpmEpochFacts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "0:1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
				{Name: "curl", Version: "1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
			},
		}
		rpmEpochRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"curl@0:1.0": {{ID: "RHSA-2026-E1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7521"}}},
			"curl@1.0":   {{ID: "RHSA-2026-E2", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-7522"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-rpmep", HostID: noMetaHost.ID, Facts: rpmEpochFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var rpmEpochCVEs []models.Finding
		for _, f := range rpmEpochRes.Findings {
			if f.RuleID == RuleCVEPackage {
				rpmEpochCVEs = append(rpmEpochCVEs, f)
			}
		}
		if len(rpmEpochCVEs) != 1 || !slices.Contains(rpmEpochCVEs[0].CVEIDs, "CVE-2026-7521") || !slices.Contains(rpmEpochCVEs[0].CVEIDs, "CVE-2026-7522") {
			t.Fatalf("equivalent RPM 0:1.0 and 1.0 emitted %d findings (%+v), want 1 merged finding with both CVEs", len(rpmEpochCVEs), rpmEpochCVEs)
		}

		// Coinstalled versions with equivalent ecosystem spellings ("" vs " " and Alpine:3.20 vs Alpine:v3.20) must version-disambiguate
		// so v1's suppression never transfers to v2 after a clean scan.
		for _, tc := range []struct {
			name, eco1, eco2 string
		}{
			{"blank_vs_space", "", " "},
			{"alpine_alias", "Alpine:3.20", "Alpine:v3.20"},
		} {
			eqFactsBoth := models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages: []models.PackageInfo{
					{Name: "curl", Version: "1.0", Ecosystem: tc.eco1},
					{Name: "curl", Version: "2.0", Ecosystem: tc.eco2},
				},
			}
			eqResBoth := New(&fakeOSV{vulns: map[string][]Vulnerability{
				"curl@1.0": {{ID: "CVE-2026-7501", Severity: models.SeverityHigh}},
				"curl@2.0": {{ID: "CVE-2026-7502", Severity: models.SeverityHigh}},
			}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-eqb-" + tc.name, HostID: noMetaHost.ID, Facts: eqFactsBoth}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
			var eqV1, eqV2 models.Finding
			for _, f := range eqResBoth.Findings {
				if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "1.0" {
					eqV1 = f
				} else if f.RuleID == RuleCVEPackage && f.Evidence["version"] == "2.0" {
					eqV2 = f
				}
			}
			if eqV1.Fingerprint == "" || eqV2.Fingerprint == "" || !evidenceBool(eqV1.Evidence, "version_disambiguated") || !evidenceBool(eqV2.Evidence, "version_disambiguated") {
				t.Fatalf("%s coinstalled versions missing version_disambiguated: v1=%+v v2=%+v", tc.name, eqV1, eqV2)
			}
			eqSup := models.Suppression{ID: "sup-eq-" + tc.name, WorkspaceID: models.DefaultWorkspaceID, HostID: noMetaHost.ID, Fingerprint: eqV1.Fingerprint}
			eqFactsV2 := models.SnapshotFacts{
				Host:     models.HostMetadata{OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages: []models.PackageInfo{{Name: "curl", Version: "2.0", Ecosystem: tc.eco2}},
			}
			eqResV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
				"curl@2.0": {{ID: "CVE-2026-7502", Severity: models.SeverityHigh}},
			}}).Analyze(context.Background(), models.DefaultWorkspaceID, noMetaHost, models.Snapshot{ID: "s-eqv2-" + tc.name, HostID: noMetaHost.ID, Facts: eqFactsV2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{eqSup})
			CarryForwardUnverifiedFindingsWithOptions(&eqResV2, eqFactsV2, nil, CarryForwardOptions{
				Host: noMetaHost, OSVEvaluated: true, Suppressions: []models.Suppression{eqSup}, ApplySuppressions: true,
				SuppressedHistory: map[string]models.Finding{eqV1.Fingerprint: eqV1},
			})
			var gotEqV2 *models.Finding
			for i := range eqResV2.Findings {
				if eqResV2.Findings[i].RuleID == RuleCVEPackage {
					gotEqV2 = &eqResV2.Findings[i]
				}
			}
			if gotEqV2 == nil || gotEqV2.Fingerprint == eqV1.Fingerprint || gotEqV2.Status != models.FindingStatusOpen {
				t.Fatalf("%s sole v2 inherited v1 suppression: %+v (v1FP=%s)", tc.name, gotEqV2, eqV1.Fingerprint)
			}
		}

		// Direct single-version upgrade across equivalent ecosystem spellings (Alpine:3.20 -> Alpine:v3.20) must preserve primary suppression
		// both when kernel closure is false and when authoritative kernel closure is genuinely true.
		for _, kernelOK := range []bool{false, true} {
			dirNow := time.Now().UTC().Truncate(time.Second)
			dirHost := models.Host{ID: "dir-alp-host", Hostname: "dir-alp-host", OS: "linux", Distro: "alpine", DistroVersion: "3.20", Kernel: "6.6.32-0-lts", Arch: "x86_64"}
			mkDirFacts := func(curlPkg models.PackageInfo) models.SnapshotFacts {
				facts := models.SnapshotFacts{
					Host: models.HostMetadata{OS: "linux", Distro: "alpine", DistroVersion: "3.20", Kernel: "6.6.32-0-lts", KernelVersion: "6.6.32-0-lts", Arch: "x86_64"},
					CollectorReports: map[string]models.CollectorReport{
						"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: dirNow},
					},
					Packages: []models.PackageInfo{curlPkg},
				}
				if kernelOK {
					obs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &dirNow}
					facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
					facts.AgentCapabilities = []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture}
					facts.Host.KernelObservation = obs
					facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{State: models.ObservationStateAbsent}
					facts.CollectorReports = map[string]models.CollectorReport{
						"host":     lane4aKernelTestReport(dirNow, models.CapabilityKernelPosture),
						"packages": lane4aKernelTestReport(dirNow),
					}
					facts.Packages = append(facts.Packages, models.PackageInfo{
						Name: "linux-lts", Version: "6.6.32-r0", Arch: "x86_64", Ecosystem: "Alpine:v3.20", Manager: "apk",
					})
				}
				return facts
			}
			dirFacts1 := mkDirFacts(models.PackageInfo{Name: "curl", Version: "1.0", Ecosystem: "Alpine:3.20", Manager: "apk"})
			dirRes1 := New(&fakeOSV{vulns: map[string][]Vulnerability{
				"curl@1.0": {{ID: "CVE-2026-7601", Severity: models.SeverityHigh}},
			}}).Analyze(context.Background(), models.DefaultWorkspaceID, dirHost, models.Snapshot{ID: "s-dir1", HostID: dirHost.ID, CreatedAt: dirNow, CollectedAt: dirNow, Facts: dirFacts1}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
			var dir1 models.Finding
			for _, f := range dirRes1.Findings {
				if f.RuleID == RuleCVEPackage {
					dir1 = f
				}
			}
			if dir1.Fingerprint == "" {
				t.Fatal("expected initial curl@1.0 Alpine:3.20 finding")
			}
			dirSup := models.Suppression{ID: "sup-dir-alp", WorkspaceID: models.DefaultWorkspaceID, HostID: dirHost.ID, Fingerprint: dir1.Fingerprint}
			ApplySuppressions(dirRes1.Findings, dirHost.ID, []models.Suppression{dirSup}, dirNow)
			dir1.Status = models.FindingStatusSuppressed
			dir1.Suppression = &dirSup
			dirFacts2 := mkDirFacts(models.PackageInfo{Name: "curl", Version: "2.0", Ecosystem: "Alpine:v3.20", Manager: "apk"})
			dirRes2 := New(&fakeOSV{vulns: map[string][]Vulnerability{
				"curl@2.0": {{ID: "CVE-2026-7602", Severity: models.SeverityHigh}},
			}}).Analyze(context.Background(), models.DefaultWorkspaceID, dirHost, models.Snapshot{ID: "s-dir2", HostID: dirHost.ID, CreatedAt: dirNow, CollectedAt: dirNow, Facts: dirFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{dirSup})
			CarryForwardUnverifiedFindingsWithOptions(&dirRes2, dirFacts2, map[string]models.Finding{dir1.Fingerprint: dir1}, CarryForwardOptions{
				Host: dirHost, OSVEvaluated: true, KernelQuerySucceeded: kernelOK, ReferenceNow: dirNow,
				Suppressions: []models.Suppression{dirSup}, ApplySuppressions: true, SuppressionNow: dirNow,
			})
			var gotDir2 *models.Finding
			for i := range dirRes2.Findings {
				if dirRes2.Findings[i].RuleID == RuleCVEPackage {
					gotDir2 = &dirRes2.Findings[i]
				}
			}
			if gotDir2 == nil || gotDir2.Evidence["version"] != "2.0" || gotDir2.Fingerprint != dir1.Fingerprint || gotDir2.Status != models.FindingStatusSuppressed {
				t.Fatalf("direct Alpine:3.20->Alpine:v3.20 upgrade (kernelOK=%v) = %+v, want v2.0 suppressed with FP=%s", kernelOK, gotDir2, dir1.Fingerprint)
			}
		}
	})

	t.Run("airgap without bundle marks OSVUnavailable and preserves non-kernel CVE", func(t *testing.T) {
		agNow := time.Now().UTC()
		agHost := models.Host{ID: "ag-host", Hostname: "ag-host", Distro: "ubuntu", DistroVersion: "24.04"}
		agFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "ag-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: agNow},
			},
		}
		client := NewOSVClient("http://127.0.0.1:1", nil)
		client.SetOfflineBundle(nil, true)
		pol := models.DefaultPolicy(models.DefaultWorkspaceID)
		pol.EnableOSV = true
		res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, agHost, models.Snapshot{ID: "s-ag", HostID: agHost.ID, CreatedAt: agNow, CollectedAt: agNow, Facts: agFacts}, nil, pol, nil)
		if res.OSVFailed || res.OSVEvaluated || !res.OSVUnavailable {
			t.Fatalf("airgap flags = failed:%v evaluated:%v unavailable:%v, want false/false/true", res.OSVFailed, res.OSVEvaluated, res.OSVUnavailable)
		}
		prevFP := Fingerprint(agHost.ID, RuleCVEPackage, "package", "curl", "ubuntu:24.04")
		prev := models.Finding{
			Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7701"},
			Evidence: map[string]any{"package": "curl", "version": "1.0", "ecosystem": "Ubuntu:24.04", "evidence_snapshot_id": "s-prev"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, agFacts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: agHost, ReferenceNow: agNow, CheckFreshness: true,
			OSVFailed: res.OSVFailed, OSVEvaluated: res.OSVEvaluated, OSVUnavailable: res.OSVUnavailable, KernelQuerySucceeded: res.KernelQuerySucceeded,
		})
		var got *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage {
				got = &res.Findings[i]
			}
		}
		if got == nil || got.Fingerprint != prevFP || got.Evidence["evidence_carried_forward"] != true {
			t.Fatalf("airgap without bundle dropped non-kernel CVE: %+v", res.Findings)
		}
	})

	t.Run("legacy metadata-less finding without osv_ecosystem matches paginated explicit-Linux upgrade via prior inventory", func(t *testing.T) {
		legNow := time.Now().UTC()
		legHost := models.Host{ID: "leg-lin-host", Hostname: "leg-lin-host", Distro: "ubuntu", DistroVersion: "24.04"}
		prevPkgs := []models.PackageInfo{{Name: "nginx", Version: "1.0"}}
		prevFP := Fingerprint(legHost.ID, RuleCVEPackage, "package", "nginx", "")
		prevFnd := models.Finding{
			Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7710"},
			Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "s-leg1"},
		}
		facts2 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "leg-lin-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: legNow},
			},
		}
		pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-LEG-2","summary":"partial","aliases":["CVE-2026-7711"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
		}))
		defer pagSrv.Close()
		res2 := New(NewOSVClient(pagSrv.URL, pagSrv.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, legHost, models.Snapshot{ID: "s-leg2", HostID: legHost.ID, CreatedAt: legNow, CollectedAt: legNow, Facts: facts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		CarryForwardUnverifiedFindingsWithOptions(&res2, facts2, map[string]models.Finding{prevFP: prevFnd}, CarryForwardOptions{
			Host: legHost, ReferenceNow: legNow, OSVFailed: res2.OSVFailed, OSVEvaluated: res2.OSVEvaluated,
			PreviousPackages: prevPkgs,
		})
		var cves []models.Finding
		for _, f := range res2.Findings {
			if f.RuleID == RuleCVEPackage {
				cves = append(cves, f)
			}
		}
		if len(cves) != 1 || cves[0].Fingerprint != prevFP || cves[0].Evidence["version"] != "1.0" || cves[0].Evidence["evidence_carried_forward"] != true {
			t.Fatalf("legacy metadata-less upgrade findings = %+v, want sole carried v1.0", cves)
		}
	})

	t.Run("RPM Red Hat and RHEL equivalent versions merge deterministically and use per-candidate reachability", func(t *testing.T) {
		rpmNow := time.Now().UTC()
		rpmHost := models.Host{ID: "rpm-merge-host", Hostname: "rpm-merge-host", Distro: "rhel", DistroVersion: "9"}
		q := &fakeOSV{vulns: map[string][]Vulnerability{
			"curl@0:1.0":    {{ID: "RHSA-7721", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7721"}}},
			"curl@1.0":      {{ID: "RHSA-7722", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7722"}}},
			"openssl@0:1.0": {{ID: "RHSA-7723", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7723"}}},
			"openssl@1.0":   {{ID: "RHSA-7724", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7724"}}},
		}}
		runOrder := func(pkgs []models.PackageInfo) (models.Finding, models.Finding) {
			facts := models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "rpm-merge-host", Distro: "rhel", DistroVersion: "9"},
				Packages: pkgs,
				LoadedLibraries: []models.LoadedLibrary{{
					PID: 420, ProcessStart: 10, PackageName: "openssl", Version: "1.0", Architecture: "x86_64", Provenance: "verified_package_owner",
				}},
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 420, Process: "httpd", Public: true}},
				Firewall: models.FirewallPosture{Backend: "nftables", Active: false},
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
					"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
					"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
					"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
				},
			}
			res := New(q).Analyze(context.Background(), models.DefaultWorkspaceID, rpmHost, models.Snapshot{ID: "s-rpm", HostID: rpmHost.ID, CreatedAt: rpmNow, CollectedAt: rpmNow, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
			var curlF, sslF []models.Finding
			for _, f := range res.Findings {
				if f.RuleID != RuleCVEPackage {
					continue
				}
				switch f.Evidence["package"] {
				case "curl":
					curlF = append(curlF, f)
				case "openssl":
					sslF = append(sslF, f)
				}
			}
			if len(curlF) != 1 || len(sslF) != 1 {
				t.Fatalf("merged RPM findings curl=%d openssl=%d, want 1/1", len(curlF), len(sslF))
			}
			return curlF[0], sslF[0]
		}
		pkgsA := []models.PackageInfo{
			{Name: "curl", Version: "0:1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
			{Name: "curl", Version: "1.0", Arch: "x86_64", Ecosystem: "RHEL", Manager: "rpm"},
			{Name: "openssl", Version: "0:1.0", Arch: "i686", Ecosystem: "Red Hat", Manager: "rpm"},
			{Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
		}
		pkgsB := []models.PackageInfo{pkgsA[1], pkgsA[0], pkgsA[3], pkgsA[2]}
		curlA, sslA := runOrder(pkgsA)
		curlB, sslB := runOrder(pkgsB)
		if curlA.Fingerprint != curlB.Fingerprint || len(curlA.CVEIDs) != 2 {
			t.Fatalf("curl merge order mismatch or lost CVE: A=%+v B=%+v", curlA, curlB)
		}
		if sslA.Fingerprint != sslB.Fingerprint || sslA.Reachability == nil || sslA.Reachability.State != models.Reachable {
			t.Fatalf("openssl reachability = %+v, want reachable", sslA.Reachability)
		}
	})

	t.Run("evicted package history invalidates cached detail before failed refresh retry", func(t *testing.T) {
		var sev atomic.Value
		sev.Store("MEDIUM")
		var failA atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failA.Load() {
					http.Error(w, "boom", http.StatusBadGateway)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-EVICT-X"}}}
					} else {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-EVICT-Y", "summary": "inline y",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-EVICT-X" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-EVICT-X", "summary": "detail x",
					"aliases":           []string{"CVE-2026-7730"},
					"database_specific": map[string]any{"severity": sev.Load().(string)},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 1
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		out1, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgA})
		if err != nil || len(out1["pkg-a@1.0"]) != 1 || out1["pkg-a@1.0"][0].Severity != models.SeverityMedium {
			t.Fatalf("prime A = %+v, err=%v", out1, err)
		}
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			t.Fatalf("prime B err=%v", err)
		}
		sev.Store("HIGH")
		failA.Store(true)
		if _, _, err := client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA}); err == nil {
			t.Fatal("expected A refresh failure")
		}
		failA.Store(false)
		out2, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgA})
		if err != nil || len(out2["pkg-a@1.0"]) != 1 || out2["pkg-a@1.0"][0].Severity != models.SeverityHigh {
			t.Fatalf("retry A after history eviction + failed refresh = %+v (err=%v), want fresh HIGH", out2, err)
		}
	})

	t.Run("airgap without bundle preserves offline finding for third-party-only host", func(t *testing.T) {
		tpNow := time.Now().UTC()
		tpHost := models.Host{ID: "tp-ag-host", Hostname: "tp-ag-host", Distro: "ubuntu", DistroVersion: "24.04"}
		tpFacts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "tp-ag-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{
				Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "lp-ppa-test",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: tpNow},
			},
		}
		if OSVQueryEligible(tpFacts.Packages[0]) {
			t.Fatal("expected lp-ppa-test package to be OSV-ineligible")
		}
		agClient := NewOSVClient("http://127.0.0.1:1", nil)
		agClient.SetOfflineBundle(nil, true)
		pol := models.DefaultPolicy(models.DefaultWorkspaceID)
		pol.EnableOSV = true
		res := New(agClient).Analyze(context.Background(), models.DefaultWorkspaceID, tpHost, models.Snapshot{ID: "s-tpag", HostID: tpHost.ID, CreatedAt: tpNow, CollectedAt: tpNow, Facts: tpFacts}, nil, pol, nil)
		if res.OSVFailed || !res.OSVUnavailable {
			t.Fatalf("third-party airgap flags = failed:%v unavailable:%v, want false/true", res.OSVFailed, res.OSVUnavailable)
		}
		prevFP := Fingerprint(tpHost.ID, RuleCVEPackage, "package", "widget", "ubuntu:24.04")
		prev := models.Finding{
			Fingerprint: prevFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7801"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Ubuntu:24.04"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, tpFacts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: tpHost, ReferenceNow: tpNow, CheckFreshness: true,
			OSVFailed: res.OSVFailed, OSVEvaluated: res.OSVEvaluated, OSVUnavailable: res.OSVUnavailable,
		})
		var kept bool
		for _, f := range res.Findings {
			if f.Fingerprint == prevFP {
				kept = true
			}
		}
		if !kept {
			t.Fatalf("third-party-only airgap host dropped offline advisory finding: %+v", res.Findings)
		}
	})

	t.Run("full cache batch with inline X and minimal Y does not report DetailFetchFailed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "inline-x":
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-FC-X", "summary": "inline x",
							"database_specific": map[string]any{"severity": "MEDIUM"},
						}}}
					case "minimal-y":
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-FC-Y"}}}
					default:
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-FC-" + q.Package.Name, "summary": "seed",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-FC-Y" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-FC-Y", "summary": "detail y",
					"aliases":           []string{"CVE-2026-7810"},
					"database_specific": map[string]any{"severity": "HIGH"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 2
		seed1 := models.PackageInfo{Name: "seed1", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		seed2 := models.PackageInfo{Name: "seed2", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{seed1, seed2}); err != nil {
			t.Fatalf("seed full cache: %v", err)
		}
		pkgX := models.PackageInfo{Name: "inline-x", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgY := models.PackageInfo{Name: "minimal-y", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgX, pkgY})
		if err != nil || rep.DetailFetchFailed || rep.Incomplete() {
			t.Fatalf("full cache batch rep=%+v err=%v, want complete without DetailFetchFailed", rep, err)
		}
		if len(out["inline-x@1.0"]) != 1 || len(out["minimal-y@1.0"]) != 1 {
			t.Fatalf("full cache batch out=%+v, want both packages", out)
		}
	})

	t.Run("linked merged candidate updates ecosystem and title; blank-eco dpkg/debian disambiguate; Red Hat:9 and RHEL:9 merge", func(t *testing.T) {
		now := time.Now().UTC()
		rpmHost := models.Host{ID: "rpm-link-host", Hostname: "rpm-link-host", Distro: "rhel", DistroVersion: "9"}
		rpmFacts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "rpm-link-host", Distro: "rhel", DistroVersion: "9"},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "0:1.0", Arch: "i686", Ecosystem: "Red Hat", Manager: "rpm"},
				{Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "RHEL", Manager: "rpm"},
				{Name: "widget", Version: "0:1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "widget", Version: "1", Arch: "x86_64", Ecosystem: "RHEL:9", Manager: "rpm"},
			},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 501, ProcessStart: 12, PackageName: "openssl", Version: "1.0", Architecture: "x86_64", Provenance: "verified_package_owner",
			}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 501, Process: "httpd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
		q := &fakeOSV{vulns: map[string][]Vulnerability{
			"openssl@0:1.0": {{ID: "RHSA-7821", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7821"}}},
			"openssl@1.0":   {{ID: "RHSA-7822", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7822"}}},
			"widget@0:1":    {{ID: "RHSA-7823", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7823"}}},
			"widget@1":      {{ID: "RHSA-7824", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7824"}}},
		}}
		rpmRes := New(q).Analyze(context.Background(), models.DefaultWorkspaceID, rpmHost, models.Snapshot{ID: "s-rpmlink", HostID: rpmHost.ID, CreatedAt: now, CollectedAt: now, Facts: rpmFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var sslCVE, sslTox *models.Finding
		var widgetCount int
		for i := range rpmRes.Findings {
			f := &rpmRes.Findings[i]
			switch {
			case f.RuleID == RuleCVEPackage && f.Evidence["package"] == "openssl":
				sslCVE = f
			case f.RuleID == RuleToxicPublicService && f.Evidence["package"] == "openssl":
				sslTox = f
			case f.RuleID == RuleCVEPackage && f.Evidence["package"] == "widget":
				widgetCount++
			}
		}
		if sslCVE == nil || sslTox == nil {
			t.Fatalf("missing openssl CVE or toxic finding: cve=%+v tox=%+v", sslCVE, sslTox)
		}
		_, _, _, cvePID := models.ExtractFindingProductIdentity(*sslCVE)
		_, _, _, toxPID := models.ExtractFindingProductIdentity(*sslTox)
		if cvePID != "pkg:rhel/openssl@1.0" || toxPID != "pkg:rhel/openssl@1.0" || !strings.Contains(sslCVE.Title, "openssl 1.0") {
			t.Fatalf("linked candidate mismatch: cvePID=%q toxPID=%q title=%q", cvePID, toxPID, sslCVE.Title)
		}
		if widgetCount != 1 {
			t.Fatalf("Red Hat:9 + RHEL:9 widget findings = %d, want 1", widgetCount)
		}

		// Blank-eco dpkg widget@1 and debian widget@2 on Ubuntu 24.04 must produce distinct fingerprints.
		ubHost := models.Host{ID: "ub-mgr-host", Hostname: "ub-mgr-host", Distro: "ubuntu", DistroVersion: "24.04"}
		ubFacts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "ub-mgr-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1", Arch: "amd64", Manager: "dpkg"},
				{Name: "widget", Version: "2", Arch: "amd64", Manager: "debian"},
			},
		}
		ubRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"widget@1": {{ID: "USN-7831", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7831"}}},
			"widget@2": {{ID: "DSA-7832", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7832"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, ubHost, models.Snapshot{ID: "s-ubmgr", HostID: ubHost.ID, CreatedAt: now, CollectedAt: now, Facts: ubFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var ubCVEs []models.Finding
		for _, f := range ubRes.Findings {
			if f.RuleID == RuleCVEPackage {
				ubCVEs = append(ubCVEs, f)
			}
		}
		if len(ubCVEs) != 2 || ubCVEs[0].Fingerprint == ubCVEs[1].Fingerprint {
			t.Fatalf("blank-eco dpkg/debian widget findings = %+v, want 2 distinct fingerprints", ubCVEs)
		}
	})

	t.Run("pruned unresolved legacy suppression does not suppress Ubuntu finding; snapPkgs miss falls back to matching prevSnapID", func(t *testing.T) {
		now := time.Now().UTC()
		host := models.Host{ID: "pruned-leg-host", Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"}
		legFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
		sup := models.Suppression{ID: "sup-pruned-leg", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legFP}
		prevLeg := models.Finding{
			Fingerprint: legFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusSuppressed, Suppression: &sup,
			CVEIDs:   []string{"CVE-2026-7901"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned"},
		}
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
		res := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"widget@1.0": {{ID: "USN-7902", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7902"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-cur", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{legFP: prevLeg}, CarryForwardOptions{
			Host: host, ReferenceNow: now, OSVEvaluated: true,
			Suppressions: []models.Suppression{sup}, ApplySuppressions: true, SuppressionNow: now,
		})
		var gotUb *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage {
				gotUb = &res.Findings[i]
			}
		}
		if gotUb == nil || gotUb.Status != models.FindingStatusOpen || gotUb.Fingerprint == legFP {
			t.Fatalf("pruned legacy suppression leaked onto Ubuntu finding: %+v", res.Findings)
		}

		// Nonnil SnapshotPackages containing only another snapshot must still fall back to matching PreviousSnapshotID.
		ngFP := Fingerprint(host.ID, RuleCVEPackage, "package", "nginx", "")
		ngPrev := models.Finding{
			Fingerprint: ngFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7903"},
			Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-prev"},
		}
		ngFacts2 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}},
		}
		pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-FB-2","summary":"partial","aliases":["CVE-2026-7904"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
		}))
		defer pagSrv.Close()
		ngRes := New(NewOSVClient(pagSrv.URL, pagSrv.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ng2", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: ngFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		CarryForwardUnverifiedFindingsWithOptions(&ngRes, ngFacts2, map[string]models.Finding{ngFP: ngPrev}, CarryForwardOptions{
			Host: host, ReferenceNow: now, OSVFailed: ngRes.OSVFailed, OSVEvaluated: ngRes.OSVEvaluated,
			PreviousSnapshotID: "snap-prev", PreviousPackages: []models.PackageInfo{{Name: "nginx", Version: "1.0"}},
			SnapshotPackages: map[string][]models.PackageInfo{"snap-other": {}},
		})
		var ngCVEs []models.Finding
		for _, f := range ngRes.Findings {
			if f.RuleID == RuleCVEPackage {
				ngCVEs = append(ngCVEs, f)
			}
		}
		if len(ngCVEs) != 1 || ngCVEs[0].Fingerprint != ngFP || ngCVEs[0].Evidence["version"] != "1.0" {
			t.Fatalf("SnapshotPackages miss fallback findings = %+v, want sole carried v1.0", ngCVEs)
		}

		// Pruned legacy suppression with manager:"dpkg" from Ubuntu 22.04 must not infer 24.04 and suppress 24.04.
		prevMgrLeg := prevLeg
		prevMgrLeg.Evidence = map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "manager": "dpkg", "evidence_snapshot_id": "snap-pruned-22"}
		resMgr := New(&fakeOSV{vulns: map[string][]Vulnerability{
			"widget@1.0": {{ID: "USN-7905", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7905"}}},
		}}).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-cur2", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&resMgr, facts, map[string]models.Finding{legFP: prevMgrLeg}, CarryForwardOptions{
			Host: host, ReferenceNow: now, OSVEvaluated: true,
			Suppressions: []models.Suppression{sup}, ApplySuppressions: true, SuppressionNow: now,
		})
		var gotMgrUb *models.Finding
		for i := range resMgr.Findings {
			if resMgr.Findings[i].RuleID == RuleCVEPackage {
				gotMgrUb = &resMgr.Findings[i]
			}
		}
		if gotMgrUb == nil || gotMgrUb.Status != models.FindingStatusOpen || gotMgrUb.Fingerprint == legFP {
			t.Fatalf("pruned manager:dpkg legacy suppression leaked onto Ubuntu 24.04: %+v", resMgr.Findings)
		}
	})

	t.Run("capacity eviction of idle A sharing advisory D does not fail active minimal-D fetch for B or detach GetAdvisory flight", func(t *testing.T) {
		detailStarted := make(chan struct{})
		releaseDetail := make(chan struct{})
		var detailCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "pkg-a":
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-SHARED-D", "summary": "inline d",
							"database_specific": map[string]any{"severity": "MEDIUM"},
						}}}
					case "pkg-b":
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-SHARED-D"}}}
					case "pkg-c":
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-INLINE-E", "summary": "inline e",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-SHARED-D" {
				if detailCalls.Add(1) == 1 {
					close(detailStarted)
					<-releaseDetail
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-SHARED-D", "summary": "detail d",
					"aliases":           []string{"CVE-2026-7910"},
					"database_specific": map[string]any{"severity": "HIGH"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 2
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgC := models.PackageInfo{Name: "pkg-c", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgA}); err != nil {
			t.Fatalf("seed A: %v", err)
		}
		type bRes struct {
			out map[string][]Vulnerability
			rep OSVBatchReport
			err error
		}
		bCh := make(chan bRes, 1)
		go func() {
			out, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgB})
			bCh <- bRes{out, rep, err}
		}()
		<-detailStarted
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgC}); err != nil {
			close(releaseDetail)
			t.Fatalf("complete C: %v", err)
		}
		advDone := make(chan error, 1)
		go func() {
			_, err := client.GetAdvisory(context.Background(), "OSV-SHARED-D")
			advDone <- err
		}()
		time.Sleep(15 * time.Millisecond)
		close(releaseDetail)
		gotB := <-bCh
		if advErr := <-advDone; advErr != nil {
			t.Fatalf("GetAdvisory(OSV-SHARED-D) err=%v", advErr)
		}
		if detailCalls.Load() != 1 {
			t.Fatalf("detail GET calls = %d, want 1 (shared active flight preserved)", detailCalls.Load())
		}
		if gotB.err != nil || gotB.rep.DetailFetchFailed || gotB.rep.Incomplete() || len(gotB.out["pkg-b@1.0"]) != 1 {
			t.Fatalf("B after idle A eviction = out:%+v rep:%+v err:%v, want complete without DetailFetchFailed", gotB.out, gotB.rep, gotB.err)
		}
	})

	t.Run("qualified Fedora/CentOS do not cross-match Red Hat and third-party wildcard bundle matches consistently with or without collision", func(t *testing.T) {
		if osvEcosystemMatches("Fedora:9", "CentOS:9") || osvEcosystemMatches("Fedora:9", "Red Hat:9") || osvEcosystemMatches("CentOS:9", "Red Hat:9") {
			t.Fatal("qualified Fedora/CentOS/Red Hat ecosystems must not cross-match")
		}
		if !osvEcosystemMatches("Fedora:40", "Fedora:40") || !osvEcosystemMatches("Red Hat:9", "RHEL:9") {
			t.Fatal("matching Fedora:40 or Red Hat:9/RHEL:9 must match")
		}
		if !osvEcosystemMatches("Fedora", "Fedora:40") || osvEcosystemMatches("Fedora", "Red Hat:9") ||
			!osvEcosystemMatches("CentOS", "CentOS:9") || osvEcosystemMatches("CentOS", "Red Hat:9") {
			t.Fatal("unqualified Fedora/CentOS must match their own distro and not Red Hat:9")
		}
		now := time.Now().UTC()
		host := models.Host{ID: "tp-bundle-host", Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"}
		bundle := &OfflineBundle{
			Advisories: []models.TriageAdvisory{{
				ID: "CVE-2026-7920", Severity: models.SeverityHigh, Summary: "wildcard",
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Fixed: "2.0"}},
			}},
		}
		bundle.index()
		client := NewOSVClient("http://127.0.0.1:1", nil)
		client.SetOfflineBundle(bundle, true)
		tpPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		factsAlone := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{tpPkg},
		}
		factsColl := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{
				tpPkg,
				{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "zlib", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		}
		resAlone := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-alone", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: factsAlone}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		resColl := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-coll", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: factsColl}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		findWidget := func(fs []models.Finding) *models.Finding {
			for i := range fs {
				if fs[i].RuleID == RuleCVEPackage && fs[i].Evidence["package"] == "widget" {
					return &fs[i]
				}
			}
			return nil
		}
		wAlone, wColl := findWidget(resAlone.Findings), findWidget(resColl.Findings)
		if wAlone == nil || wColl == nil || wAlone.Fingerprint != wColl.Fingerprint || wAlone.Evidence["ecosystem"] != models.EcosystemThirdParty || wColl.Evidence["ecosystem"] != models.EcosystemThirdParty {
			t.Fatalf("third-party wildcard bundle consistency: alone=%+v coll=%+v, want identical ThirdParty identity", wAlone, wColl)
		}

		// Removing wildcard bundle and rescanning with live OSV enabled must preserve unevaluated lp-ppa-test finding (solo or mixed).
		liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{}]}`))
		}))
		defer liveSrv.Close()
		liveClient := NewOSVClient(liveSrv.URL, liveSrv.Client())
		liveClient.SetOfflineBundle(nil, false)
		for _, tc := range []struct {
			name  string
			facts models.SnapshotFacts
		}{
			{"solo_third_party", factsAlone},
			{"mixed_official_and_third_party", factsColl},
		} {
			f := tc.facts
			f.CollectorReports = map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			}
			liveRes := New(liveClient).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-live-" + tc.name, HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: f}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
			CarryForwardUnverifiedFindingsWithOptions(&liveRes, f, map[string]models.Finding{wAlone.Fingerprint: *wAlone}, CarryForwardOptions{
				Host: host, ReferenceNow: now, CheckFreshness: true,
				OSVFailed: liveRes.OSVFailed, OSVEvaluated: liveRes.OSVEvaluated, OSVUnavailable: liveRes.OSVUnavailable,
			})
			if findWidget(liveRes.Findings) == nil {
				t.Fatalf("%s: removing bundle and rescanning with live OSV dropped unevaluated third-party finding", tc.name)
			}
		}
	})

	t.Run("capacity-1 replacement history and refresh cancellation do not cache orphaned details", func(t *testing.T) {
		// Scenario 1 (R63 #4): block A's detail D, evict A with B, refresh A with inline F, release D -> D not cached.
		dStarted := make(chan struct{})
		releaseD := make(chan struct{})
		var aMode atomic.Int32
		srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "pkg-a":
						if aMode.Load() == 0 {
							results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-ORPHAN-D"}}}
						} else {
							results[i] = map[string]any{"vulns": []map[string]any{{
								"id": "OSV-INLINE-F", "summary": "inline f",
								"database_specific": map[string]any{"severity": "LOW"},
							}}}
						}
					case "pkg-b":
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-INLINE-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-ORPHAN-D" {
				close(dStarted)
				<-releaseD
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-ORPHAN-D", "summary": "stale d",
					"database_specific": map[string]any{"severity": "MEDIUM"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv1.Close()
		c1 := NewOSVClient(srv1.URL, srv1.Client())
		c1.maxCacheEntries = 1
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		aDone := make(chan struct{})
		go func() {
			_, _ = c1.QueryBatch(context.Background(), []models.PackageInfo{pkgA})
			close(aDone)
		}()
		<-dStarted
		if _, err := c1.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			close(releaseD)
			t.Fatalf("evict A with B: %v", err)
		}
		aMode.Store(1)
		if _, _, err := c1.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA}); err != nil {
			close(releaseD)
			t.Fatalf("refresh A with inline F: %v", err)
		}
		close(releaseD)
		<-aDone
		c1.mu.RLock()
		_, leakedD := c1.rawDetails.entries["OSV-ORPHAN-D"]
		c1.mu.RUnlock()
		if leakedD {
			t.Fatal("stale OSV-ORPHAN-D leaked into rawDetails after A refreshed with inline F")
		}

		// Scenario 2 (R63 #5): refresh A with blocked D & E, evict A with inline B, release D, cancel before E -> D not cached.
		rdStarted := make(chan struct{})
		reStarted := make(chan struct{})
		releaseRD := make(chan struct{})
		rdDone := make(chan struct{})
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-REFR-D"}, {"id": "OSV-REFR-E"}}}
					} else {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-REFR-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			switch r.URL.Path {
			case "/v1/vulns/OSV-REFR-D":
				close(rdStarted)
				<-releaseRD
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-REFR-D", "summary": "detail d",
					"database_specific": map[string]any{"severity": "MEDIUM"},
				})
				close(rdDone)
			case "/v1/vulns/OSV-REFR-E":
				close(reStarted)
				<-r.Context().Done()
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv2.Close()
		c2 := NewOSVClient(srv2.URL, srv2.Client())
		c2.maxCacheEntries = 1
		refCtx, cancelRef := context.WithCancel(context.Background())
		refDone := make(chan struct{})
		go func() {
			_, _, _ = c2.RefreshBatchReport(refCtx, []models.PackageInfo{pkgA})
			close(refDone)
		}()
		<-rdStarted
		<-reStarted
		if _, err := c2.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			cancelRef()
			close(releaseRD)
			t.Fatalf("evict refresh A with inline B: %v", err)
		}
		close(releaseRD)
		<-rdDone
		time.Sleep(15 * time.Millisecond)
		cancelRef()
		<-refDone
		c2.mu.RLock()
		_, leakedRefD := c2.rawDetails.entries["OSV-REFR-D"]
		c2.mu.RUnlock()
		if leakedRefD {
			t.Fatal("OSV-REFR-D remained cached without history after refresh eviction and cancellation")
		}
	})

	t.Run("coinstalled clean v2 preserves version disambiguation and blocks v1 suppression transfer", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "coinst-host", Hostname: "coinst", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
			return models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages:              pkgs,
				CollectorReports: map[string]models.CollectorReport{
					"packages":  lane4aKernelTestReport(now),
					"ports":     lane4aKernelTestReport(now),
					"processes": lane4aKernelTestReport(now),
				},
			}
		}
		v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		// Scan 1: sole v1 vulnerable and suppressed.
		f1 := mkFacts(v1Pkg)
		r1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-CO-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s1", HostID: host.ID, Facts: f1, CreatedAt: now}, nil, policy, nil)
		v1Fnd := mustRule(t, r1.Findings, RuleCVEPackage)
		sup := models.Suppression{ID: "sup-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Fnd.Fingerprint, CreatedAt: now}
		// Scan 2: clean v2 installed alongside vulnerable v1; v1 keeps its primary fingerprint AND preserves version_disambiguated.
		f2 := mkFacts(v1Pkg, v2Pkg)
		r2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-CO-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s2", HostID: host.ID, Facts: f2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&r2, f2, map[string]models.Finding{v1Fnd.Fingerprint: v1Fnd}, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			PreviousPackages: f1.Packages, PreviousSnapshotID: "s1", PreviousDistroVersion: "24.04",
		})
		v1Co := mustRule(t, r2.Findings, RuleCVEPackage)
		if v1Co.Fingerprint != v1Fnd.Fingerprint || !evidenceBool(v1Co.Evidence, "version_disambiguated") {
			t.Fatalf("scan 2 coinstalled v1 = fp:%q verDisambig:%v, want fp:%q verDisambig:true", v1Co.Fingerprint, v1Co.Evidence["version_disambiguated"], v1Fnd.Fingerprint)
		}
		// Scan 3: v1 removed as v2 becomes vulnerable; v2 must NOT inherit v1's primary fingerprint or suppression.
		f3 := mkFacts(v2Pkg)
		r3 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-CO-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s3", HostID: host.ID, Facts: f3, CreatedAt: now.Add(2 * time.Minute)}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&r3, f3, map[string]models.Finding{v1Co.Fingerprint: v1Co}, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			PreviousPackages: f2.Packages, PreviousSnapshotID: "s2", PreviousDistroVersion: "24.04",
		})
		v2Fnd := mustRule(t, r3.Findings, RuleCVEPackage)
		if v2Fnd.Fingerprint == v1Fnd.Fingerprint || v2Fnd.Status != models.FindingStatusOpen {
			t.Fatalf("scan 3 v2 inherited v1 suppression: fp=%q status=%q (v1 fp=%q)", v2Fnd.Fingerprint, v2Fnd.Status, v1Fnd.Fingerprint)
		}
	})

	t.Run("bare Fedora and CentOS preserve distro names across normalization, cache keys, and bundle lookup", func(t *testing.T) {
		if normalizeEcosystem("Fedora") != "Fedora" || normalizeEcosystem("fedora:40") != "Fedora:40" ||
			normalizeEcosystem("CentOS") != "CentOS" || normalizeEcosystem("centos:9") != "CentOS:9" {
			t.Fatalf("normalizeEcosystem bare Fedora/CentOS = (%q,%q,%q,%q)", normalizeEcosystem("Fedora"), normalizeEcosystem("fedora:40"), normalizeEcosystem("CentOS"), normalizeEcosystem("centos:9"))
		}
		fedPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Fedora", Manager: "rpm"}
		cenPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "CentOS", Manager: "rpm"}
		rhPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat", Manager: "rpm"}
		if OSVPackageCacheKey(fedPkg) == OSVPackageCacheKey(rhPkg) || OSVPackageCacheKey(cenPkg) == OSVPackageCacheKey(rhPkg) || OSVPackageCacheKey(fedPkg) == OSVPackageCacheKey(cenPkg) {
			t.Fatalf("Fedora/CentOS/Red Hat cache keys collided: fed=%q cen=%q rh=%q", OSVPackageCacheKey(fedPkg), OSVPackageCacheKey(cenPkg), OSVPackageCacheKey(rhPkg))
		}
		bundle := &OfflineBundle{
			GeneratedAt: time.Now(),
			Advisories: []models.TriageAdvisory{
				{ID: "FEDORA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8810"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Fedora:40", Introduced: "0", Fixed: "2.0"}}},
				{ID: "CENTOS-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8811"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "CentOS:9", Introduced: "0", Fixed: "2.0"}}},
				{ID: "RHSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8812"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0"}}},
			},
		}
		_, fedOutcomes, _, err := bundle.QueryBatchReport(context.Background(), []models.PackageInfo{fedPkg, cenPkg})
		if err != nil || len(fedOutcomes) != 2 ||
			len(fedOutcomes[0].Vulns) != 1 || fedOutcomes[0].Vulns[0].ID != "FEDORA-1" ||
			len(fedOutcomes[1].Vulns) != 1 || fedOutcomes[1].Vulns[0].ID != "CENTOS-1" {
			t.Fatalf("bare Fedora/CentOS bundle lookup = %+v err=%v", fedOutcomes, err)
		}
	})

	t.Run("HEAD raw Debian PPA finding survives mixed live rescan and filtered-only live batch resolves removed official package", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "ppa-live-host", Hostname: "ppa-live", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		offPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
		// Mixed official + PPA live-only rescan must preserve HEAD-persisted raw Debian:12 PPA finding via historical origin.
		mixedFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{offPkg, ppaPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		mixedRes := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-mix", HostID: host.ID, Facts: mixedFacts, CreatedAt: now}, nil, policy, nil)
		headPPAFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
		headPPA := models.Finding{
			ID: "f-head-ppa", HostID: host.ID, SnapshotID: "s-prev", Fingerprint: headPPAFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs: []string{"CVE-2026-8820"},
			Evidence: map[string]any{
				"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12",
				"evidence_snapshot_id": "s-prev",
			},
		}
		CarryForwardUnverifiedFindingsWithOptions(&mixedRes, mixedFacts, map[string]models.Finding{headPPAFP: headPPA}, CarryForwardOptions{
			Host: host, OSVEvaluated: mixedRes.OSVEvaluated, OSVFailed: mixedRes.OSVFailed, OSVUnavailable: mixedRes.OSVUnavailable,
			SnapshotPackages:       map[string][]models.PackageInfo{"s-prev": {offPkg, ppaPkg}},
			SnapshotDistroVersions: map[string]string{"s-prev": "12"},
		})
		gotPPA := ruleFindings(mixedRes.Findings, RuleCVEPackage)
		if len(gotPPA) != 1 || gotPPA[0].Fingerprint != headPPAFP || gotPPA[0].Evidence["osv_ecosystem"] != models.EcosystemThirdParty {
			t.Fatalf("mixed live rescan HEAD PPA findings = %+v, want preserved with osv_ecosystem=ThirdParty", gotPPA)
		}

		// Removing official curl leaving only unrelated PPA widget must NOT set OSVUnavailable and must resolve curl.
		onlyPPAFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{ppaPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		onlyPPARes := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ppa-only", HostID: host.ID, Facts: onlyPPAFacts, CreatedAt: now}, nil, policy, nil)
		if onlyPPARes.OSVUnavailable {
			t.Fatal("filtered-only live OSV batch must not set OSVUnavailable")
		}
		offFP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "debian:12")
		offPrev := models.Finding{
			ID: "f-off-curl", HostID: host.ID, SnapshotID: "s-prev", Fingerprint: offFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8821"},
			Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": "s-prev"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&onlyPPARes, onlyPPAFacts, map[string]models.Finding{offFP: offPrev, headPPAFP: headPPA}, CarryForwardOptions{
			Host: host, OSVEvaluated: onlyPPARes.OSVEvaluated, OSVFailed: onlyPPARes.OSVFailed, OSVUnavailable: onlyPPARes.OSVUnavailable,
			SnapshotPackages:       map[string][]models.PackageInfo{"s-prev": {offPkg, ppaPkg}},
			SnapshotDistroVersions: map[string]string{"s-prev": "12"},
		})
		onlyPPACVEs := ruleFindings(onlyPPARes.Findings, RuleCVEPackage)
		if len(onlyPPACVEs) != 1 || onlyPPACVEs[0].Fingerprint != headPPAFP {
			t.Fatalf("filtered-only live batch CVEs = %+v, want only PPA widget preserved and removed curl resolved", onlyPPACVEs)
		}
	})

	t.Run("capacity-1 eviction preserves active detail ownership so failed refresh invalidates superseded flight for retry and GetAdvisory", func(t *testing.T) {
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		d1Started := make(chan struct{})
		releaseD1 := make(chan struct{})
		var failRefresh atomic.Bool
		var detailHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failRefresh.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-ACT-D"}}}
					} else {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-ACT-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-ACT-D" {
				hit := detailHits.Add(1)
				if hit == 1 {
					close(d1Started)
					<-releaseD1
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "OSV-ACT-D", "summary": "stale critical",
						"database_specific": map[string]any{"severity": "CRITICAL"},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-ACT-D", "summary": "fresh low",
					"database_specific": map[string]any{"severity": "LOW"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 1
		aDone := make(chan struct{})
		go func() {
			_, _, _ = client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA})
			close(aDone)
		}()
		<-d1Started
		// Join GetAdvisory to the in-flight D before eviction and failed refresh.
		advDone := make(chan struct{})
		go func() {
			_, _ = client.GetAdvisory(context.Background(), "OSV-ACT-D")
			close(advDone)
		}()
		time.Sleep(15 * time.Millisecond)
		// Evict A from pkgVulnIDs with B while A's detail flight is still blocked.
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			close(releaseD1)
			t.Fatalf("evict A with B: %v", err)
		}
		// Fail A's refresh; active ownership must still detach and invalidate D's flight.
		failRefresh.Store(true)
		_, _, refErr := client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA})
		if refErr == nil {
			close(releaseD1)
			t.Fatal("expected RefreshBatchReport(A) to fail")
		}
		failRefresh.Store(false)
		// Retry A before releasing D1: retry must run a fresh detail fetch and observe LOW, not stale CRITICAL.
		retryOut, retryRep, retryErr := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA})
		if retryErr != nil || retryRep.Incomplete() || len(retryOut["pkg-a@1.0"]) != 1 || retryOut["pkg-a@1.0"][0].Severity != models.SeverityLow {
			close(releaseD1)
			t.Fatalf("retry A = out:%+v rep:%+v err:%v, want fresh LOW", retryOut, retryRep, retryErr)
		}
		close(releaseD1)
		<-aDone
		<-advDone
		client.mu.RLock()
		if rawEl := client.rawDetails.entries["OSV-ACT-D"]; rawEl != nil {
			if sev := databaseSeverity(rawEl.Value.(ttlEntry[string, osvVuln]).value.DatabaseSpecific); sev == "CRITICAL" {
				client.mu.RUnlock()
				t.Fatal("superseded flight overwrote rawDetails with stale CRITICAL")
			}
		}
		if advEl := client.advisoryCache.entries["OSV-ACT-D"]; advEl != nil {
			if advEl.Value.(ttlEntry[string, models.TriageAdvisory]).value.Severity == models.SeverityCritical {
				client.mu.RUnlock()
				t.Fatal("joining GetAdvisory cached stale CRITICAL from superseded flight")
			}
		}
		client.mu.RUnlock()
	})

	t.Run("toxic findings persist release-qualified osv_ecosystem on emission and legacy recovery", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "tox-eco-host", Hostname: "tox-eco", OS: "linux", Distro: "ubuntu", DistroVersion: "22.04"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "22.04"},
			Packages:              []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			Ports:                 []models.ListeningSocket{{Port: 80, Protocol: "tcp", BindAddress: "0.0.0.0", Process: "nginx", PID: 42, Public: true}},
			Firewall:              models.FirewallPosture{Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		res := New(&fakeOSV{vulns: map[string][]Vulnerability{"nginx@1.0": {{ID: "USN-TOX-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8830"}}}}}).
			AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-tox", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
		tox := mustRule(t, res.Findings, RuleToxicPublicService)
		if tox.Evidence["ecosystem"] != "Ubuntu" || tox.Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
			t.Fatalf("emitted toxic evidence = %+v, want ecosystem=Ubuntu and osv_ecosystem=Ubuntu:22.04", tox.Evidence)
		}
		// Legacy toxic finding without ecosystem/osv_ecosystem recovered from raw Ubuntu 22.04 inventory must persist Ubuntu:22.04.
		legToxFP := Fingerprint(host.ID, RuleToxicPublicService, "service", "nginx", "80")
		legTox := models.Finding{
			ID: "f-leg-tox", HostID: host.ID, SnapshotID: "s-tox", Fingerprint: legToxFP,
			RuleID: RuleToxicPublicService, Category: models.CategoryToxicCombo, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8830"},
			Evidence: map[string]any{"package": "nginx", "version": "1.0", "port": 80, "evidence_snapshot_id": "s-tox"},
		}
		emptyRes := AnalysisResult{OSVFailed: true}
		CarryForwardUnverifiedFindingsWithOptions(&emptyRes, facts, map[string]models.Finding{legToxFP: legTox}, CarryForwardOptions{
			Host: host, OSVFailed: true,
			SnapshotPackages:       map[string][]models.PackageInfo{"s-tox": facts.Packages},
			SnapshotDistroVersions: map[string]string{"s-tox": "22.04"},
		})
		carriedTox := mustRule(t, emptyRes.Findings, RuleToxicPublicService)
		if carriedTox.Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
			t.Fatalf("carried legacy toxic osv_ecosystem = %v, want Ubuntu:22.04", carriedTox.Evidence["osv_ecosystem"])
		}
	})

	t.Run("paginated v2 after coinstalled v1+v2 is not replaced by suppressed v1 and failed coinstalled scans persist version_disambiguated", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "co-inc-host", Hostname: "co-inc", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
			return models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages:              pkgs,
				CollectorReports: map[string]models.CollectorReport{
					"packages":  lane4aKernelTestReport(now),
					"ports":     lane4aKernelTestReport(now),
					"processes": lane4aKernelTestReport(now),
				},
			}
		}
		v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		// Scenario A: Suppress vulnerable v1 alongside clean v2, remove v1, then return paginated positive for v2.
		fCo := mkFacts(v1Pkg, v2Pkg)
		rCo := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-COINC-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8841"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "sc1", HostID: host.ID, Facts: fCo, CreatedAt: now}, nil, policy, nil)
		v1Co := mustRule(t, rCo.Findings, RuleCVEPackage)
		supCo := models.Suppression{ID: "sup-v1-co", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Co.Fingerprint, CreatedAt: now}
		fV2 := mkFacts(v2Pkg)
		rPagV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-COINC-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8842"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "sc2", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{supCo})
		rPagV2.OSVFailed = true
		rPagV2.OSVEvaluated = false
		rPagV2.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(v2Pkg): {}}
		CarryForwardUnverifiedFindingsWithOptions(&rPagV2, fV2, map[string]models.Finding{v1Co.Fingerprint: v1Co}, CarryForwardOptions{
			Host: host, OSVFailed: true, OSVEvaluated: false, Suppressions: []models.Suppression{supCo}, ApplySuppressions: true,
			PreviousPackages: fCo.Packages, PreviousSnapshotID: "sc1", PreviousDistroVersion: "24.04",
		})
		pagCVEs := ruleFindings(rPagV2.Findings, RuleCVEPackage)
		foundOpenV2 := false
		for _, f := range pagCVEs {
			if f.Evidence["version"] == "2.0" && f.Status == models.FindingStatusOpen && f.Fingerprint != v1Co.Fingerprint {
				foundOpenV2 = true
			}
		}
		if !foundOpenV2 || len(pagCVEs) != 2 {
			t.Fatalf("paginated v2 after v1+v2 coinstall = %+v, want open v2 and separately carried v1", pagCVEs)
		}

		// Scenario B: Suppress sole v1, fail OSV scans with v1+v2 then sole v2, then detect v2; carried v1 must acquire version_disambiguated.
		fSole1 := mkFacts(v1Pkg)
		rSole1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-SOL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8843"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "ss1", HostID: host.ID, Facts: fSole1, CreatedAt: now}, nil, policy, nil)
		v1Sole := mustRule(t, rSole1.Findings, RuleCVEPackage)
		supSole := models.Suppression{ID: "sup-v1-sole", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Sole.Fingerprint, CreatedAt: now}
		rFailCo := AnalysisResult{OSVFailed: true}
		CarryForwardUnverifiedFindingsWithOptions(&rFailCo, fCo, map[string]models.Finding{v1Sole.Fingerprint: v1Sole}, CarryForwardOptions{
			Host: host, OSVFailed: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
			PreviousPackages: fSole1.Packages, PreviousSnapshotID: "ss1", PreviousDistroVersion: "24.04",
		})
		carriedCo := mustRule(t, rFailCo.Findings, RuleCVEPackage)
		if !evidenceBool(carriedCo.Evidence, "version_disambiguated") {
			t.Fatalf("carried v1 during failed v1+v2 scan missing version_disambiguated: %+v", carriedCo.Evidence)
		}
		rFailV2 := AnalysisResult{OSVFailed: true}
		CarryForwardUnverifiedFindingsWithOptions(&rFailV2, fV2, map[string]models.Finding{carriedCo.Fingerprint: carriedCo}, CarryForwardOptions{
			Host: host, OSVFailed: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
			PreviousPackages: fCo.Packages, PreviousSnapshotID: "ss2", PreviousDistroVersion: "24.04",
		})
		carriedV2 := mustRule(t, rFailV2.Findings, RuleCVEPackage)
		rOKV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-SOL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8844"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "ss4", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(3 * time.Minute)}, nil, policy, []models.Suppression{supSole})
		CarryForwardUnverifiedFindingsWithOptions(&rOKV2, fV2, map[string]models.Finding{carriedV2.Fingerprint: carriedV2}, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
			PreviousPackages: fV2.Packages, PreviousSnapshotID: "ss3", PreviousDistroVersion: "24.04",
		})
		gotV2 := mustRule(t, rOKV2.Findings, RuleCVEPackage)
		if gotV2.Fingerprint == v1Sole.Fingerprint || gotV2.Status != models.FindingStatusOpen {
			t.Fatalf("v2 after failed coinstalled scans inherited v1 suppression: fp=%q status=%q", gotV2.Fingerprint, gotV2.Status)
		}
	})

	t.Run("pruned legacy Debian PPA suppression does not transfer to official Debian package", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "pruned-ppa-host", Hostname: "pruned-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		offPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{offPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		legacyFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
		prunedHist := models.Finding{
			ID: "f-pruned-ppa", HostID: host.ID, SnapshotID: "snap-pruned", Fingerprint: legacyFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusResolved,
			CVEIDs:   []string{"CVE-2026-8850"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-pruned"},
		}
		sup := models.Suppression{ID: "sup-pruned-ppa", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legacyFP, CreatedAt: now}
		res := New(&fakeOSV{vulns: map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-8851", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8851"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-off", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, nil, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			SuppressedHistory: map[string]models.Finding{legacyFP: prunedHist},
		})
		got := mustRule(t, res.Findings, RuleCVEPackage)
		if got.Fingerprint == legacyFP || got.Status != models.FindingStatusOpen {
			t.Fatalf("official Debian widget inherited pruned legacy PPA suppression: fp=%q status=%q", got.Fingerprint, got.Status)
		}
	})

	t.Run("canceling A while GetAdvisory shares its detail flight retains active ownership across capacity-1 eviction and failed refresh", func(t *testing.T) {
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		d1Started := make(chan struct{})
		releaseD1 := make(chan struct{})
		var failRefresh atomic.Bool
		var detailHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failRefresh.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-CAN-D"}}}
					} else {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-CAN-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-CAN-D" {
				if detailHits.Add(1) == 1 {
					close(d1Started)
					<-releaseD1
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "OSV-CAN-D", "summary": "stale critical",
						"database_specific": map[string]any{"severity": "CRITICAL"},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-CAN-D", "summary": "fresh low",
					"database_specific": map[string]any{"severity": "LOW"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 1
		ctxA, cancelA := context.WithCancel(context.Background())
		aDone := make(chan struct{})
		go func() {
			_, _, _ = client.QueryBatchReport(ctxA, []models.PackageInfo{pkgA})
			close(aDone)
		}()
		<-d1Started
		advDone := make(chan struct{})
		go func() {
			_, _ = client.GetAdvisory(context.Background(), "OSV-CAN-D")
			close(advDone)
		}()
		time.Sleep(15 * time.Millisecond)
		// Cancel A and wait for its batch goroutine to exit while GetAdvisory keeps the shared detail flight alive.
		cancelA()
		<-aDone
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			close(releaseD1)
			t.Fatalf("evict A with B: %v", err)
		}
		failRefresh.Store(true)
		if _, _, err := client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA}); err == nil {
			close(releaseD1)
			t.Fatal("expected RefreshBatchReport(A) to fail")
		}
		failRefresh.Store(false)
		retryOut, retryRep, retryErr := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA})
		if retryErr != nil || retryRep.Incomplete() || len(retryOut["pkg-a@1.0"]) != 1 || retryOut["pkg-a@1.0"][0].Severity != models.SeverityLow {
			close(releaseD1)
			t.Fatalf("retry A after canceled shared flight = out:%+v rep:%+v err:%v, want fresh LOW", retryOut, retryRep, retryErr)
		}
		close(releaseD1)
		<-advDone
		client.mu.RLock()
		if advEl := client.advisoryCache.entries["OSV-CAN-D"]; advEl != nil {
			if advEl.Value.(ttlEntry[string, models.TriageAdvisory]).value.Severity == models.SeverityCritical {
				client.mu.RUnlock()
				t.Fatal("joining GetAdvisory cached stale CRITICAL after A canceled and failed refresh")
			}
		}
		client.mu.RUnlock()
	})

	t.Run("filtered-only multi-arch PPA collision is not incomplete and resolves unrelated removed official findings", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "ppa-coll-host", Hostname: "ppa-coll", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected live OSV request for filtered-only PPA batch: %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		ppaAmd := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		ppa386 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		_, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{ppaAmd, ppa386})
		if err != nil || rep.PackageKeyCollision || rep.Incomplete() {
			t.Fatalf("filtered-only dual-arch PPA report = %+v err=%v, want non-collision complete", rep, err)
		}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{ppaAmd, ppa386},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ppac", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
		if res.OSVFailed || res.OSVUnavailable {
			t.Fatalf("filtered-only dual-arch PPA flags = failed:%t unavailable:%t, want both false", res.OSVFailed, res.OSVUnavailable)
		}
		offFP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "debian:12")
		offPrev := models.Finding{
			ID: "f-off-rm", HostID: host.ID, SnapshotID: "s-old", Fingerprint: offFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8860"},
			Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "osv_ecosystem": "Debian:12"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{offFP: offPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
		})
		if got := ruleFindings(res.Findings, RuleCVEPackage); len(got) != 0 {
			t.Fatalf("removed official curl remained under dual-arch PPA inventory: %+v", got)
		}
	})

	t.Run("SnapshotPackages coinstallation blocks v2 suppression and preserves version_disambiguated across v1-only rescan", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "snap-co-host", Hostname: "snap-co", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
			return models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages:              pkgs,
				CollectorReports: map[string]models.CollectorReport{
					"packages":  lane4aKernelTestReport(now),
					"ports":     lane4aKernelTestReport(now),
					"processes": lane4aKernelTestReport(now),
				},
			}
		}
		legacyV1FP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "ubuntu:24.04")
		legacyV1 := models.Finding{
			ID: "f-leg-v1", HostID: host.ID, SnapshotID: "s-co", Fingerprint: legacyV1FP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8901"},
			Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04", "evidence_snapshot_id": "s-co"},
		}
		sup := models.Suppression{ID: "sup-leg-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legacyV1FP, CreatedAt: now}
		// (a) Direct v2-only rescan with empty PreviousPackages (async/reeval) must see v1+v2 in SnapshotPackages["s-co"] and not suppress v2.
		fV2 := mkFacts(v2Pkg)
		rV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-8902", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8902"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v2", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&rV2, fV2, map[string]models.Finding{legacyV1FP: legacyV1}, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
			SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
		})
		gotV2 := mustRule(t, rV2.Findings, RuleCVEPackage)
		if gotV2.Fingerprint == legacyV1FP || gotV2.Status != models.FindingStatusOpen {
			t.Fatalf("v2 inherited legacy SnapshotPackages coinstalled v1 suppression: fp=%q status=%q", gotV2.Fingerprint, gotV2.Status)
		}
		// (b) Authoritative v1-only rescan must stamp version_disambiguated from SnapshotPackages["s-co"] on both matched previous and restored history.
		fV1 := mkFacts(v1Pkg)
		rV1Match := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-8901", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v1m", HostID: host.ID, Facts: fV1, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&rV1Match, fV1, map[string]models.Finding{legacyV1FP: legacyV1}, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
			SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
		})
		gotV1Match := mustRule(t, rV1Match.Findings, RuleCVEPackage)
		if !evidenceBool(gotV1Match.Evidence, "version_disambiguated") {
			t.Fatalf("matched v1-only rescan lost historical version_disambiguated: %+v", gotV1Match.Evidence)
		}
		legacyV1Res := legacyV1
		legacyV1Res.Status = models.FindingStatusResolved
		rV1Hist := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-8901", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"}}}}}).
			Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v1h", HostID: host.ID, Facts: fV1, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
		CarryForwardUnverifiedFindingsWithOptions(&rV1Hist, fV1, nil, CarryForwardOptions{
			Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
			SuppressedHistory:      map[string]models.Finding{legacyV1FP: legacyV1Res},
			SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
			SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
		})
		gotV1Hist := mustRule(t, rV1Hist.Findings, RuleCVEPackage)
		if !evidenceBool(gotV1Hist.Evidence, "version_disambiguated") {
			t.Fatalf("restored v1-only rescan lost historical version_disambiguated: %+v", gotV1Hist.Evidence)
		}
	})

	t.Run("pruned and mixed-origin legacy Debian PPA findings are retained on live OSV rescan without transferring suppressions", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "ambig-ppa-host", Hostname: "ambig-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		offPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
		curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{curlPkg, ppaPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		// (a) Pruned snapshot on open legacy Debian:12 PPA finding must still retain finding against unevaluated PPA widget.
		prunedFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
		prunedPrev := models.Finding{
			ID: "f-pruned-open", HostID: host.ID, SnapshotID: "snap-gone", Fingerprint: prunedFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8910"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "i386", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-gone"},
		}
		resPruned := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-p", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
		CarryForwardUnverifiedFindingsWithOptions(&resPruned, facts, map[string]models.Finding{prunedFP: prunedPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: resPruned.OSVEvaluated, OSVFailed: resPruned.OSVFailed, OSVUnavailable: resPruned.OSVUnavailable,
		})
		if got := ruleFindings(resPruned.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != prunedFP {
			t.Fatalf("pruned open legacy PPA finding on live rescan = %+v, want conservatively retained", got)
		}
		// (b) Archless legacy finding with mixed official + PPA historical candidates is ambiguous and retained when official sibling is removed.
		mixedPrev := prunedPrev
		mixedPrev.ID = "f-mixed-open"
		mixedPrev.SnapshotID = "snap-mixed"
		mixedPrev.Evidence = map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-mixed"}
		resMixed := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-m", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
		CarryForwardUnverifiedFindingsWithOptions(&resMixed, facts, map[string]models.Finding{prunedFP: mixedPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: resMixed.OSVEvaluated, OSVFailed: resMixed.OSVFailed, OSVUnavailable: resMixed.OSVUnavailable,
			SnapshotPackages:       map[string][]models.PackageInfo{"snap-mixed": {offPkg, ppaPkg}},
			SnapshotDistroVersions: map[string]string{"snap-mixed": "12"},
		})
		if got := ruleFindings(resMixed.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != prunedFP {
			t.Fatalf("mixed-origin archless legacy finding after official removal = %+v, want retained", got)
		}
	})

	t.Run("linux-meta excluded package is tracked unevaluated even when BundleEvaluated is true", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "meta-excl-host", Hostname: "meta-excl", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		bundle := &OfflineBundle{
			GeneratedAt: now,
			Advisories: []models.TriageAdvisory{{
				ID: "USN-UNREL", Severity: models.SeverityLow, Aliases: []string{"CVE-2026-8920"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "zlib", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
			}},
		}
		client := NewOSVClient("http://127.0.0.1:1", nil)
		client.SetOfflineBundle(bundle, true)
		metaPkg := models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1010", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"}
		zlibPkg := models.PackageInfo{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              []models.PackageInfo{metaPkg, zlibPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-meta", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
		prevFP := Fingerprint(host.ID, RuleCVEPackage, "package", "linux-oracle", "ubuntu:24.04")
		prev := models.Finding{
			ID: "f-linux-oracle", HostID: host.ID, SnapshotID: "s-old", Fingerprint: prevFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8921"},
			Evidence: map[string]any{"package": "linux-oracle", "version": "6.8.0-1010", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
			Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
		})
		foundOracle := false
		for _, f := range ruleFindings(res.Findings, RuleCVEPackage) {
			if f.Fingerprint == prevFP {
				foundOracle = true
			}
		}
		if !foundOracle {
			t.Fatalf("linux-oracle switched to linux-meta-oracle was dropped despite bundle-excluded source: %+v", ruleFindings(res.Findings, RuleCVEPackage))
		}
	})

	t.Run("GetAdvisory does not cache orphaned detail after capacity-1 eviction and ClearCache isolates stale active ownership", func(t *testing.T) {
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		// (a) Release D1 after eviction but BEFORE failed refresh: GetAdvisory must not cache orphaned CRITICAL into advisoryCache.
		d1Started := make(chan struct{})
		releaseD1 := make(chan struct{})
		var failRef atomic.Bool
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failRef.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-ORPH-D"}}}
					} else {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-ORPH-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-ORPH-D" {
				if hits.Add(1) == 1 {
					close(d1Started)
					<-releaseD1
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "OSV-ORPH-D", "summary": "stale critical",
						"database_specific": map[string]any{"severity": "CRITICAL"},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-ORPH-D", "summary": "fresh low",
					"database_specific": map[string]any{"severity": "LOW"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 1
		ctxA, cancelA := context.WithCancel(context.Background())
		aDone := make(chan struct{})
		go func() {
			_, _, _ = client.QueryBatchReport(ctxA, []models.PackageInfo{pkgA})
			close(aDone)
		}()
		<-d1Started
		advDone := make(chan struct{})
		go func() {
			_, _ = client.GetAdvisory(context.Background(), "OSV-ORPH-D")
			close(advDone)
		}()
		time.Sleep(15 * time.Millisecond)
		cancelA()
		<-aDone
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			close(releaseD1)
			t.Fatalf("evict A with B: %v", err)
		}
		// Release D1 and await advDone BEFORE failed refresh.
		close(releaseD1)
		<-advDone
		failRef.Store(true)
		_, _, _ = client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA})
		failRef.Store(false)
		adv, err := client.GetAdvisory(context.Background(), "OSV-ORPH-D")
		if err != nil || adv.Severity != models.SeverityLow {
			t.Fatalf("GetAdvisory after orphaned flight = %+v err=%v, want fresh LOW", adv, err)
		}

		// (b) ClearCache must drop pre-clear activePkgVulnIDs so failing A's refresh cannot invalidate B's post-clear D lookup.
		clrAStarted := make(chan struct{})
		releaseClrA := make(chan struct{})
		clrBStarted := make(chan struct{})
		releaseClrB := make(chan struct{})
		var failClrA atomic.Bool
		var clrHits atomic.Int32
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failClrA.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i := range req.Queries {
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-CLR-D"}}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-CLR-D" {
				switch clrHits.Add(1) {
				case 1:
					close(clrAStarted)
					<-releaseClrA
				case 2:
					close(clrBStarted)
					<-releaseClrB
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-CLR-D", "summary": "detail",
					"database_specific": map[string]any{"severity": "HIGH"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv2.Close()
		c2 := NewOSVClient(srv2.URL, srv2.Client())
		c2ADone := make(chan struct{})
		go func() {
			_, _, _ = c2.QueryBatchReport(context.Background(), []models.PackageInfo{pkgA})
			close(c2ADone)
		}()
		<-clrAStarted
		c2.ClearCache()
		var bRep OSVBatchReport
		var bErr error
		c2BDone := make(chan struct{})
		go func() {
			_, bRep, bErr = c2.QueryBatchReport(context.Background(), []models.PackageInfo{pkgB})
			close(c2BDone)
		}()
		<-clrBStarted
		failClrA.Store(true)
		_, _, _ = c2.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA})
		close(releaseClrB)
		<-c2BDone
		close(releaseClrA)
		<-c2ADone
		if bErr != nil || bRep.DetailFetchFailed || bRep.Incomplete() {
			t.Fatalf("post-ClearCache B lookup invalidated by pre-clear A refresh: rep=%+v err=%v", bRep, bErr)
		}
	})

	t.Run("pruned blank-ecosystem legacy finding is retained when third-party deb package is skipped and rawDetails generation guards advisory publication", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "blank-ppa-host", Hostname: "blank-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					if q.Package.Name == "pkg-gen-a" {
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-GEN-D"}}}
					} else if q.Package.Name == "pkg-gen-b" {
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-GEN-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					} else {
						results[i] = map[string]any{}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-GEN-D" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-GEN-D", "summary": "gen detail",
					"database_specific": map[string]any{"severity": "HIGH"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{curlPkg, ppaPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		blankFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
		blankPrev := models.Finding{
			ID: "f-blank-ppa", HostID: host.ID, SnapshotID: "snap-pruned-blank", Fingerprint: blankFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8930"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned-blank"},
		}
		res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-bp", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
		CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{blankFP: blankPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
		})
		if got := ruleFindings(res.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != blankFP {
			t.Fatalf("pruned blank-eco legacy finding with unevaluated PPA widget = %+v, want conservatively retained", got)
		}

		// Evicting package history after reading cached rawDetails must invalidate rawDetails.hasGen even while detailEpochs remains valid.
		genClient := NewOSVClient(srv.URL, srv.Client())
		genClient.maxCacheEntries = 1
		pkgGenA := models.PackageInfo{Name: "pkg-gen-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		pkgGenB := models.PackageInfo{Name: "pkg-gen-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		if _, err := genClient.QueryBatch(context.Background(), []models.PackageInfo{pkgGenA}); err != nil {
			t.Fatalf("populate pkgGenA: %v", err)
		}
		cachedDetail, err := genClient.fetchDetailWithExpiry(context.Background(), "OSV-GEN-D")
		if err != nil || !cachedDetail.detailCacheable || cachedDetail.rawGen == 0 {
			t.Fatalf("fetchDetailWithExpiry cached raw = %+v err=%v, want detailCacheable with non-zero rawGen", cachedDetail, err)
		}
		if _, err := genClient.QueryBatch(context.Background(), []models.PackageInfo{pkgGenB}); err != nil {
			t.Fatalf("evict pkgGenA with pkgGenB: %v", err)
		}
		genClient.mu.RLock()
		epValid := genClient.detailEpochs.validOrdinary("OSV-GEN-D", cachedDetail.ep)
		genStillValid := genClient.rawDetails.hasGen("OSV-GEN-D", cachedDetail.rawGen, time.Now())
		genClient.mu.RUnlock()
		if !epValid || genStillValid {
			t.Fatalf("post-eviction rawDetails check = epValid:%t genStillValid:%t, want epValid:true genStillValid:false", epValid, genStillValid)
		}
	})

	t.Run("manager-dpkg pruned PPA and blank-identity PPA upgrade alongside Fedora survive live OSV skips", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "dpkg-ppa-host", Hostname: "dpkg-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
		policy := models.DefaultPolicy(models.DefaultWorkspaceID)
		policy.EnableOSV = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer srv.Close()
		client := NewOSVClient(srv.URL, srv.Client())
		ppaV1 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		ppaV2 := models.PackageInfo{Name: "widget", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
		fedV1 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "x86_64", Ecosystem: "Fedora:40", Manager: "rpm"}
		curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}

		// (a) Pruned legacy finding with blank ecosystem and manager:dpkg must survive live OSV skip of matching PPA.
		facts1 := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{curlPkg, ppaV1},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		mgrFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "dpkg")
		mgrPrev := models.Finding{
			ID: "f-mgr-dpkg", HostID: host.ID, SnapshotID: "snap-pruned-dpkg", Fingerprint: mgrFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8940"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "manager": "dpkg", "evidence_snapshot_id": "snap-pruned-dpkg"},
		}
		res1 := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-dp1", HostID: host.ID, Facts: facts1, CreatedAt: now}, nil, policy, nil)
		CarryForwardUnverifiedFindingsWithOptions(&res1, facts1, map[string]models.Finding{mgrFP: mgrPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: res1.OSVEvaluated, OSVFailed: res1.OSVFailed, OSVUnavailable: res1.OSVUnavailable,
		})
		if got := ruleFindings(res1.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != mgrFP {
			t.Fatalf("pruned manager:dpkg PPA finding on live rescan = %+v, want retained", got)
		}

		// (b) Pruned blank-identity PPA widget@1.0 upgraded to unevaluated PPA widget@2.0 alongside clean Fedora widget@1.0.
		facts2 := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:              []models.PackageInfo{fedV1, ppaV2},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
		blankFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
		blankPrev := models.Finding{
			ID: "f-blank-up", HostID: host.ID, SnapshotID: "snap-pruned-up", Fingerprint: blankFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			CVEIDs:   []string{"CVE-2026-8941"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned-up"},
		}
		res2 := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-dp2", HostID: host.ID, Facts: facts2, CreatedAt: now}, nil, policy, nil)
		CarryForwardUnverifiedFindingsWithOptions(&res2, facts2, map[string]models.Finding{blankFP: blankPrev}, CarryForwardOptions{
			Host: host, OSVEvaluated: res2.OSVEvaluated, OSVFailed: res2.OSVFailed, OSVUnavailable: res2.OSVUnavailable,
		})
		if got := ruleFindings(res2.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != blankFP {
			t.Fatalf("pruned blank PPA widget@1->2 alongside clean Fedora widget@1 = %+v, want retained", got)
		}
	})

	t.Run("GetAdvisory-first shared flight enforces joined caller ownership, strict OSV event validation, and per-ID refresh ordering", func(t *testing.T) {
		// (a) GetAdvisory starts D first, package A joins and cancels, B evicts A at cap 1, D completes -> must not cache stale CRITICAL.
		pkgA := models.PackageInfo{Name: "pkg-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		pkgB := models.PackageInfo{Name: "pkg-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		d1Started := make(chan struct{})
		releaseD1 := make(chan struct{})
		var failRef atomic.Bool
		var dHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				var req struct {
					Queries []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
					} `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				if len(req.Queries) == 1 && req.Queries[0].Package.Name == "pkg-a" && failRef.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				results := make([]map[string]any, len(req.Queries))
				for i, q := range req.Queries {
					switch q.Package.Name {
					case "pkg-a":
						results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-FIRST-D"}}}
					case "pkg-mal":
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-MAL-EV", "summary": "bad events",
							"affected": []map[string]any{{
								"package": map[string]any{"name": "pkg-mal", "ecosystem": "Ubuntu:24.04"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "2"}, {}}}},
							}},
						}}}
					default:
						results[i] = map[string]any{"vulns": []map[string]any{{
							"id": "OSV-FIRST-B", "summary": "inline b",
							"database_specific": map[string]any{"severity": "LOW"},
						}}}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
				return
			}
			if r.URL.Path == "/v1/vulns/OSV-FIRST-D" {
				if dHits.Add(1) == 1 {
					close(d1Started)
					<-releaseD1
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "OSV-FIRST-D", "summary": "stale critical",
						"database_specific": map[string]any{"severity": "CRITICAL"},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "OSV-FIRST-D", "summary": "fresh low",
					"database_specific": map[string]any{"severity": "LOW"},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		var releaseD1Once sync.Once
		unlockD1 := func() { releaseD1Once.Do(func() { close(releaseD1) }) }
		defer unlockD1()
		client := NewOSVClient(srv.URL, srv.Client())
		client.maxCacheEntries = 1
		advDone := make(chan struct{})
		go func() {
			_, _ = client.GetAdvisory(context.Background(), "OSV-FIRST-D")
			close(advDone)
		}()
		select {
		case <-d1Started:
		case <-advDone:
			t.Fatal("GetAdvisory finished before blocking on detail fetch")
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for GetAdvisory detail fetch start")
		}
		ctxA, cancelA := context.WithCancel(context.Background())
		defer cancelA()
		aDone := make(chan struct{})
		go func() {
			_, _, _ = client.QueryBatchReport(ctxA, []models.PackageInfo{pkgA})
			close(aDone)
		}()
		pkgAKey := osvCacheKey("Ubuntu:24.04", pkgA)
		attachDeadline := time.Now().Add(2 * time.Second)
		attached := false
		for time.Now().Before(attachDeadline) {
			client.mu.Lock()
			if client.activePkgVulnIDs[pkgAKey]["OSV-FIRST-D"] >= 2 {
				attached = true
			}
			client.mu.Unlock()
			if attached {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if !attached {
			t.Fatal("timed out waiting for pkg-a to attach guard to shared detail flight")
		}
		cancelA()
		select {
		case <-aDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for canceled pkg-a query to exit")
		}
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkgB}); err != nil {
			t.Fatalf("evict A with B: %v", err)
		}
		unlockD1()
		select {
		case <-advDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for GetAdvisory flight to finish")
		}
		failRef.Store(true)
		_, _, _ = client.RefreshBatchReport(context.Background(), []models.PackageInfo{pkgA})
		failRef.Store(false)
		freshAdv, err := client.GetAdvisory(context.Background(), "OSV-FIRST-D")
		if err != nil || freshAdv.Severity != models.SeverityLow {
			t.Fatalf("GetAdvisory-first joined flight cached stale CRITICAL: got=%+v err=%v", freshAdv, err)
		}

		// (b) Malformed event object in events:[{"introduced":"2"},{}] must fail validation and report incomplete.
		pkgMal := models.PackageInfo{Name: "pkg-mal", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		_, malRep, _ := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgMal})
		if !malRep.Incomplete() || !malRep.DetailFetchFailed {
			t.Fatalf("malformed range event report = %+v, want DetailFetchFailed and Incomplete", malRep)
		}
		if osvDetailPayloadValid("OSV-BAD-VER", osvVuln{
			ID: "OSV-BAD-VER", Affected: []osvAffected{{Versions: []string{"1.0", ""}}},
		}) {
			t.Fatal("osvDetailPayloadValid must reject empty version entry")
		}
		// R69 #4 & #5: mutually exclusive event fields and missing introduced must fail; valid limit events must succeed without inventing fixed versions.
		if osvDetailPayloadValid("OSV-MUTEX-EV", osvVuln{
			ID: "OSV-MUTEX-EV",
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2", Fixed: "3"}}}},
			}},
		}) {
			t.Fatal("osvDetailPayloadValid must reject mutually exclusive event fields")
		}
		if osvDetailPayloadValid("OSV-NO-INTRO", osvVuln{
			ID: "OSV-NO-INTRO",
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Fixed: "3"}}}},
			}},
		}) {
			t.Fatal("osvDetailPayloadValid must reject range without introduced event")
		}
		if osvDetailPayloadValid("OSV-MIXED-CLOSE", osvVuln{
			ID: "OSV-MIXED-CLOSE",
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Fixed: "2"}, {LastAffected: "3"}}}},
			}},
		}) {
			t.Fatal("osvDetailPayloadValid must reject range mixing fixed and last_affected")
		}
		limitVuln := osvVuln{
			ID: "OSV-LIMIT-OK",
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1.0"}, {Limit: "2.0"}}}},
			}},
		}
		if !osvDetailPayloadValid("OSV-LIMIT-OK", limitVuln) {
			t.Fatal("osvDetailPayloadValid must accept valid OSV limit event")
		}
		if ok, fixed := affectedMatchesVersion(limitVuln.Affected[0], "1.5"); !ok || fixed != "" {
			t.Fatalf("limit range v1.5 match = (%v, %q), want (true, empty fixed)", ok, fixed)
		}
		if ok, _ := affectedMatchesVersion(limitVuln.Affected[0], "2.0"); ok {
			t.Fatal("limit range v2.0 must not match at or above exclusive limit")
		}
		if fixed := osvFixedVersions(limitVuln.Affected); len(fixed) != 0 {
			t.Fatalf("osvFixedVersions for limit-only range = %+v, want empty", fixed)
		}
		// R70 #6: advisoryFromOSVVuln + triage evaluateVersionRanges must preserve exclusive limit without inventing fixed.
		limitAdv := advisoryFromOSVVuln(limitVuln, "")
		if len(limitAdv.AffectedPackages) != 1 || limitAdv.AffectedPackages[0].Limit != "2.0" || limitAdv.AffectedPackages[0].Fixed != "" {
			t.Fatalf("advisoryFromOSVVuln limit affected = %+v, want Limit=2.0 Fixed=''", limitAdv.AffectedPackages)
		}
		limitTriageRanges := []versionRange{{
			introduced: limitAdv.AffectedPackages[0].Introduced,
			fixed:      limitAdv.AffectedPackages[0].Fixed,
			limit:      limitAdv.AffectedPackages[0].Limit,
		}}
		if st, fixed, _ := evaluateVersionRanges(limitTriageRanges, "2.0"); st != versionNotAffected || fixed != "" {
			t.Fatalf("triage evaluateVersionRanges(limit=2.0, installed=2.0) = (%v, %q), want (not_affected, empty)", st, fixed)
		}
		if st, fixed, _ := evaluateVersionRanges(limitTriageRanges, "1.5"); st != versionAffected || fixed != "" {
			t.Fatalf("triage evaluateVersionRanges(limit=2.0, installed=1.5) = (%v, %q), want (affected, empty)", st, fixed)
		}
		// R71 #6: evaluateVersionRanges must evaluate matching intervals before explicit-version fallback so fix '4' survives.
		multiRangeWithVer := []versionRange{
			{introduced: "1", fixed: "2", versions: []string{"3.5"}},
			{introduced: "3", fixed: "4", versions: []string{"3.5"}},
		}
		if st, fixed, _ := evaluateVersionRanges(multiRangeWithVer, "3.5"); st != versionAffected || fixed != "4" {
			t.Fatalf("evaluateVersionRanges([1,2)+[3,4) with versions=['3.5'], installed=3.5) = (%v, %q), want (affected, '4')", st, fixed)
		}
		// R72 #2, #3, #4: standalone IncompleteKeys is incomplete; explicit versions are case-sensitive; candidate fixes validate against affected union.
		if !(OSVBatchReport{OSVEvaluated: true, IncompleteKeys: map[string]bool{"ubuntu:24.04|pkg|1.0": true}}).Incomplete() {
			t.Fatal("OSVBatchReport.Incomplete must return true when IncompleteKeys is non-empty")
		}
		caseVerAff := osvAffected{
			Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2"}, {Fixed: "3"}}}},
			Versions: []string{"1.0+A"},
		}
		if ok, _ := affectedMatchesVersion(caseVerAff, "1.0+a"); ok {
			t.Fatal("explicit version match must be case-sensitive (1.0+A must not match 1.0+a)")
		}
		if ok, _ := affectedMatchesVersion(caseVerAff, "1.0+A"); !ok {
			t.Fatal("explicit version match must accept exact case 1.0+A")
		}
		overlapAff := osvAffected{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Fixed: "5"}}},
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "2"}, {Fixed: "3"}}},
			},
		}
		if ok, fixed := affectedMatchesVersion(overlapAff, "2.5"); !ok || fixed != "5" {
			t.Fatalf("overlapping ranges [1,5)+[2,3) live match(2.5) = (%v, %q), want (true, '5')", ok, fixed)
		}
		overlapTriage := []versionRange{{introduced: "1", fixed: "5"}, {introduced: "2", fixed: "3"}}
		if st, fixed, _ := evaluateVersionRanges(overlapTriage, "2.5"); st != versionAffected || fixed != "5" {
			t.Fatalf("overlapping ranges [1,5)+[2,3) triage(2.5) = (%v, %q), want (affected, '5')", st, fixed)
		}

		// R73 #2: Case-variant duplicate IDs [1,inf) + [1,3) for installed v2 must produce Fixed='' in both OSV and OfflineBundle.
		dupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{
					{
						"id": "ghsa-dup-case", "summary": "open range",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}}}},
						}},
					},
					{
						"id": "GHSA-DUP-CASE", "summary": "fixed at 3",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "3"}}}},
						}},
					},
				},
			}}})
		}))
		defer dupSrv.Close()
		dupClient := NewOSVClient(dupSrv.URL, dupSrv.Client())
		dupPkg := models.PackageInfo{Name: "dupfix", Version: "2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		dupOut, dupRep, dupErr := dupClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if dupErr != nil || dupRep.Incomplete() || len(dupOut["dupfix@2"]) != 1 || dupOut["dupfix@2"][0].Fixed != "" {
			t.Fatalf("OSV case-variant duplicate IDs [1,inf)+[1,3) = out:%+v rep:%+v err:%v, want Fixed=''", dupOut, dupRep, dupErr)
		}
		nowHyb := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
		rawDupBundle, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-dup-case", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
				{ID: "GHSA-DUP-CASE", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "3"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal dup bundle: %v", err)
		}
		dupBundle, err := ParseOfflineBundle(rawDupBundle)
		if err != nil {
			t.Fatalf("ParseOfflineBundle dup case: %v", err)
		}
		bDupOut, _, _, bDupErr := dupBundle.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if bDupErr != nil || len(bDupOut["dupfix@2"]) != 1 || bDupOut["dupfix@2"][0].Fixed != "" {
			t.Fatalf("Bundle case-variant duplicate IDs [1,inf)+[1,3) = out:%+v err:%v, want Fixed=''", bDupOut, bDupErr)
		}

		// R73 #3: Reporter with colliding foo@1 PerPackage + coarse-only bar@1 must emit findings for both foo and bar.
		hybridRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1": {{ID: "USN-FOO", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7360"}}},
				"bar@1": {{ID: "USN-BAR", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7361"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-FOO", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7360"}}}},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				},
			},
		}
		hybEngine := New(hybridRep)
		hybSnap := models.Snapshot{
			ID: "snap-hyb", CreatedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "hyb-host", Distro: "ubuntu", DistroVersion: "24.04"},
				Packages: []models.PackageInfo{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
					{Name: "bar", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				},
			},
		}
		hybRes := hybEngine.AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "hyb-host", Distro: "ubuntu", DistroVersion: "24.04"}, hybSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		foundPkgs := map[string]bool{}
		for _, f := range hybRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if p, _ := f.Evidence["package"].(string); p != "" {
					foundPkgs[p] = true
				}
			}
		}
		if !foundPkgs["foo"] || !foundPkgs["bar"] {
			t.Fatalf("colliding foo@1 PerPackage + coarse bar@1 findings = %+v, want both foo and bar", foundPkgs)
		}

		// R74 #1: With PackageKeyCollision=true, detailed running-kernel binary outcome must not mask uncovered coarse linux source advisory.
		kCollPkgs := []models.PackageInfo{
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		}
		kCollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"linux-image-6.1.0-27-amd64@6.1.119-1": {{ID: "DSA-KBIN-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7401"}}},
				"linux@6.1.119-1":                      {{ID: "DSA-KSRC-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7402"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KBIN-R74", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7401"}}}},
				},
			},
		}
		kCollSnap := models.Snapshot{
			ID: "snap-kcoll", CreatedAt: nowHyb,
			Facts: lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", kCollPkgs),
		}
		kCollRes := New(kCollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "kcoll-host", Distro: "debian", DistroVersion: "12"}, kCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var gotKernelCVEs []string
		for _, f := range kCollRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				gotKernelCVEs = append(gotKernelCVEs, f.CVEIDs...)
			}
		}
		if !slices.Contains(gotKernelCVEs, "CVE-2026-7401") || !slices.Contains(gotKernelCVEs, "CVE-2026-7402") {
			t.Fatalf("running-kernel binary PerPackage + coarse linux source CVEs = %+v, want both CVE-2026-7401 and CVE-2026-7402", gotKernelCVEs)
		}

		// R74 #2: Hybrid bundle [1,inf) + live OSV [1,3) for case-variant duplicate ID must keep Fixed='' in both out and PerPackage.
		hybFixedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-SPLIT-R74", "summary": "osv fixed 3",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "3"}}}},
					}},
				}},
			}}})
		}))
		defer hybFixedSrv.Close()
		rawSplitBundle, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-split-r74", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal split bundle: %v", err)
		}
		splitBundle, err := ParseOfflineBundle(rawSplitBundle)
		if err != nil {
			t.Fatalf("ParseOfflineBundle split: %v", err)
		}
		splitClient := NewOSVClient(hybFixedSrv.URL, hybFixedSrv.Client())
		splitClient.SetOfflineBundle(splitBundle, false)
		splitOut, splitRep, splitErr := splitClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if splitErr != nil || splitRep.Incomplete() || len(splitOut["dupfix@2"]) != 1 || splitOut["dupfix@2"][0].Fixed != "" {
			t.Fatalf("hybrid split bundle [1,inf)+OSV [1,3) out = %+v rep=%+v err=%v, want Fixed=''", splitOut, splitRep, splitErr)
		}
		if len(splitRep.PerPackage) != 1 || len(splitRep.PerPackage[0].Vulns) != 1 || splitRep.PerPackage[0].Vulns[0].Fixed != "" {
			t.Fatalf("hybrid split bundle [1,inf)+OSV [1,3) PerPackage = %+v, want Fixed=''", splitRep.PerPackage)
		}

		// R74 #3: OfflineBundle.GetAdvisory must aggregate duplicate canonical IDs ([1,inf) + Limit=3) so triage flags v3 as affected.
		rawDupTriage, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-triage-dup", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
				{ID: "GHSA-TRIAGE-DUP", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Limit: "3"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal dup triage bundle: %v", err)
		}
		dupTriageBundle, err := ParseOfflineBundle(rawDupTriage)
		if err != nil {
			t.Fatalf("ParseOfflineBundle dup triage: %v", err)
		}
		gotTriageAdv, err := dupTriageBundle.GetAdvisory(context.Background(), "GHSA-TRIAGE-DUP")
		if err != nil || len(gotTriageAdv.AffectedPackages) != 2 {
			t.Fatalf("GetAdvisory duplicate canonical ID = (%+v, %v), want 2 AffectedPackages", gotTriageAdv, err)
		}
		tq := newTriageQuery(models.TriageRequest{Package: "pkg"}, gotTriageAdv)
		if len(tq.targets) != 1 {
			t.Fatalf("triage targets = %+v, want 1", tq.targets)
		}
		if st, _, _ := evaluateVersionRanges(tq.targets[0].ranges, "3"); st != versionAffected {
			t.Fatalf("triage duplicate bundle advisory v3 status = %v, want affected", st)
		}
		// R70 #4 & #5: BeforeLimits accepts any greater limit (* = infinity) and combines explicit versions with OR.
		multiLim := osvAffected{
			Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:   []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Limit: "2"}, {Limit: "4"}}}},
			Versions: []string{"5"},
		}
		if ok, _ := affectedMatchesVersion(multiLim, "3"); !ok {
			t.Fatal("BeforeLimits introduced=1,limit=2,limit=4 must match version 3")
		}
		if ok, _ := affectedMatchesVersion(multiLim, "4"); ok {
			t.Fatal("BeforeLimits introduced=1,limit=2,limit=4 must not match version 4")
		}
		if ok, _ := affectedMatchesVersion(multiLim, "5"); !ok {
			t.Fatal("explicit versions=['5'] must match via OR even when outside range limits")
		}
		starLim := osvAffected{
			Package: osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1"}, {Limit: "2"}, {Limit: "*"}}}},
		}
		if ok, _ := affectedMatchesVersion(starLim, "9"); !ok {
			t.Fatal("BeforeLimits with wildcard '*' must treat '*' as infinity")
		}
		gitLimitVuln := osvVuln{
			ID: "OSV-GIT-LIMIT",
			Affected: []osvAffected{{
				Package:  osvAffectedPackage{Name: "pkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:   []osvRange{{Type: "GIT", Events: []osvEvent{{Introduced: "deadbeef"}, {Limit: "*"}}}},
				Versions: []string{"1.0"},
			}},
		}
		if !osvDetailPayloadValid("OSV-GIT-LIMIT", gitLimitVuln) {
			t.Fatal("osvDetailPayloadValid must accept GIT range with limit event and explicit versions")
		}
		if ok, fixed := affectedMatchesVersion(gitLimitVuln.Affected[0], "1.0"); !ok || fixed != "" {
			t.Fatalf("GIT limit range explicit version 1.0 = (%v, %q), want (true, empty)", ok, fixed)
		}

		// R69 #2: Prior widget@1 (raw Ubuntu, osv_ecosystem Ubuntu:22.04) + empty paginated Ubuntu:22.04 widget@2 on 24.04 host must preserve v1.
		now24 := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
		up22Facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "u24-hist-eco", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              []models.PackageInfo{{Name: "widget", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}},
			CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(now24)},
		}
		prevW1FP := Fingerprint("u24-hist-eco", RuleCVEPackage, "package", "widget", "ubuntu")
		prevW1 := models.Finding{
			ID: "fnd-w1-u22", HostID: "u24-hist-eco", Fingerprint: prevW1FP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Vulnerable package: widget 1.0",
			CVEIDs: []string{"CVE-2026-7320"},
			Evidence: map[string]any{
				"package": "widget", "version": "1.0", "ecosystem": "Ubuntu", "osv_ecosystem": "Ubuntu:22.04", "manager": "dpkg",
			},
		}
		upRes := AnalysisResult{
			OSVFailed:             true,
			OSVEvaluated:          true,
			IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(up22Facts.Packages[0]): {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&upRes, up22Facts, map[string]models.Finding{prevW1FP: prevW1}, CarryForwardOptions{
			Host:         models.Host{ID: "u24-hist-eco"},
			OSVFailed:    true,
			OSVEvaluated: true,
			ReferenceNow: now24,
		})
		if len(upRes.Findings) != 1 || upRes.Findings[0].Fingerprint != prevW1FP {
			t.Fatalf("prior Ubuntu:22.04 widget@1 with incomplete Ubuntu:22.04 widget@2 on 24.04 host = %+v, want preserved v1", upRes.Findings)
		}

		// R70 #1: Pruned Ubuntu finding for p@1 (no osv_ecosystem) must be retained when p@2 has incomplete Ubuntu:22.04 lookup on 24.04 host.
		prunedPrevFP := Fingerprint("u24-hist-eco", RuleCVEPackage, "package", "p", "ubuntu")
		prunedPrev := models.Finding{
			ID: "fnd-p1-pruned", HostID: "u24-hist-eco", SnapshotID: "snap-pruned-old", Fingerprint: prunedPrevFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Vulnerable package: p 1", CVEIDs: []string{"CVE-2026-7321"},
			Evidence: map[string]any{"package": "p", "version": "1", "ecosystem": "Ubuntu", "manager": "dpkg"},
		}
		prunedFacts := up22Facts
		prunedFacts.Packages = []models.PackageInfo{{Name: "p", Version: "2", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}}
		prunedRes := AnalysisResult{
			OSVFailed:             true,
			OSVEvaluated:          true,
			IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(prunedFacts.Packages[0]): {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&prunedRes, prunedFacts, map[string]models.Finding{prunedPrevFP: prunedPrev}, CarryForwardOptions{
			Host:         models.Host{ID: "u24-hist-eco"},
			OSVFailed:    true,
			OSVEvaluated: true,
			ReferenceNow: now24,
		})
		if len(prunedRes.Findings) != 1 || prunedRes.Findings[0].Fingerprint != prunedPrevFP {
			t.Fatalf("pruned Ubuntu p@1 with incomplete Ubuntu:22.04 p@2 on 24.04 host = %+v, want preserved p@1", prunedRes.Findings)
		}

		// R70 #2: Authoritative osv_ecosystem=Ubuntu:22.04 with clean 22.04 lookup must not inherit unrelated failed 24.04 lookup.
		clean22Facts := up22Facts
		clean22Facts.Packages = []models.PackageInfo{
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"},
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		clean22Res := AnalysisResult{
			OSVFailed:             true,
			OSVEvaluated:          true,
			IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(clean22Facts.Packages[1]): {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&clean22Res, clean22Facts, map[string]models.Finding{prevW1FP: prevW1}, CarryForwardOptions{
			Host:         models.Host{ID: "u24-hist-eco"},
			OSVFailed:    true,
			OSVEvaluated: true,
			ReferenceNow: now24,
		})
		if len(clean22Res.Findings) != 0 {
			t.Fatalf("clean Ubuntu:22.04 widget@1 inherited unrelated failed Ubuntu:24.04 lookup: %+v", clean22Res.Findings)
		}

		// R71 #1: Pruned Ubuntu p@1 must be retained when p@2 is Ubuntu:22.04 skipped as unevaluated (e.g. linux-meta) on 24.04 host.
		uneval22Res := AnalysisResult{
			OSVEvaluated:           true,
			UnevaluatedOSVPackages: map[string]struct{}{OSVPackageCacheKey(prunedFacts.Packages[0]): {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&uneval22Res, prunedFacts, map[string]models.Finding{prunedPrevFP: prunedPrev}, CarryForwardOptions{
			Host:         models.Host{ID: "u24-hist-eco"},
			OSVEvaluated: true,
			ReferenceNow: now24,
		})
		if len(uneval22Res.Findings) != 1 || uneval22Res.Findings[0].Fingerprint != prunedPrevFP {
			t.Fatalf("pruned Ubuntu p@1 with unevaluated Ubuntu:22.04 p@2 on 24.04 host = %+v, want preserved p@1", uneval22Res.Findings)
		}

		// R71 #2: Legacy finding without osv_ecosystem but with original 22.04 snapshot inventory must not inherit unrelated failed 24.04 lookup.
		hist22Prev := models.Finding{
			ID: "fnd-w1-hist22", HostID: "u24-hist-eco", SnapshotID: "snap-orig-22", Fingerprint: prevW1FP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Vulnerable package: widget 1.0", CVEIDs: []string{"CVE-2026-7322"},
			Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Ubuntu", "manager": "dpkg"},
		}
		hist22Res := AnalysisResult{
			OSVFailed:             true,
			OSVEvaluated:          true,
			IncompleteOSVPackages: map[string]struct{}{OSVPackageCacheKey(clean22Facts.Packages[1]): {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&hist22Res, clean22Facts, map[string]models.Finding{prevW1FP: hist22Prev}, CarryForwardOptions{
			Host:         models.Host{ID: "u24-hist-eco"},
			OSVFailed:    true,
			OSVEvaluated: true,
			ReferenceNow: now24,
			SnapshotPackages: map[string][]models.PackageInfo{
				"snap-orig-22": {{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			},
			SnapshotDistroVersions: map[string]string{"snap-orig-22": "22.04"},
		})
		if len(hist22Res.Findings) != 0 {
			t.Fatalf("historical 22.04 snapshot widget@1 (no osv_ecosystem) inherited unrelated failed 24.04 lookup: %+v", hist22Res.Findings)
		}

		// (c) Delayed inline refresh A must not be falsely superseded by unrelated B and C refreshes at capacity 1.
		aBlocked := make(chan struct{})
		releaseA := make(chan struct{})
		srvSeq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "seq-a" {
					close(aBlocked)
					<-releaseA
				}
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "OSV-" + strings.ToUpper(q.Package.Name), "summary": "inline " + q.Package.Name,
					"database_specific": map[string]any{"severity": "HIGH"},
				}}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer srvSeq.Close()
		var releaseAOnce sync.Once
		unlockA := func() { releaseAOnce.Do(func() { close(releaseA) }) }
		defer unlockA()
		cSeq := NewOSVClient(srvSeq.URL, srvSeq.Client())
		cSeq.maxCacheEntries = 1
		var seqARep OSVBatchReport
		var seqAErr error
		seqADone := make(chan struct{})
		go func() {
			_, seqARep, seqAErr = cSeq.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: "seq-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
			close(seqADone)
		}()
		select {
		case <-aBlocked:
		case <-seqADone:
			t.Fatalf("seq-a exited before blocking: rep=%+v err=%v", seqARep, seqAErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for seq-a refresh block")
		}
		for _, name := range []string{"seq-b", "seq-c"} {
			if _, rep, err := cSeq.RefreshBatchReport(context.Background(), []models.PackageInfo{{Name: name, Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}); err != nil || rep.Incomplete() {
				t.Fatalf("unrelated refresh %s = rep:%+v err:%v", name, rep, err)
			}
		}
		unlockA()
		select {
		case <-seqADone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for seq-a refresh completion")
		}
		if seqAErr != nil || seqARep.Incomplete() {
			t.Fatalf("delayed inline refresh A falsely marked superseded by unrelated B/C: rep=%+v err=%v", seqARep, seqAErr)
		}

		// R75 #1: Partial PerPackage collision coverage must mark uncovered colliding Ubuntu tuple incomplete and preserve prior finding.
		r75CollPkgs := []models.PackageInfo{
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
		}
		r75CollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1": {{ID: "USN-R75-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7501"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				},
			},
		}
		r75CollFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              r75CollPkgs,
			CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
		}
		r75CollSnap := models.Snapshot{ID: "snap-r75-coll", CreatedAt: nowHyb, Facts: r75CollFacts}
		r75CollRes := New(r75CollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, r75CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r75CollRes.OSVFailed {
			t.Fatalf("partial PerPackage collision coverage OSVFailed = false, want true")
		}
		if _, ok := r75CollRes.IncompleteOSVPackages[OSVPackageCacheKey(r75CollPkgs[0])]; !ok {
			t.Fatalf("IncompleteOSVPackages = %+v, want uncovered Ubuntu foo@1 key %q", r75CollRes.IncompleteOSVPackages, OSVPackageCacheKey(r75CollPkgs[0]))
		}
		r75PrevFP := Fingerprint("r75-coll-host", RuleCVEPackage, "package", "foo", "ubuntu:24.04")
		r75Prev := models.Finding{
			ID: "fnd-r75-prev", HostID: "r75-coll-host", Fingerprint: r75PrevFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Vulnerable package: foo 1", CVEIDs: []string{"CVE-2026-7501"},
			Evidence: map[string]any{"package": "foo", "version": "1", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04", "manager": "dpkg"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&r75CollRes, r75CollFacts, map[string]models.Finding{r75PrevFP: r75Prev}, CarryForwardOptions{
			Host: models.Host{ID: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r75CollRes.OSVFailed, OSVEvaluated: r75CollRes.OSVEvaluated, ReferenceNow: nowHyb,
		})
		var r75Carried []models.Finding
		for _, f := range r75CollRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r75Carried = append(r75Carried, f)
			}
		}
		if len(r75Carried) != 1 || r75Carried[0].Fingerprint != r75PrevFP {
			t.Fatalf("partial PerPackage collision carry-forward CVE findings = %+v, want preserved Ubuntu foo@1 finding", r75Carried)
		}

		// R75 #2: Hybrid bundle [1,3)+[4,inf) + live OSV [1,5) for installed 2 must not recommend affected version 5.
		r75HybSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R75-HYB", "summary": "osv [1,5)",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "5"}}}},
					}},
				}},
			}}})
		}))
		defer r75HybSrv.Close()
		r75HybBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "GHSA-R75-HYB", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "3"},
					{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"},
				},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r75 hyb bundle: %v", err)
		}
		r75HybBundle, err := ParseOfflineBundle(r75HybBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r75 hyb: %v", err)
		}
		r75HybClient := NewOSVClient(r75HybSrv.URL, r75HybSrv.Client())
		r75HybClient.SetOfflineBundle(r75HybBundle, false)
		r75HybOut, r75HybRep, r75HybErr := r75HybClient.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
		if r75HybErr != nil || r75HybRep.Incomplete() || len(r75HybOut["dupfix@2"]) != 1 || r75HybOut["dupfix@2"][0].Fixed != "" {
			t.Fatalf("hybrid [1,3)+[4,inf) + [1,5) out = %+v rep=%+v err=%v, want Fixed=''", r75HybOut, r75HybRep, r75HybErr)
		}
		if len(r75HybRep.PerPackage) != 1 || len(r75HybRep.PerPackage[0].Vulns) != 1 || r75HybRep.PerPackage[0].Vulns[0].Fixed != "" {
			t.Fatalf("hybrid [1,3)+[4,inf) + [1,5) PerPackage = %+v, want Fixed=''", r75HybRep.PerPackage)
		}

		// R75 #3: Alias lookup on OfflineBundle must aggregate all rows sharing canonical primary ID (indexed and unindexed).
		r75AliasAdvs := []models.TriageAdvisory{
			{ID: "ghsa-r75-alias", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1"}}},
			{ID: "GHSA-R75-ALIAS", Aliases: []string{"CVE-2026-7503"}, Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "pkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Limit: "3"}}},
		}
		r75AliasRaw, err := json.Marshal(OfflineBundle{GeneratedAt: nowHyb, Advisories: r75AliasAdvs})
		if err != nil {
			t.Fatalf("marshal r75 alias bundle: %v", err)
		}
		r75AliasIndexed, err := ParseOfflineBundle(r75AliasRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r75 alias: %v", err)
		}
		r75AliasUnindexed := &OfflineBundle{GeneratedAt: nowHyb, Advisories: r75AliasAdvs}
		for _, tc := range []struct {
			name   string
			bundle *OfflineBundle
		}{{"indexed", r75AliasIndexed}, {"unindexed", r75AliasUnindexed}} {
			adv, err := tc.bundle.GetAdvisory(context.Background(), "CVE-2026-7503")
			if err != nil || len(adv.AffectedPackages) != 2 {
				t.Fatalf("%s GetAdvisory(CVE-2026-7503) = (%+v, %v), want 2 AffectedPackages", tc.name, adv, err)
			}
			tq := newTriageQuery(models.TriageRequest{Package: "pkg"}, adv)
			if st, _, _ := evaluateVersionRangesForEcosystem("Ubuntu:24.04", tq.targets[0].ranges, "3"); st != versionAffected {
				t.Fatalf("%s alias triage v3 status = %v, want affected", tc.name, st)
			}
		}

		// R75 #4: Exact package-name precedence must hold across duplicate canonical bundle rows.
		r75ExactRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-r75-pg", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "15.5"}}},
				{ID: "GHSA-R75-PG", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal r75 exact bundle: %v", err)
		}
		r75ExactBundle, err := ParseOfflineBundle(r75ExactRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r75 exact: %v", err)
		}
		r75PgOut, err := r75ExactBundle.QueryBatch(context.Background(), []models.PackageInfo{{Name: "postgresql-15", Version: "15.6", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
		if err != nil || len(r75PgOut) != 0 {
			t.Fatalf("duplicate bundle rows exact-name precedence postgresql-15@15.6 = (%+v, %v), want empty", r75PgOut, err)
		}

		// R75 #5: Debian orders 1.0.0 < 1.0.0-alpha.1, so the union of [0,1.0.0) and [0,1.0.0-alpha.1) requires 1.0.0-alpha.1.
		r75DebRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-r75-deb", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "debpkg", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.0.0-alpha.1"}}},
				{ID: "GHSA-R75-DEB", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "debpkg", Ecosystem: "Debian:12", Introduced: "0", Fixed: "1.0.0"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal r75 deb bundle: %v", err)
		}
		r75DebBundle, err := ParseOfflineBundle(r75DebRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r75 deb: %v", err)
		}
		r75DebOut, err := r75DebBundle.QueryBatch(context.Background(), []models.PackageInfo{{Name: "debpkg", Version: "0.9.0", Ecosystem: "Debian:12", Manager: "dpkg"}})
		if err != nil || len(r75DebOut["debpkg@0.9.0"]) != 1 || r75DebOut["debpkg@0.9.0"][0].Fixed != "1.0.0-alpha.1" {
			t.Fatalf("Debian 0.9.0 duplicate fixes [1.0.0-alpha.1, 1.0.0] = (%+v, %v), want Fixed=1.0.0-alpha.1", r75DebOut, err)
		}

		// R75 #6: Unsupported OSV range type ("UNKNOWN") must fail payload validation and mark QueryBatchReport incomplete.
		r75UnkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "OSV-R75-UNK", "summary": "unknown range type",
					"affected": []map[string]any{{
						"package": map[string]any{"name": "unkpkg", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "UNKNOWN", "events": []map[string]any{{"introduced": "3"}}}},
					}},
				}},
			}}})
		}))
		defer r75UnkSrv.Close()
		r75UnkClient := NewOSVClient(r75UnkSrv.URL, r75UnkSrv.Client())
		_, r75UnkRep, r75UnkErr := r75UnkClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "unkpkg", Version: "2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
		if r75UnkErr != nil || !r75UnkRep.DetailFetchFailed || !r75UnkRep.Incomplete() {
			t.Fatalf("UNKNOWN range type QueryBatchReport = (rep:%+v, err:%v), want DetailFetchFailed=true and Incomplete=true", r75UnkRep, r75UnkErr)
		}

		// R76 #1: Architecture-only collision (amd64 + arm64) with only amd64 in PerPackage must mark uncovered arm64 incomplete.
		r76ArchPkgs := []models.PackageInfo{
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "foo", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		r76ArchRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				PerPackage:          []OSVPackageAdvisoryOutcome{{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"}},
			},
		}
		r76ArchFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              r76ArchPkgs,
			CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
		}
		r76ArchRes := New(r76ArchRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r76-arch", CreatedAt: nowHyb, Facts: r76ArchFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r76ArchRes.OSVFailed {
			t.Fatalf("arch-only collision partial PerPackage OSVFailed = false, want true")
		}
		r76ArmPrevFP := Fingerprint("r76-arch-host", RuleCVEPackage, "package", "foo", "ubuntu:24.04")
		r76ArmPrev := models.Finding{
			ID: "fnd-r76-arm", HostID: "r76-arch-host", Fingerprint: r76ArmPrevFP,
			RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Vulnerable package: foo 1", CVEIDs: []string{"CVE-2026-7601"},
			Evidence: map[string]any{"package": "foo", "version": "1", "arch": "arm64", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04", "manager": "dpkg"},
		}
		CarryForwardUnverifiedFindingsWithOptions(&r76ArchRes, r76ArchFacts, map[string]models.Finding{r76ArmPrevFP: r76ArmPrev}, CarryForwardOptions{
			Host: models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r76ArchRes.OSVFailed, OSVEvaluated: r76ArchRes.OSVEvaluated, ReferenceNow: nowHyb,
		})
		foundR76Arm := false
		for _, f := range r76ArchRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Fingerprint == r76ArmPrevFP {
				foundR76Arm = true
			}
		}
		if !foundR76Arm {
			t.Fatalf("arch-only collision carry-forward dropped prior arm64 finding: %+v", r76ArchRes.Findings)
		}

		// R76 #2: Hybrid reconciliation must retain applicable non-matching ranges from both bundle ([4,inf) + live [1,5)) and live ([4,inf) + bundle [1,5)).
		r76HybA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R76-DIR-A", "summary": "osv [1,5)",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "1"}, {"fixed": "5"}}}},
					}},
				}},
			}}})
		}))
		defer r76HybA.Close()
		r76BundleARaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ghsa-r76-dir-a", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r76 bundle A: %v", err)
		}
		r76BundleA, err := ParseOfflineBundle(r76BundleARaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r76 A: %v", err)
		}
		r76ClientA := NewOSVClient(r76HybA.URL, r76HybA.Client())
		r76ClientA.SetOfflineBundle(r76BundleA, false)
		for pass := 0; pass < 2; pass++ {
			outA, repA, errA := r76ClientA.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
			if errA != nil || repA.Incomplete() || len(outA["dupfix@2"]) != 1 || outA["dupfix@2"][0].Fixed != "" {
				t.Fatalf("pass %d bundle [4,inf)+live [1,5) out=%+v rep=%+v err=%v, want Fixed=''", pass, outA, repA, errA)
			}
			if len(repA.PerPackage) != 1 || len(repA.PerPackage[0].Vulns) != 1 || repA.PerPackage[0].Vulns[0].Fixed != "" {
				t.Fatalf("pass %d bundle [4,inf)+live [1,5) PerPackage=%+v, want Fixed=''", pass, repA.PerPackage)
			}
		}
		r76HybB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R76-DIR-B", "summary": "osv [4,inf)",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "4"}}}},
					}},
				}},
			}}})
		}))
		defer r76HybB.Close()
		r76BundleBRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ghsa-r76-dir-b", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "5"}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r76 bundle B: %v", err)
		}
		r76BundleB, err := ParseOfflineBundle(r76BundleBRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r76 B: %v", err)
		}
		r76ClientB := NewOSVClient(r76HybB.URL, r76HybB.Client())
		r76ClientB.SetOfflineBundle(r76BundleB, false)
		for pass := 0; pass < 2; pass++ {
			outB, repB, errB := r76ClientB.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
			if errB != nil || repB.Incomplete() || len(outB["dupfix@2"]) != 1 || outB["dupfix@2"][0].Fixed != "" {
				t.Fatalf("pass %d bundle [1,5)+live [4,inf) out=%+v rep=%+v err=%v, want Fixed=''", pass, outB, repB, errB)
			}
			if len(repB.PerPackage) != 1 || len(repB.PerPackage[0].Vulns) != 1 || repB.PerPackage[0].Vulns[0].Fixed != "" {
				t.Fatalf("pass %d bundle [1,5)+live [4,inf) PerPackage=%+v, want Fixed=''", pass, repB.PerPackage)
			}
		}

		// R76 #3: Reintroduced kernel vulnerability (fixed 6.1.121-1, reintroduced 6.1.122-1) must not recommend reboot-only for installed 6.1.123-1.
		r76KernSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if (q.Package.Name == "linux-image-6.1.0-27-amd64" || q.Package.Name == "linux") && q.Version == "6.1.119-1" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "DSA-R76-REINTRO", "summary": "reintroduced kernel bug",
						"aliases":           []string{"CVE-2026-7603"},
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": q.Package.Name, "ecosystem": "Debian:12"},
							"ranges": []map[string]any{{
								"type": "ECOSYSTEM",
								"events": []map[string]any{
									{"introduced": "0"}, {"fixed": "6.1.121-1"},
									{"introduced": "6.1.122-1"},
								},
							}},
						}},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r76KernSrv.Close()
		r76KernPkgs := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.123-1"),
		}
		r76KernFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", r76KernPkgs)
		r76KernClient := NewOSVClient(r76KernSrv.URL, r76KernSrv.Client())
		r76KernRes := New(r76KernClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-kern-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r76-kern", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r76KernFinding *models.Finding
		for i := range r76KernRes.Findings {
			if r76KernRes.Findings[i].RuleID == RuleCVEPackage && r76KernRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				r76KernFinding = &r76KernRes.Findings[i]
				break
			}
		}
		if r76KernFinding == nil {
			t.Fatalf("expected running kernel CVE finding, got %+v", r76KernRes.Findings)
		}
		if r76KernFinding.RemediationCmd == "sudo reboot" {
			t.Fatalf("reintroduced kernel vulnerability falsely recommended sudo reboot: %+v", r76KernFinding)
		}
		if _, hasFixes := r76KernFinding.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("reintroduced kernel vulnerability falsely emitted monotonic advisory_fixes: %+v", r76KernFinding.Evidence)
		}

		// R76 #5 & #6: SEMVER range [0,1.0.0) on Debian prerelease 1.0.0-alpha.1 must preserve fix 1.0.0 and survive triage advisory conversion.
		r76SemverVuln := osvVuln{
			ID: "OSV-R76-SEMVER", Summary: "semver on debian",
			DatabaseSpecific: map[string]any{"severity": "HIGH"},
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "debsem", Ecosystem: "Debian:12"},
				Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}}},
			}},
		}
		if ok, fixed := affectedMatchesVersionForEcosystem("Debian:12", r76SemverVuln.Affected[0], "1.0.0-alpha.1"); !ok || fixed != "1.0.0" {
			t.Fatalf("affectedMatchesVersionForEcosystem SEMVER Debian prerelease = (%v, %q), want (true, 1.0.0)", ok, fixed)
		}
		if ok, fixed := matchOSVVuln(r76SemverVuln, models.PackageInfo{Name: "debsem", Version: "1.0.0-alpha.1", Ecosystem: "Debian:12"}, "Debian:12"); !ok || fixed != "1.0.0" {
			t.Fatalf("matchOSVVuln SEMVER Debian prerelease = (%v, %q), want (true, 1.0.0)", ok, fixed)
		}
		r76SemverAdv := advisoryFromOSVVuln(r76SemverVuln, "")
		if len(r76SemverAdv.AffectedPackages) != 1 || r76SemverAdv.AffectedPackages[0].RangeType != "SEMVER" || r76SemverAdv.AffectedPackages[0].Ecosystem != "Debian:12" {
			t.Fatalf("advisoryFromOSVVuln SEMVER affected = %+v, want Ecosystem=Debian:12 RangeType=SEMVER", r76SemverAdv.AffectedPackages)
		}
		r76SemverTQ := newTriageQuery(models.TriageRequest{Package: "debsem"}, &r76SemverAdv)
		if st, fixed, _ := evaluateVersionRangesForEcosystem("Debian:12", r76SemverTQ.targets[0].ranges, "1.0.0-alpha.1"); st != versionAffected || fixed != "1.0.0" {
			t.Fatalf("triage SEMVER Debian prerelease = (%v, %q), want (affected, 1.0.0)", st, fixed)
		}
		// Distinct SEMVER and ECOSYSTEM ranges with identical bounds must not collapse during osvAffectedPackages dedup.
		r76BothRanges := osvAffectedPackages([]osvAffected{{
			Package: osvAffectedPackage{Name: "debsem", Ecosystem: "Debian:12"},
			Ranges: []osvRange{
				{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}},
				{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}},
			},
		}})
		if len(r76BothRanges) != 2 {
			t.Fatalf("osvAffectedPackages SEMVER+ECOSYSTEM dedup = %+v, want 2 distinct entries", r76BothRanges)
		}

		// R76 #7: Duplicate bundle advisory aliases must survive QueryBatch even when alias-bearing row does not match installed version.
		r76AliasScanOut, err := r75AliasIndexed.QueryBatch(context.Background(), []models.PackageInfo{{Name: "pkg", Version: "3", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}})
		if err != nil || len(r76AliasScanOut["pkg@3"]) != 1 || !slices.Contains(r76AliasScanOut["pkg@3"][0].Aliases, "CVE-2026-7503") {
			t.Fatalf("duplicate bundle QueryBatch pkg@3 aliases = (%+v, %v), want CVE-2026-7503", r76AliasScanOut, err)
		}

		// R76 #8: Indexing many duplicate primary rows sharing an alias must stay linear and expand cleanly on lookup.
		const r76DupCount = 400
		r76ManyAdvs := make([]models.TriageAdvisory, r76DupCount)
		for i := 0; i < r76DupCount; i++ {
			r76ManyAdvs[i] = models.TriageAdvisory{
				ID: "GHSA-R76-MANY", Aliases: []string{"CVE-2026-7608"}, Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "manypkg", Ecosystem: "Ubuntu:24.04", Introduced: fmt.Sprintf("%d", i), Fixed: fmt.Sprintf("%d", i+1)}},
			}
		}
		r76ManyBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: r76ManyAdvs}
		r76ManyBundle.index()
		if len(r76ManyBundle.byAlias["CVE-2026-7608"]) != 1 {
			t.Fatalf("byAlias[CVE-2026-7608] len = %d, want 1 primary ID", len(r76ManyBundle.byAlias["CVE-2026-7608"]))
		}
		gotManyAdv, err := r76ManyBundle.GetAdvisory(context.Background(), "CVE-2026-7608")
		if err != nil || len(gotManyAdv.AffectedPackages) != r76DupCount {
			t.Fatalf("GetAdvisory many duplicates = (%d pkgs, %v), want %d", len(gotManyAdv.AffectedPackages), err, r76DupCount)
		}

		// R76 #9: Equivalent Debian fixes (1.5 vs 1.5-0) must select deterministically regardless of slice order.
		r76TieA := []versionRange{
			{introduced: "0", fixed: "1.5", ecosystem: "Debian:12"},
			{introduced: "0", fixed: "1.5-0", ecosystem: "Debian:12"},
		}
		r76TieB := []versionRange{r76TieA[1], r76TieA[0]}
		_, fixTieA, _ := evaluateVersionRangesForEcosystem("Debian:12", r76TieA, "1")
		_, fixTieB, _ := evaluateVersionRangesForEcosystem("Debian:12", r76TieB, "1")
		if fixTieA != "1.5" || fixTieB != "1.5" {
			t.Fatalf("evaluateVersionRangesForEcosystem Debian tie-break = (%q, %q), want (1.5, 1.5)", fixTieA, fixTieB)
		}
		osvTieA := osvVuln{ID: "OSV-R76-TIE", Affected: []osvAffected{
			{Package: osvAffectedPackage{Name: "tiepkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.5"}}}}},
			{Package: osvAffectedPackage{Name: "tiepkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "1.5-0"}}}}},
		}}
		osvTieB := osvVuln{ID: "OSV-R76-TIE", Affected: []osvAffected{osvTieA.Affected[1], osvTieA.Affected[0]}}
		_, osvFixA := matchOSVVuln(osvTieA, models.PackageInfo{Name: "tiepkg", Version: "1", Ecosystem: "Debian:12"}, "Debian:12")
		_, osvFixB := matchOSVVuln(osvTieB, models.PackageInfo{Name: "tiepkg", Version: "1", Ecosystem: "Debian:12"}, "Debian:12")
		if osvFixA != "1.5" || osvFixB != "1.5" {
			t.Fatalf("matchOSVVuln Debian tie-break = (%q, %q), want (1.5, 1.5)", osvFixA, osvFixB)
		}

		// R77 #1: Concurrent readers sharing OfflineBundleMatchCache with 3 ranges + 1 unmatched live range must be race-free.
		r77RaceBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "GHSA-R77-RACE", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "1", Fixed: "2"},
					{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "3", Fixed: "4"},
					{Name: "racepkg", Ecosystem: "Ubuntu:24.04", Introduced: "5", Fixed: "6"},
				},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r77 race bundle: %v", err)
		}
		r77RaceBundle, err := ParseOfflineBundle(r77RaceBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r77 race: %v", err)
		}
		r77RaceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R77-RACE", "summary": "unmatched live",
					"affected": []map[string]any{{
						"package": map[string]any{"name": "racepkg", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "2"}, {"fixed": "3"}}}},
					}},
				}},
			}}})
		}))
		defer r77RaceSrv.Close()
		r77RaceClient := NewOSVClient(r77RaceSrv.URL, r77RaceSrv.Client())
		r77RaceClient.SetOfflineBundle(r77RaceBundle, false)
		r77RaceCache := NewOfflineBundleMatchCache()
		r77RacePkg := models.PackageInfo{Name: "racepkg", Version: "1.5", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		r77RaceCtx := WithOfflineBundleMatchCache(context.Background(), r77RaceCache)
		if _, _, err := r77RaceClient.QueryBatchReport(r77RaceCtx, []models.PackageInfo{r77RacePkg}); err != nil {
			t.Fatalf("warm r77 race cache: %v", err)
		}
		var r77WG sync.WaitGroup
		for g := 0; g < 8; g++ {
			r77WG.Add(1)
			go func() {
				defer r77WG.Done()
				for k := 0; k < 10; k++ {
					out, rep, err := r77RaceClient.QueryBatchReport(r77RaceCtx, []models.PackageInfo{r77RacePkg})
					if err != nil || len(out["racepkg@1.5"]) != 1 || out["racepkg@1.5"][0].Fixed != "4" || len(rep.PerPackage) != 1 || len(rep.PerPackage[0].Vulns) != 1 || rep.PerPackage[0].Vulns[0].Fixed != "4" {
						t.Errorf("concurrent race query got out=%+v rep=%+v err=%v, want Fixed=4", out, rep, err)
						return
					}
				}
			}()
		}
		r77WG.Wait()

		// R77 #4: Bundled kernel advisory split into binary [0,6.1.121-1) and unmatched source linux [6.1.122-1,inf) must block reboot-only & monotonic proof.
		r77KernBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "DSA-R77-KSPLIT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7704"},
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
					{Name: "linux", Ecosystem: "Debian:12", Introduced: "6.1.122-1"},
				},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r77 kernel bundle: %v", err)
		}
		r77KernBundle, err := ParseOfflineBundle(r77KernBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r77 kernel: %v", err)
		}
		r77KernOfflineClient := NewOSVClient("", nil)
		r77KernOfflineClient.SetOfflineBundle(r77KernBundle, true)
		for _, tc := range []struct {
			name string
			q    OSVQuerier
		}{{"osvclient_airgap", r77KernOfflineClient}, {"direct_bundle", r77KernBundle}} {
			res := New(tc.q).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r77-kern-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r77-kern", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var kf *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					kf = &res.Findings[i]
					break
				}
			}
			if kf == nil {
				t.Fatalf("%s: expected running kernel CVE finding, got %+v", tc.name, res.Findings)
			}
			if kf.RemediationCmd == "sudo reboot" {
				t.Fatalf("%s: split kernel source reintroduction falsely recommended sudo reboot: %+v", tc.name, kf)
			}
			if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("%s: split kernel source reintroduction falsely emitted advisory_fixes: %+v", tc.name, kf.Evidence)
			}
			if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
				t.Fatalf("%s: split kernel source reintroduction missing fix_non_monotonic=true: %+v", tc.name, kf.Evidence)
			}
		}

		// R77 #5: Blank architecture inventory tuple + arm64 tuple with sole blank-arch outcome must not mask missing arm64 coverage.
		r77BlankPkgs := []models.PackageInfo{
			{Name: "foo", Version: "1", Arch: "", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "foo", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		r77BlankRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				PerPackage:          []OSVPackageAdvisoryOutcome{{Name: "foo", Version: "1", Arch: "", Ecosystem: "Ubuntu:24.04"}},
			},
		}
		r77BlankFacts := r76ArchFacts
		r77BlankFacts.Packages = r77BlankPkgs
		r77BlankRes := New(r77BlankRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r77-blank", CreatedAt: nowHyb, Facts: r77BlankFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r77BlankRes.OSVFailed {
			t.Fatalf("blank-arch collision partial PerPackage OSVFailed = false, want true")
		}
		CarryForwardUnverifiedFindingsWithOptions(&r77BlankRes, r77BlankFacts, map[string]models.Finding{r76ArmPrevFP: r76ArmPrev}, CarryForwardOptions{
			Host: models.Host{ID: "r76-arch-host", Distro: "ubuntu", DistroVersion: "24.04"}, OSVFailed: r77BlankRes.OSVFailed, OSVEvaluated: r77BlankRes.OSVEvaluated, ReferenceNow: nowHyb,
		})
		foundR77Arm := false
		for _, f := range r77BlankRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Fingerprint == r76ArmPrevFP {
				foundR77Arm = true
			}
		}
		if !foundR77Arm {
			t.Fatalf("blank-arch collision carry-forward dropped prior arm64 finding: %+v", r77BlankRes.Findings)
		}

		// R77 #6: Hybrid merge must preserve exact-name precedence (live postgresql-15 [0,15.5) over bundled postgresql-16 [0,16.4)).
		r77PgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R77-PG", "summary": "pg15 exact",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "postgresql-15", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "15.5"}}}},
					}},
				}},
			}}})
		}))
		defer r77PgSrv.Close()
		r77PgBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ghsa-r77-pg", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7706"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r77 pg bundle: %v", err)
		}
		r77PgBundle, err := ParseOfflineBundle(r77PgBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r77 pg: %v", err)
		}
		r77PgClient := NewOSVClient(r77PgSrv.URL, r77PgSrv.Client())
		r77PgClient.SetOfflineBundle(r77PgBundle, false)
		r77PgPkg := models.PackageInfo{Name: "postgresql-15", Version: "15.4", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		r77PgOut, r77PgRep, r77PgErr := r77PgClient.QueryBatchReport(context.Background(), []models.PackageInfo{r77PgPkg})
		if r77PgErr != nil || len(r77PgOut["postgresql-15@15.4"]) != 1 || r77PgOut["postgresql-15@15.4"][0].Fixed != "15.5" || !slices.Contains(r77PgOut["postgresql-15@15.4"][0].Aliases, "CVE-2026-7706") {
			t.Fatalf("hybrid exact-name precedence out = (%+v, %v), want Fixed=15.5 + CVE-2026-7706", r77PgOut, r77PgErr)
		}
		if len(r77PgRep.PerPackage) != 1 || len(r77PgRep.PerPackage[0].Vulns) != 1 || r77PgRep.PerPackage[0].Vulns[0].Fixed != "15.5" || !slices.Contains(r77PgRep.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7706") {
			t.Fatalf("hybrid exact-name precedence PerPackage = %+v, want Fixed=15.5 + CVE-2026-7706", r77PgRep.PerPackage)
		}

		// R77 #7: Aliases on unmatched hybrid rows must survive in both directions (cold and cached).
		r77AliasBundleARaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ghsa-r76-dir-a", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7707"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "dupfix", Ecosystem: "Ubuntu:24.04", Introduced: "4"}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r77 alias bundle A: %v", err)
		}
		r77AliasBundleA, err := ParseOfflineBundle(r77AliasBundleARaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r77 alias A: %v", err)
		}
		r77AliasClientA := NewOSVClient(r76HybA.URL, r76HybA.Client())
		r77AliasClientA.SetOfflineBundle(r77AliasBundleA, false)
		for pass := 0; pass < 2; pass++ {
			outA, repA, errA := r77AliasClientA.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
			if errA != nil || len(outA["dupfix@2"]) != 1 || outA["dupfix@2"][0].Fixed != "" || !slices.Contains(outA["dupfix@2"][0].Aliases, "CVE-2026-7707") {
				t.Fatalf("pass %d unmatched bundle alias out = (%+v, %v), want Fixed='' + CVE-2026-7707", pass, outA, errA)
			}
			if len(repA.PerPackage) != 1 || len(repA.PerPackage[0].Vulns) != 1 || !slices.Contains(repA.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7707") {
				t.Fatalf("pass %d unmatched bundle alias PerPackage = %+v, want CVE-2026-7707", pass, repA.PerPackage)
			}
		}
		r77AliasLiveB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "GHSA-R76-DIR-B", "summary": "osv [4,inf)", "aliases": []string{"CVE-2026-7708"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "dupfix", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "4"}}}},
					}},
				}},
			}}})
		}))
		defer r77AliasLiveB.Close()
		r77AliasClientB := NewOSVClient(r77AliasLiveB.URL, r77AliasLiveB.Client())
		r77AliasClientB.SetOfflineBundle(r76BundleB, false)
		for pass := 0; pass < 2; pass++ {
			outB, repB, errB := r77AliasClientB.QueryBatchReport(context.Background(), []models.PackageInfo{dupPkg})
			if errB != nil || len(outB["dupfix@2"]) != 1 || outB["dupfix@2"][0].Fixed != "" || !slices.Contains(outB["dupfix@2"][0].Aliases, "CVE-2026-7708") {
				t.Fatalf("pass %d unmatched live alias out = (%+v, %v), want Fixed='' + CVE-2026-7708", pass, outB, errB)
			}
			if len(repB.PerPackage) != 1 || len(repB.PerPackage[0].Vulns) != 1 || !slices.Contains(repB.PerPackage[0].Vulns[0].Aliases, "CVE-2026-7708") {
				t.Fatalf("pass %d unmatched live alias PerPackage = %+v, want CVE-2026-7708", pass, repB.PerPackage)
			}
		}

		// R77 #8: Mixed SEMVER + ECOSYSTEM ranges on Debian 1.0.0-2 must pick 1.0.0-3 deterministically across all orderings without downgrading to 1.0.0.
		r77MixRanges := []versionRange{
			{introduced: "1.0.0-4", fixed: "1.0.0-5", ecosystem: "Debian:12", rangeType: "SEMVER"},
			{introduced: "1.0.0-6", fixed: "1.0.0", ecosystem: "Debian:12", rangeType: "SEMVER"},
			{introduced: "1.0.0-1", fixed: "1.0.0-3", ecosystem: "Debian:12"},
		}
		for _, perm := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			ordered := []versionRange{r77MixRanges[perm[0]], r77MixRanges[perm[1]], r77MixRanges[perm[2]]}
			if st, fix, _ := evaluateVersionRangesForEcosystem("Debian:12", ordered, "1.0.0-2"); st != versionAffected || fix != "1.0.0-3" {
				t.Fatalf("mixed comparator perm %v = (%v, %q), want (affected, 1.0.0-3)", perm, st, fix)
			}
		}
		r77MixAff := []osvAffected{
			{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "1.0.0-4"}, {Fixed: "1.0.0-5"}}}}},
			{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "1.0.0-6"}, {Fixed: "1.0.0"}}}}},
			{Package: osvAffectedPackage{Name: "mixpkg", Ecosystem: "Debian:12"}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "1.0.0-1"}, {Fixed: "1.0.0-3"}}}}},
		}
		for _, perm := range [][]int{{0, 1, 2}, {0, 2, 1}, {2, 1, 0}} {
			v := osvVuln{ID: "OSV-R77-MIX", Affected: []osvAffected{r77MixAff[perm[0]], r77MixAff[perm[1]], r77MixAff[perm[2]]}}
			if ok, fix := matchOSVVuln(v, models.PackageInfo{Name: "mixpkg", Version: "1.0.0-2", Ecosystem: "Debian:12"}, "Debian:12"); !ok || fix != "1.0.0-3" {
				t.Fatalf("matchOSVVuln mixed comparator perm %v = (%v, %q), want (true, 1.0.0-3)", perm, ok, fix)
			}
		}

		// R77 #9: Unsorted OSV events [fixed:3, introduced:1] must produce [1,3) with Fixed=3 for installed 2 and not match 4.
		r77Unsorted := osvVuln{
			ID: "OSV-R77-UNSORTED",
			Affected: []osvAffected{{
				Package: osvAffectedPackage{Name: "unsortpkg", Ecosystem: "Ubuntu:24.04"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Fixed: "3"}, {Introduced: "1"}}}},
			}},
		}
		if ok, fix := matchOSVVuln(r77Unsorted, models.PackageInfo{Name: "unsortpkg", Version: "2", Ecosystem: "Ubuntu:24.04"}, "Ubuntu:24.04"); !ok || fix != "3" {
			t.Fatalf("unsorted events installed 2 = (%v, %q), want (true, 3)", ok, fix)
		}
		if ok, _ := matchOSVVuln(r77Unsorted, models.PackageInfo{Name: "unsortpkg", Version: "4", Ecosystem: "Ubuntu:24.04"}, "Ubuntu:24.04"); ok {
			t.Fatal("unsorted events [fixed:3, introduced:1] must not match version 4")
		}
		r77UnsortedAdv := advisoryFromOSVVuln(r77Unsorted, "")
		if len(r77UnsortedAdv.AffectedPackages) != 1 || r77UnsortedAdv.AffectedPackages[0].Introduced != "1" || r77UnsortedAdv.AffectedPackages[0].Fixed != "3" {
			t.Fatalf("advisoryFromOSVVuln unsorted events = %+v, want single [1,3)", r77UnsortedAdv.AffectedPackages)
		}

		// R78 #2: Live binary detail containing peer source linux [6.1.122-1,inf) with empty source query must retain reintroduction across cold & cached runs.
		r78PeerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "DSA-R78-PEER", "summary": "peer source reintro in binary detail",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{
							{
								"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.121-1"}}}},
							},
							{
								"package": map[string]any{"name": "linux", "ecosystem": "Debian:12"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "6.1.122-1"}}}},
							},
						},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r78PeerSrv.Close()
		r78PeerClient := NewOSVClient(r78PeerSrv.URL, r78PeerSrv.Client())
		for pass := 0; pass < 2; pass++ {
			res := New(r78PeerClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r78-peer-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r78-peer", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var kf *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					kf = &res.Findings[i]
					break
				}
			}
			if kf == nil {
				t.Fatalf("pass %d: expected running kernel CVE finding, got %+v", pass, res.Findings)
			}
			if kf.RemediationCmd == "sudo reboot" {
				t.Fatalf("pass %d: peer source reintro falsely recommended sudo reboot: %+v", pass, kf)
			}
			if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("pass %d: peer source reintro falsely emitted advisory_fixes: %+v", pass, kf.Evidence)
			}
			if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
				t.Fatalf("pass %d: peer source reintro missing fix_non_monotonic=true: %+v", pass, kf.Evidence)
			}
		}

		// R78 #3: Equivalent RPM versions (0:1.0-1 and 1.0-1) merged during target dedup must retain reintroduction ranges.
		r78RPMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "rpmreintro" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "CVE-2026-7803", "summary": "rpm reintroduced",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0-1"}, {"introduced": "3.0-1"}}}},
						}},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r78RPMSrv.Close()
		r78RPMFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "rhel9-r78", Distro: "rhel", DistroVersion: "9"},
			Packages: []models.PackageInfo{
				{Name: "rpmreintro", Version: "0:1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "rpmreintro", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			},
			CollectorReports: map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
		}
		r78RPMRes := New(NewOSVClient(r78RPMSrv.URL, r78RPMSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "rhel9-r78", Distro: "rhel", DistroVersion: "9"}, models.Snapshot{ID: "snap-r78-rpm", CreatedAt: nowHyb, Facts: r78RPMFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r78RPMFinding *models.Finding
		for i := range r78RPMRes.Findings {
			if r78RPMRes.Findings[i].RuleID == RuleCVEPackage && r78RPMRes.Findings[i].Evidence["package"] == "rpmreintro" {
				r78RPMFinding = &r78RPMRes.Findings[i]
				break
			}
		}
		if r78RPMFinding == nil {
			t.Fatalf("expected rpmreintro CVE finding, got %+v", r78RPMRes.Findings)
		}
		if nonMono, _ := r78RPMFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("equivalent RPM versions 0:1.0-1 + 1.0-1 lost reintroduction ranges: %+v", r78RPMFinding.Evidence)
		}

		// R78 #6: Unmatched live exact postgresql-15 [0,15.5) must override bundled alias postgresql-16 [0,16.4) for postgresql-15@15.6 in both out and PerPackage.
		r78Pg156 := models.PackageInfo{Name: "postgresql-15", Version: "15.6", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		for pass := 0; pass < 2; pass++ {
			pgOut, pgRep, pgErr := r77PgClient.QueryBatchReport(context.Background(), []models.PackageInfo{r78Pg156})
			if pgErr != nil || len(pgOut["postgresql-15@15.6"]) != 0 {
				t.Fatalf("pass %d unmatched live exact override out = (%+v, %v), want empty", pass, pgOut, pgErr)
			}
			if len(pgRep.PerPackage) != 1 || len(pgRep.PerPackage[0].Vulns) != 0 {
				t.Fatalf("pass %d unmatched live exact override PerPackage = %+v, want 0 vulns", pass, pgRep.PerPackage)
			}
		}

		// R78 #7: Duplicate canonical bundle rows must preserve CVE aliases from non-exact rows when exact row matches.
		r78DupAliasRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ghsa-r78-pg", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-15", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "15.5"}}},
				{ID: "GHSA-R78-PG", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7807"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "postgresql-16", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "16.4"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal r78 dup alias bundle: %v", err)
		}
		r78DupAliasBundle, err := ParseOfflineBundle(r78DupAliasRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r78 dup alias: %v", err)
		}
		r78Pg154 := models.PackageInfo{Name: "postgresql-15", Version: "15.4", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
		r78DupOut, err := r78DupAliasBundle.QueryBatch(context.Background(), []models.PackageInfo{r78Pg154})
		if err != nil || len(r78DupOut["postgresql-15@15.4"]) != 1 || r78DupOut["postgresql-15@15.4"][0].Fixed != "15.5" || !slices.Contains(r78DupOut["postgresql-15@15.4"][0].Aliases, "CVE-2026-7807") {
			t.Fatalf("duplicate bundle rows CVE alias on alias-package row = (%+v, %v), want Fixed=15.5 + CVE-2026-7807", r78DupOut, err)
		}
		r78Meta := r78DupAliasBundle.extraMetaForAdvisory("GHSA-R78-PG", r78Pg154, false)
		if !slices.Contains(r78Meta.aliases, "CVE-2026-7807") || len(r78Meta.ranges) != 1 || r78Meta.ranges[0].fixed != "15.5" {
			t.Fatalf("extraMetaForAdvisory duplicate rows = %+v, want exact range 15.5 + CVE-2026-7807", r78Meta)
		}

		// R79 #1: Unmatched live binary [0,6.1.118-1) + peer linux [6.1.122-1,inf) merged with bundled binary [0,6.1.121-1) must retain peer reintroduction across cold & cached runs.
		r79PeerBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "DSA-R79-UNMATCHED-PEER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7901"},
				AffectedPackages: []models.AdvisoryAffectedPackage{
					{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
				},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r79 peer bundle: %v", err)
		}
		r79PeerBundle, err := ParseOfflineBundle(r79PeerBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r79 peer: %v", err)
		}
		r79PeerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "DSA-R79-UNMATCHED-PEER", "summary": "unmatched live binary with peer linux reintro",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{
							{
								"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.118-1"}}}},
							},
							{
								"package": map[string]any{"name": "linux", "ecosystem": "Debian:12"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "6.1.122-1"}}}},
							},
						},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r79PeerSrv.Close()
		r79PeerClient := NewOSVClient(r79PeerSrv.URL, r79PeerSrv.Client())
		r79PeerClient.SetOfflineBundle(r79PeerBundle, false)
		for pass := 0; pass < 2; pass++ {
			res := New(r79PeerClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-peer-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r79-peer", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var kf *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					kf = &res.Findings[i]
					break
				}
			}
			if kf == nil {
				t.Fatalf("pass %d: expected running kernel CVE finding, got %+v", pass, res.Findings)
			}
			if kf.RemediationCmd == "sudo reboot" {
				t.Fatalf("pass %d: unmatched live peer reintro falsely recommended sudo reboot: %+v", pass, kf)
			}
			if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("pass %d: unmatched live peer reintro falsely emitted advisory_fixes: %+v", pass, kf.Evidence)
			}
			if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
				t.Fatalf("pass %d: unmatched live peer reintro missing fix_non_monotonic=true: %+v", pass, kf.Evidence)
			}
		}

		// R79 #3: Equivalent RPM versions split across matched 0:1.0-1 [0,2.0-1) and unmatched 1.0-1 [3.0-1,inf) must preserve fix_non_monotonic.
		r79SplitRPMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "rpmreintro" && q.Version == "0:1.0-1" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "CVE-2026-7903", "summary": "rpm matched epoch",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0-1"}}}},
						}},
					}}}
				} else if q.Package.Name == "rpmreintro" && q.Version == "1.0-1" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "CVE-2026-7903", "summary": "rpm unmatched reintro",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "3.0-1"}}}},
						}},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r79SplitRPMSrv.Close()
		r79SplitRPMClient := NewOSVClient(r79SplitRPMSrv.URL, r79SplitRPMSrv.Client())
		for pass := 0; pass < 2; pass++ {
			res := New(r79SplitRPMClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "rhel9-r79", Distro: "rhel", DistroVersion: "9"}, models.Snapshot{ID: "snap-r79-rpm", CreatedAt: nowHyb, Facts: r78RPMFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var rf *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "rpmreintro" {
					rf = &res.Findings[i]
					break
				}
			}
			if rf == nil {
				t.Fatalf("pass %d: expected rpmreintro finding, got %+v", pass, res.Findings)
			}
			if nonMono, _ := rf.Evidence["fix_non_monotonic"].(bool); !nonMono {
				t.Fatalf("pass %d: split equivalent RPM versions lost unmatched reintroduction: %+v", pass, rf.Evidence)
			}
		}

		// R79 #5: Direct New(bundle) must isolate colliding ecosystems via QueryBatchOSVReport without setting OSVFailed.
		r79CollBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "USN-R79-COLL", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7905"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "foo", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2"}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal r79 coll bundle: %v", err)
		}
		r79CollBundle, err := ParseOfflineBundle(r79CollBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r79 coll: %v", err)
		}
		r79CollRes := New(r79CollBundle).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-coll", CreatedAt: nowHyb, Facts: r75CollFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r79CollRes.OSVFailed {
			t.Fatalf("direct New(bundle) colliding ecosystems set OSVFailed=true")
		}
		var r79CollCVEs []models.Finding
		for _, f := range r79CollRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r79CollCVEs = append(r79CollCVEs, f)
			}
		}
		if len(r79CollCVEs) != 1 || r79CollCVEs[0].Evidence["ecosystem"] != "Ubuntu:24.04" {
			t.Fatalf("direct New(bundle) colliding ecosystems CVE findings = %+v, want sole Ubuntu:24.04 finding", r79CollCVEs)
		}

		// R79 #6: Unmatched arm64 bar@1 outcome on amd64-only inventory must neither suppress coarse fallback nor invent an arm64 target.
		r79BarPkgs := []models.PackageInfo{
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
			{Name: "bar", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		r79BarFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              r79BarPkgs,
			CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
		}
		r79EmptyArmRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"bar@1": {{ID: "USN-BAR-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7906"}}}},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
					{Name: "bar", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04"},
				},
			},
		}
		r79EmptyArmRes := New(r79EmptyArmRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-bar1", CreatedAt: nowHyb, Facts: r79BarFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		foundBarCoarse := false
		for _, f := range r79EmptyArmRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "bar" && f.Evidence["arch"] == "amd64" {
				foundBarCoarse = true
			}
		}
		if !foundBarCoarse {
			t.Fatalf("empty unmatched arm64 bar@1 suppressed amd64 coarse fallback: %+v", r79EmptyArmRes.Findings)
		}
		r79PosArmRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
					{Name: "bar", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-BAR-ARM", Severity: models.SeverityHigh}}},
				},
			},
		}
		r79PosArmRes := New(r79PosArmRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-bar2", CreatedAt: nowHyb, Facts: r79BarFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r79PosArmRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "bar" {
				t.Fatalf("positive unmatched arm64 outcome invented uninstalled bar target: %+v", f)
			}
		}

		// R79 #7: Archless positive linux@6.1.119-1 outcome must merge into confirmed running kernel alias instead of emitting a separate linux finding.
		r79ArchlessSrcRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KBIN-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7907"}}}},
					{Name: "linux", Version: "6.1.119-1", Arch: "", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KSRC-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7908"}}}},
				},
			},
		}
		r79ArchlessRes := New(r79ArchlessSrcRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "kcoll-host", Distro: "debian", DistroVersion: "12"}, kCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r79KernCVEs []string
		for _, f := range r79ArchlessRes.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			if f.Evidence["package"] == "linux" {
				t.Fatalf("archless linux source outcome emitted separate linux finding: %+v", f)
			}
			if f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				r79KernCVEs = append(r79KernCVEs, f.CVEIDs...)
			}
		}
		if !slices.Contains(r79KernCVEs, "CVE-2026-7907") || !slices.Contains(r79KernCVEs, "CVE-2026-7908") {
			t.Fatalf("archless linux source outcome CVEs on running kernel = %+v, want both CVE-2026-7907 and CVE-2026-7908", r79KernCVEs)
		}

		// R79 #8: Successful negative SEMVER comparison for standalone versions:["1.0.0-1"] below fix 1.0.0 must not fall through to Debian ordering.
		r79SemRanges := []versionRange{
			{introduced: "0", fixed: "1.0.0", ecosystem: "Debian:12", rangeType: "SEMVER"},
			{versions: []string{"1.0.0-1"}, ecosystem: "Debian:12"},
		}
		if hasAffectedVersionAtOrAbove("Debian:12", "semver", r79SemRanges, "1.0.0") {
			t.Fatal("SEMVER [0,1.0.0) + standalone versions:[1.0.0-1] falsely flagged fix_non_monotonic via Debian fallback")
		}

		// R79 #9: Direct OfflineBundle.QueryBatchOSVReport must filter linux-meta packages identically to OSVClient.
		r79MetaBundleRaw, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "USN-META-R79", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-oracle", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "9.0"}}},
				{ID: "USN-ZLIB-R79", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "zlib", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
			},
		})
		if err != nil {
			t.Fatalf("marshal r79 meta bundle: %v", err)
		}
		r79MetaBundle, err := ParseOfflineBundle(r79MetaBundleRaw)
		if err != nil {
			t.Fatalf("ParseOfflineBundle r79 meta: %v", err)
		}
		r79MetaOut, r79MetaRep, r79MetaErr := r79MetaBundle.QueryBatchOSVReport(context.Background(), []models.PackageInfo{
			{Name: "linux-oracle", Version: "6.8.0-1010", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"},
			{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		})
		if r79MetaErr != nil || r79MetaRep.FilteredPackageCount != 1 || len(r79MetaOut["linux-oracle@6.8.0-1010"]) != 0 || len(r79MetaOut["zlib@1.0"]) != 1 {
			t.Fatalf("direct bundle QueryBatchOSVReport linux-meta filter = (out:%+v, rep:%+v, err:%v), want linux-oracle filtered and zlib matched", r79MetaOut, r79MetaRep, r79MetaErr)
		}

		// R80 #3: Collision coverage and target selection must use consistent canonical ecosystem and RPM-version keys while preserving inventory spelling.
		r80CollSnap := models.Snapshot{
			ID: "snap-r80-coll", HostID: "r80-coll-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
				Packages: []models.PackageInfo{
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				},
			},
		}
		r80CollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9", Vulns: []Vulnerability{{ID: "RHSA-R80-3", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8003"}}}},
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Ubuntu:24.04"},
				},
			},
		}
		r80CollRes := New(r80CollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r80-coll-host", Distro: "rhel", DistroVersion: "9.4"}, r80CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r80CollRes.OSVFailed {
			t.Fatalf("r80 colliding RHEL:9/1-1 alias outcome marked OSVFailed=true (incomplete=%+v)", r80CollRes.IncompleteOSVPackages)
		}
		var r80CollCVEs []models.Finding
		for _, f := range r80CollRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r80CollCVEs = append(r80CollCVEs, f)
			}
		}
		if len(r80CollCVEs) != 1 || !slices.Contains(r80CollCVEs[0].CVEIDs, "CVE-2026-8003") || r80CollCVEs[0].Evidence["version"] != "0:1-1" || r80CollCVEs[0].Evidence["ecosystem"] != "Red Hat:9" {
			t.Fatalf("r80 colliding RHEL:9/1-1 findings = %+v, want 1 CVE-2026-8003 preserving 0:1-1 and Red Hat:9", r80CollCVEs)
		}

		// R80 #4: Positive PerPackage outcome with empty coarse map and PackageKeyCollision=false must emit findings.
		r80NonCollSnap := models.Snapshot{
			ID: "snap-r80-noncoll", HostID: "r80-noncoll-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
				Packages: []models.PackageInfo{
					{Name: "curl", Version: "8.5.0-2ubuntu10", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
				},
			},
		}
		r80NonCollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "curl", Version: "8.5.0-2ubuntu10", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-R80-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8004"}}}},
				},
			},
		}
		r80NonCollRes := New(r80NonCollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r80-noncoll-host", Distro: "ubuntu", DistroVersion: "24.04"}, r80NonCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r80NonCollCVEs []models.Finding
		for _, f := range r80NonCollRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r80NonCollCVEs = append(r80NonCollCVEs, f)
			}
		}
		if len(r80NonCollCVEs) != 1 || !slices.Contains(r80NonCollCVEs[0].CVEIDs, "CVE-2026-8004") {
			t.Fatalf("r80 non-colliding PerPackage-only findings = %+v, want 1 CVE-2026-8004", r80NonCollCVEs)
		}

		// R81 #2: Carry-forward must match canonical RPM/ecosystem incomplete keys (rhel:9 foo@1-1 protects open foo@0:1-1 Red Hat:9).
		r81CarryHost := models.Host{ID: "r81-carry-host", Distro: "rhel", DistroVersion: "9.4"}
		r81CarryFacts := models.SnapshotFacts{
			Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			},
		}
		r81OpenFP := Fingerprint("r81-carry-host", RuleCVEPackage, "package", "foo", "red hat:9")
		r81Prev := map[string]models.Finding{
			r81OpenFP: {
				ID: "f-r81-open", Fingerprint: r81OpenFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
				Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-8102"},
				Evidence: map[string]any{"package": "foo", "version": "0:1-1", "ecosystem": "Red Hat:9", "osv_ecosystem": "Red Hat:9", "manager": "rpm"},
			},
		}
		r81CarryRes := AnalysisResult{
			OSVFailed:             true,
			OSVEvaluated:          true,
			IncompleteOSVPackages: map[string]struct{}{"rhel:9\x00foo\x001-1": {}},
		}
		CarryForwardUnverifiedFindingsWithOptions(&r81CarryRes, r81CarryFacts, r81Prev, CarryForwardOptions{
			Host: r81CarryHost, OSVFailed: true, OSVEvaluated: true, ReferenceNow: nowHyb,
		})
		if len(r81CarryRes.Findings) != 1 || r81CarryRes.Findings[0].Fingerprint != r81OpenFP {
			t.Fatalf("R81 #2 carry-forward dropped open foo@0:1-1 on rhel:9/1-1 incomplete key: %+v", r81CarryRes.Findings)
		}

		// R81 #3: Canonical RHEL PerPackage outcome for foo@1-1 matching RPM foo@0:1-1 must not suppress Debian foo@1-1 coarse fallback.
		r81FallbackSnap := models.Snapshot{
			ID: "snap-r81-fb", HostID: "r81-fb-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
				Packages: []models.PackageInfo{
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
					{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				},
			},
		}
		r81FallbackRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1-1": {{ID: "DSA-R81-DEB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8103"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9"},
				},
			},
		}
		r81FallbackRes := New(r81FallbackRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r81-fb-host", Distro: "rhel", DistroVersion: "9.4"}, r81FallbackSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r81DebFound bool
		for _, f := range r81FallbackRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["ecosystem"] == "Debian:12" && slices.Contains(f.CVEIDs, "CVE-2026-8103") {
				r81DebFound = true
			}
		}
		if !r81DebFound {
			t.Fatalf("R81 #3 RHEL canonical outcome suppressed Debian foo@1-1 coarse finding: %+v", r81FallbackRes.Findings)
		}

		// R81 #4: Explicit affected RPM version 5.14.0-525.el9 must match installed 0:5.14.0-525.el9 and block sudo reboot while preserving case and non-RPM semantics.
		if explicitVersionMatchesForEcosystem("Red Hat:9", "5.14.0-525.EL9", "0:5.14.0-525.el9") {
			t.Fatal("explicitVersionMatchesForEcosystem folded case on RPM version")
		}
		if explicitVersionMatchesForEcosystem("Debian:12", "1.0-1", "0:1.0-1") {
			t.Fatal("explicitVersionMatchesForEcosystem normalized 0: epoch on Debian")
		}
		r81Obs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &nowHyb}
		r81KernSnap := models.Snapshot{
			ID: "snap-r81-kern", HostID: "r81-kern-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
				Host: models.HostMetadata{
					OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64",
					Kernel: "5.14.0-503.el9.x86_64", KernelVersion: "5.14.0-503.el9.x86_64",
					KernelObservation: r81Obs,
					KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
				},
				CollectorReports: map[string]models.CollectorReport{
					"host":     lane4aKernelTestReport(nowHyb),
					"packages": lane4aKernelTestReport(nowHyb),
				},
				Packages: []models.PackageInfo{
					{Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
					{Name: "kernel-core", Version: "0:5.14.0-525.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
				},
			},
		}
		r81KernSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "kernel-core" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "RHSA-R81-EXP", "summary": "reintroduced explicit rpm version", "aliases": []string{"CVE-2026-8104"},
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package":  map[string]any{"name": "kernel-core", "ecosystem": "Red Hat:9"},
							"ranges":   []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "5.14.0-510.el9"}}}},
							"versions": []string{"5.14.0-525.el9"},
						}},
					}}}
				} else {
					results[i] = map[string]any{"vulns": []any{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r81KernSrv.Close()
		r81KernRes := New(NewOSVClient(r81KernSrv.URL, r81KernSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r81-kern-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r81KernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r81KernFinding *models.Finding
		for i := range r81KernRes.Findings {
			if r81KernRes.Findings[i].RuleID == RuleCVEPackage && r81KernRes.Findings[i].Evidence["package"] == "kernel-core" {
				r81KernFinding = &r81KernRes.Findings[i]
				break
			}
		}
		if r81KernFinding == nil {
			t.Fatalf("R81 #4 expected kernel-core CVE finding, got %+v", r81KernRes.Findings)
		}
		if r81KernFinding.RemediationCmd == "sudo reboot" {
			t.Fatalf("R81 #4 falsely recommended sudo reboot when installed 0:5.14.0-525.el9 is explicitly affected: %+v", r81KernFinding)
		}
		if nonMono, _ := r81KernFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("R81 #4 missing fix_non_monotonic=true: %+v", r81KernFinding.Evidence)
		}
		// Verify explicit RPM version matching in offline bundle evaluation too.
		r81ExpStatus, _, _ := evaluateVersionRangesForEcosystem("Red Hat:9", []versionRange{{versions: []string{"5.14.0-525.el9"}, ecosystem: "Red Hat:9"}}, "0:5.14.0-525.el9")
		if r81ExpStatus != versionAffected {
			t.Fatalf("evaluateVersionRangesForEcosystem explicit RPM 0: epoch = %v, want versionAffected", r81ExpStatus)
		}
		// R82 #4: Separate kernel-reboot-required finding must preserve posture observation with neutral wording and no sudo reboot when installed kernel is affected.
		var r82RebootFinding *models.Finding
		for i := range r81KernRes.Findings {
			if r81KernRes.Findings[i].RuleID == RuleKernelRebootRequired {
				r82RebootFinding = &r81KernRes.Findings[i]
				break
			}
		}
		if r82RebootFinding == nil {
			t.Fatalf("R82 #4 missing RuleKernelRebootRequired posture observation: %+v", r81KernRes.Findings)
		}
		if r82RebootFinding.RemediationCmd != "" || strings.Contains(strings.ToLower(r82RebootFinding.Title), "patched") {
			t.Fatalf("R82 #4 kernel-reboot-required claimed patched or emitted sudo reboot: %+v", r82RebootFinding)
		}

		// R82 #1: Replacing an unscoped bundle covering PPA widget@1.0 with a Debian-only bundle must preserve existing finding in carry-forward for both direct and airgapped clients.
		r82PPAPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"}
		r82PPASnap := models.Snapshot{
			ID: "snap-r82-ppa", HostID: "r82-ppa-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
				Packages: []models.PackageInfo{r82PPAPkg},
			},
		}
		r82PPAHost := models.Host{ID: "r82-ppa-host", Distro: "ubuntu", DistroVersion: "24.04"}
		r82UnscopedBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"ADV-R82-PPA","severity":"HIGH","aliases":["CVE-2026-8201"],"affected_packages":[{"name":"widget","introduced":"0","fixed":"2.0"}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r82 unscoped: %v", err)
		}
		r82DebOnlyBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R82-DEB","severity":"HIGH","aliases":["CVE-2026-8202"],"affected_packages":[{"name":"widget","ecosystem":"Debian:12","introduced":"0","fixed":"2.0"}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r82 deb-only: %v", err)
		}
		r82InitRes := New(r82UnscopedBundle).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r82PrevPPA map[string]models.Finding
		for _, f := range r82InitRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if r82PrevPPA == nil {
					r82PrevPPA = map[string]models.Finding{}
				}
				r82PrevPPA[f.Fingerprint] = f
			}
		}
		if len(r82PrevPPA) != 1 {
			t.Fatalf("R82 #1 expected 1 initial PPA finding, got %+v", r82InitRes.Findings)
		}
		r82AirgapClient := NewOSVClient("http://127.0.0.1:1", nil)
		r82AirgapClient.SetOfflineBundle(r82DebOnlyBundle, true)
		for _, tc := range []struct {
			name string
			osv  OSVQuerier
		}{
			{name: "direct-bundle", osv: r82DebOnlyBundle},
			{name: "airgap-client", osv: r82AirgapClient},
		} {
			res2 := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			CarryForwardUnverifiedFindingsWithOptions(&res2, r82PPASnap.Facts, r82PrevPPA, CarryForwardOptions{
				Host: r82PPAHost, OSVFailed: res2.OSVFailed, OSVEvaluated: res2.OSVEvaluated, OSVUnavailable: res2.OSVUnavailable, ReferenceNow: nowHyb,
			})
			found := false
			for _, f := range res2.Findings {
				if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
					found = true
				}
			}
			if !found {
				t.Fatalf("R82 #1 %s dropped PPA finding after switching to Debian-only bundle (uneval=%+v findings=%+v)", tc.name, res2.UnevaluatedOSVPackages, res2.Findings)
			}
		}

		// R82 #2: Empty RHEL x86_64 outcome matching RPM foo@0:1-1 must not suppress PPA or RHEL aarch64 foo@1-1 coarse fallback.
		for _, tc := range []struct {
			name    string
			sibling models.PackageInfo
			wantCVE string
		}{
			{
				name:    "ppa-sibling",
				sibling: models.PackageInfo{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
				wantCVE: "CVE-2026-8211",
			},
			{
				name:    "rhel-aarch64-sibling",
				sibling: models.PackageInfo{Name: "foo", Version: "1-1", Arch: "aarch64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				wantCVE: "CVE-2026-8212",
			},
		} {
			snap := models.Snapshot{
				ID: "snap-r82-" + tc.name, HostID: "r82-fb-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
				Facts: models.SnapshotFacts{
					Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
					Packages: []models.PackageInfo{
						{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
						tc.sibling,
					},
				},
			}
			rep := &r73StubBatchReporter{
				out: map[string][]Vulnerability{
					"foo@1-1": {{ID: "ADV-R82-" + tc.name, Severity: models.SeverityHigh, Aliases: []string{tc.wantCVE}}},
				},
				report: OSVBatchReport{
					OSVEvaluated: true, PackageKeyCollision: false,
					PerPackage: []OSVPackageAdvisoryOutcome{
						{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9"},
					},
				},
			}
			res := New(rep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r82-fb-host", Distro: "rhel", DistroVersion: "9.4"}, snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			found := false
			for _, f := range res.Findings {
				if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, tc.wantCVE) {
					found = true
				}
			}
			if !found {
				t.Fatalf("R82 #2 %s coarse fallback was suppressed: %+v", tc.name, res.Findings)
			}
		}

		// R82 #5: Shared ResolveKernelSourceAlias must match archless ecosystem-empty kernel@0:5.14.0-503.el9 to epochless RHEL alias, never strip 0: on Debian, and fail closed on ambiguity.
		r82AliasMap := map[string]models.PackageInfo{
			"kernel@5.14.0-503.el9": {Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
			"linux@6.1.119-1":       {Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		}
		if sk, ap, ok := ResolveKernelSourceAlias(r82AliasMap, "kernel", "0:5.14.0-503.el9", ""); !ok || sk != "kernel@5.14.0-503.el9" || ap.Name != "kernel-core" {
			t.Fatalf("R82 #5 ResolveKernelSourceAlias RPM empty-eco = (%q, %+v, %v), want kernel@5.14.0-503.el9", sk, ap, ok)
		}
		if _, _, ok := ResolveKernelSourceAlias(r82AliasMap, "linux", "0:6.1.119-1", ""); ok {
			t.Fatal("R82 #5 ResolveKernelSourceAlias stripped 0: epoch from Debian source outcome")
		}
		r82AmbigMap := map[string]models.PackageInfo{
			"kernel@5.14.0-503.el9":   {Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			"kernel@0:5.14.0-503.el9": {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Rocky:9", Manager: "rpm"},
		}
		if sk, ap, ok := ResolveKernelSourceAlias(r82AmbigMap, "kernel", "0:5.14.0-503.el9", ""); !ok || sk != "kernel@0:5.14.0-503.el9" || ap.Ecosystem != "Rocky:9" {
			t.Fatalf("R83 #10 ResolveKernelSourceAlias exact match = (%q, %+v, %v), want kernel@0:5.14.0-503.el9 Rocky:9", sk, ap, ok)
		}
		r82AmbigMap2 := map[string]models.PackageInfo{
			"kernel@0:5.14.0-503.el9":  {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			"kernel@0:5.14.0-503.el9 ": {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Rocky:9", Manager: "rpm"},
		}
		if _, _, ok := ResolveKernelSourceAlias(r82AmbigMap2, "kernel", "5.14.0-503.el9", ""); ok {
			t.Fatal("R82 #5 ResolveKernelSourceAlias did not fail closed on ambiguous empty-eco match")
		}

		// R82 #6: Unsupported offline bundle range types (GIT, other) must fail closed for parsed and directly constructed bundles without fabricating fixes.
		for _, badRT := range []string{"GIT", "other"} {
			rawBad, err := json.Marshal(OfflineBundle{
				GeneratedAt: nowHyb,
				Advisories: []models.TriageAdvisory{{
					ID: "ADV-R82-BAD-" + badRT, Severity: models.SeverityHigh,
					AffectedPackages: []models.AdvisoryAffectedPackage{{
						Name: "widget", Ecosystem: "Debian:12", RangeType: badRT, Introduced: "0", Fixed: "deadbeef",
					}},
				}},
			})
			if err != nil {
				t.Fatalf("marshal bad bundle %s: %v", badRT, err)
			}
			if _, err := ParseOfflineBundle(rawBad); err == nil {
				t.Fatalf("R82 #6 ParseOfflineBundle accepted unsupported RangeType=%q", badRT)
			}
			directBad := &OfflineBundle{
				GeneratedAt: nowHyb,
				Advisories: []models.TriageAdvisory{{
					ID: "ADV-R82-BAD-" + badRT, Severity: models.SeverityHigh,
					AffectedPackages: []models.AdvisoryAffectedPackage{{
						Name: "widget", Ecosystem: "Debian:12", RangeType: badRT, Introduced: "0", Fixed: "deadbeef",
					}},
				}},
			}
			badOut, badRep, badErr := directBad.QueryBatchOSVReport(context.Background(), []models.PackageInfo{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			})
			if badErr == nil || !badRep.Incomplete() || len(badOut) != 0 {
				t.Fatalf("R82 #6 direct bundle RangeType=%q = (out=%+v, incomplete=%v, err=%v), want error + incomplete + empty out", badRT, badOut, badRep.Incomplete(), badErr)
			}
			if _, fixed, _ := evaluateVersionRangesForEcosystem("Debian:12", []versionRange{{introduced: "0", fixed: "deadbeef", ecosystem: "Debian:12", rangeType: badRT}}, "1.0"); fixed != "" {
				t.Fatalf("R82 #6 evaluateVersionRangesForEcosystem fabricated fixed=%q for RangeType=%q", fixed, badRT)
			}
			// R83 #9: Directly constructed unsupported-range bundle must also fail GetAdvisory and offline TriageEngine.Evaluate.
			if _, err := directBad.GetAdvisory(context.Background(), "ADV-R82-BAD-"+badRT); err == nil {
				t.Fatalf("R83 #9 GetAdvisory accepted directly constructed RangeType=%q", badRT)
			}
			badTriage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: directBad})
			badTriageHosts := []TriageHostInput{{
				Host: models.Host{ID: "h-triage", Hostname: "triage-host", Distro: "debian", DistroVersion: "12"},
				Snapshot: &models.Snapshot{ID: "s-triage", CreatedAt: nowHyb, Facts: models.SnapshotFacts{
					Host:     models.HostMetadata{Distro: "debian", DistroVersion: "12", Arch: "amd64"},
					Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
				}},
			}}
			if trResp, trErr := badTriage.Evaluate(context.Background(), models.TriageRequest{CVEID: "ADV-R82-BAD-" + badRT}, badTriageHosts); trErr == nil {
				t.Fatalf("R83 #9 offline triage accepted RangeType=%q without error: %+v", badRT, trResp)
			}
		}

		// R83 #1: Same advisory fixing running Debian -27 at 6.1.120-1 while explicitly affecting installed -28 at 6.1.120-1 must block sudo reboot and advisory_fixes.
		r83DebPkgs := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		r83DebFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", r83DebPkgs)
		r83DebSnap := models.Snapshot{ID: "snap-r83-1", HostID: "host_1", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r83DebFacts}
		r83DebHost := models.Host{ID: "host_1", Hostname: "deb-kern", OS: "linux", Distro: "debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64"}
		r83BinSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "linux-image-6.1.0-27-amd64" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "DSA-R83-BIN28", "summary": "affects installed -28 too", "aliases": []string{"CVE-2026-8301"},
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{
							{
								"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
								"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.120-1"}}}},
							},
							{
								"package":  map[string]any{"name": "linux-image-6.1.0-28-amd64", "ecosystem": "Debian:12"},
								"versions": []string{"6.1.120-1"},
							},
						},
					}}}
				} else {
					results[i] = map[string]any{"vulns": []any{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r83BinSrv.Close()
		r83BinBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R83-BIN28","severity":"HIGH","aliases":["CVE-2026-8301"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"},{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r83 #1: %v", err)
		}
		for _, tc := range []struct {
			name string
			osv  OSVQuerier
		}{
			{name: "live-osv", osv: NewOSVClient(r83BinSrv.URL, r83BinSrv.Client())},
			{name: "offline-bundle", osv: r83BinBundle},
		} {
			res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var cveF, rebF *models.Finding
			for i := range res.Findings {
				switch res.Findings[i].RuleID {
				case RuleCVEPackage:
					if res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
						cveF = &res.Findings[i]
					}
				case RuleKernelRebootRequired:
					rebF = &res.Findings[i]
				}
			}
			if cveF == nil || rebF == nil {
				t.Fatalf("R83 #1 %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
			}
			if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
				t.Fatalf("R83 #1 %s falsely recommended sudo reboot: cve=%+v reboot=%+v", tc.name, cveF, rebF)
			}
			if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("R83 #1 %s emitted monotonic advisory_fixes despite installed -28 affected: %+v", tc.name, cveF.Evidence)
			}
			if fixAvail, _ := cveF.Evidence["fix_available"].(bool); fixAvail {
				if nonMono, _ := cveF.Evidence["fix_non_monotonic"].(bool); !nonMono {
					t.Fatalf("R83 #1 %s left fix_available=true without fix_non_monotonic=true: %+v", tc.name, cveF.Evidence)
				}
			}
		}

		// R83 #2: Offline advisory affecting ONLY installed linux@6.1.120-1 with zero running CVEs must emit neutral kernel-reboot-required without sudo reboot.
		r83InstOnlyBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R83-INST","severity":"HIGH","aliases":["CVE-2026-8302"],"affected_packages":[{"name":"linux","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r83 #2: %v", err)
		}
		r83InstRes := New(r83InstOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r83InstReboot *models.Finding
		for i := range r83InstRes.Findings {
			if r83InstRes.Findings[i].RuleID == RuleKernelRebootRequired {
				r83InstReboot = &r83InstRes.Findings[i]
			}
		}
		if r83InstReboot == nil || r83InstReboot.RemediationCmd != "" || strings.Contains(strings.ToLower(r83InstReboot.Title), "patched") {
			t.Fatalf("R83 #2 installed-only advisory produced patched/sudo reboot: %+v", r83InstReboot)
		}

		// R83 #5: Hybrid client with directly constructed invalid GIT bundle + empty live OSV must preserve prior PPA finding.
		r83EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []map[string]any `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{"vulns": []any{}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r83EmptySrv.Close()
		r83HybClient := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
		r83HybClient.SetOfflineBundle(&OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R83-GIT", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "GIT", Introduced: "0", Fixed: "deadbeef"}},
			}},
		}, false)
		r83HybPPASnap := r82PPASnap
		r83HybPPASnap.Facts.Packages = []models.PackageInfo{
			r82PPAPkg,
			{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		r83HybRes := New(r83HybClient).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r83HybPPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r83HybRes, r83HybPPASnap.Facts, r82PrevPPA, CarryForwardOptions{
			Host: r82PPAHost, OSVFailed: r83HybRes.OSVFailed, OSVEvaluated: r83HybRes.OSVEvaluated, OSVUnavailable: r83HybRes.OSVUnavailable, ReferenceNow: nowHyb,
		})
		r83PPAKept := false
		for _, f := range r83HybRes.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
				r83PPAKept = true
			}
		}
		if !r83PPAKept {
			t.Fatalf("R83 #5 failed hybrid GIT bundle lost PPA finding (uneval=%+v findings=%+v)", r83HybRes.UnevaluatedOSVPackages, r83HybRes.Findings)
		}

		// R83 #6: Positive RHEL canonical outcome foo@1-1 must not leak its same advisory ID into PPA foo@1-1 coarse fallback, while keeping distinct PPA advisories.
		r83LeakSnap := models.Snapshot{
			ID: "snap-r83-6", HostID: "r83-6-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
				Packages: []models.PackageInfo{
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
					{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
				},
			},
		}
		r83LeakRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1-1": {{ID: "RHSA-R83-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8306"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9", Vulns: []Vulnerability{{ID: "RHSA-R83-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8306"}}}},
				},
			},
		}
		r83LeakRes := New(r83LeakRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-6-host", Distro: "rhel", DistroVersion: "9.4"}, r83LeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r83LeakCVEs []models.Finding
		for _, f := range r83LeakRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r83LeakCVEs = append(r83LeakCVEs, f)
			}
		}
		if len(r83LeakCVEs) != 1 || r83LeakCVEs[0].Evidence["version"] != "0:1-1" {
			t.Fatalf("R83 #6 positive canonical outcome leaked into PPA sibling: %+v", r83LeakCVEs)
		}

		// R83 #7: Sole RHEL x86_64 foo@0:1-1 with blank-ecosystem positive PerPackage foo@1-1 and empty coarse map must emit finding.
		r83BlankSnap := models.Snapshot{
			ID: "snap-r83-7", HostID: "r83-7-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
				Packages: []models.PackageInfo{{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			},
		}
		r83BlankRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R83-7", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8307"}}}},
				},
			},
		}
		r83BlankRes := New(r83BlankRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-7-host", Distro: "rhel", DistroVersion: "9.4"}, r83BlankSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r83BlankCVEs []models.Finding
		for _, f := range r83BlankRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r83BlankCVEs = append(r83BlankCVEs, f)
			}
		}
		if len(r83BlankCVEs) != 1 || !slices.Contains(r83BlankCVEs[0].CVEIDs, "CVE-2026-8307") {
			t.Fatalf("R83 #7 blank-ecosystem RPM binary outcome dropped: %+v", r83BlankCVEs)
		}

		// R83 #8: Rejected Debian source linux@0:6.1.119-1 must not invent phantom package or report successful kernel coverage.
		r83PhantRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"linux@0:6.1.119-1": {{ID: "DSA-R83-PHANT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8308"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux", Version: "0:6.1.119-1", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "DSA-R83-PHANT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8308"}}}},
				},
			},
		}
		r83PhantRes := New(r83PhantRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r83PhantRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux" {
				t.Fatalf("R83 #8 invented phantom uninstalled linux package: %+v", f)
			}
		}
		if !r83PhantRes.OSVFailed || r83PhantRes.KernelQuerySucceeded {
			t.Fatalf("R83 #8 rejected positive outcome reported complete coverage: osvFailed=%v kernelSucceeded=%v", r83PhantRes.OSVFailed, r83PhantRes.KernelQuerySucceeded)
		}

		// R84 #1a: Running Debian -27 fixed at 6.1.120-1 with PPA-origin -28 affected by unscoped row of same advisory (bundle & live OSV).
		r84PPASnap := r83DebSnap
		r84PPASnap.Facts.Packages = []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
			{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux", Origin: "LP-PPA-kernel"},
		}
		r84PPABundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R84-1A","severity":"HIGH","aliases":["CVE-2026-8401"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"},{"name":"linux-image-6.1.0-28-amd64","ecosystem":"","versions":["6.1.120-1"]}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r84 #1a: %v", err)
		}
		r84PPASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct {
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "linux-image-6.1.0-27-amd64" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "DSA-R84-1A", "summary": "kernel", "aliases": []string{"CVE-2026-8401"},
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{
							{"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"}, "ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.120-1"}}}}},
							{"package": map[string]any{"name": "linux-image-6.1.0-28-amd64", "ecosystem": ""}, "versions": []string{"6.1.120-1"}},
						},
					}}}
				} else {
					results[i] = map[string]any{"vulns": []any{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		}))
		defer r84PPASrv.Close()
		for _, tc := range []struct {
			name string
			osv  OSVQuerier
		}{
			{name: "bundle", osv: r84PPABundle},
			{name: "live", osv: NewOSVClient(r84PPASrv.URL, r84PPASrv.Client())},
		} {
			res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r84PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var cveF, rebF *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					cveF = &res.Findings[i]
				}
				if res.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &res.Findings[i]
				}
			}
			if cveF == nil || rebF == nil {
				t.Fatalf("R84 #1a %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
			}
			if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
				t.Fatalf("R84 #1a %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
			}
			if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("R84 #1a %s emitted advisory_fixes despite PPA -28 affected: %+v", tc.name, cveF.Evidence)
			}
		}

		// R84 #1b: Official -27 and -28 affected by distinct advisory IDs sharing CVE-2026-8402 (bundle & PerPackage).
		r84AliasBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R84-1B1","severity":"HIGH","aliases":["CVE-2026-8402"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"}]},{"id":"OSV-R84-1B2","severity":"HIGH","aliases":["CVE-2026-8402"],"affected_packages":[{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r84 #1b: %v", err)
		}
		r84AliasRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-1B1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8402"}, Fixed: "6.1.120-1"}}},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "OSV-R84-1B2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8402"}}}},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		for _, tc := range []struct {
			name string
			osv  OSVQuerier
		}{
			{name: "bundle", osv: r84AliasBundle},
			{name: "perpkg", osv: r84AliasRep},
		} {
			res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var cveF, rebF *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					cveF = &res.Findings[i]
				}
				if res.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &res.Findings[i]
				}
			}
			if cveF == nil || rebF == nil {
				t.Fatalf("R84 #1b %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
			}
			if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
				t.Fatalf("R84 #1b %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
			}
			if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("R84 #1b %s emitted advisory_fixes despite shared-CVE peer affected: %+v", tc.name, cveF.Evidence)
			}
		}

		// R84 #2: Empty, Ubuntu-only, or unscoped non-kernel offline bundles must not mark Debian -28 verified patched.
		for _, tc := range []struct {
			name   string
			bundle *OfflineBundle
		}{
			{name: "empty", bundle: &OfflineBundle{GeneratedAt: nowHyb}},
			{name: "ubuntu-only", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "USN-R84-2", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}}}}},
			{name: "unscoped-curl", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "ADV-R84-2", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "", Introduced: "0", Fixed: "2.0"}}}}}},
		} {
			res := New(tc.bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var rebF *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &res.Findings[i]
				}
			}
			if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
				t.Fatalf("R84 #2 %s bundle claimed verified patched reboot: %+v", tc.name, rebF)
			}
		}

		// R84 #3: Removing patched -28 while retaining -27 and failing refresh must strip stale sudo reboot and installed_kernel_version from carried CVE.
		r84InitRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-3", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8403"}, Fixed: "6.1.120-1"}}},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r84InitRes := New(r84InitRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r84Prev := make(map[string]models.Finding, 1)
		for _, f := range r84InitRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.RemediationCmd != "sudo reboot" {
					t.Fatalf("R84 #3 setup expected initial sudo reboot, got %+v", f)
				}
				r84Prev[f.Fingerprint] = f
			}
		}
		r84RemovedSnap := r83DebSnap
		r84RemovedSnap.Facts.Packages = []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		}
		r84FailRep := &r73StubBatchReporter{err: errors.New("osv 500"), report: OSVBatchReport{OSVErr: errors.New("osv 500")}}
		r84AfterRes := New(r84FailRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r84RemovedSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r84AfterRes, r84RemovedSnap.Facts, r84Prev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r84AfterRes.OSVFailed, OSVEvaluated: r84AfterRes.OSVEvaluated, OSVUnavailable: r84AfterRes.OSVUnavailable,
			KernelQuerySucceeded: r84AfterRes.KernelQuerySucceeded, ReferenceNow: nowHyb,
		})
		var r84CarriedCVE *models.Finding
		for i := range r84AfterRes.Findings {
			if r84AfterRes.Findings[i].RuleID == RuleCVEPackage {
				r84CarriedCVE = &r84AfterRes.Findings[i]
			}
		}
		if r84CarriedCVE == nil {
			t.Fatalf("R84 #3 failed refresh dropped carried kernel CVE: %+v", r84AfterRes.Findings)
		}
		if r84CarriedCVE.RemediationCmd == "sudo reboot" || strings.Contains(strings.ToLower(r84CarriedCVE.Remediation), "already installed") {
			t.Fatalf("R84 #3 carried CVE retained stale reboot guidance: %+v", r84CarriedCVE)
		}
		if _, hasInst := r84CarriedCVE.Evidence["installed_kernel_version"]; hasInst {
			t.Fatalf("R84 #3 carried CVE retained stale installed_kernel_version: %+v", r84CarriedCVE.Evidence)
		}

		// R84 #6: Moving wildcard PPA advisory A to Debian while adding unrelated wildcard B introduced at 2.0 must carry forward A despite OSVEvaluated=false.
		r84NarrowBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ADV-R82-PPA", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8201"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
				{ID: "ADV-R84-B", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "2.0"}}},
			},
		}
		r84NarrowRes := New(r84NarrowBundle).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r84NarrowRes, r82PPASnap.Facts, r82PrevPPA, CarryForwardOptions{
			Host: r82PPAHost, OSVFailed: r84NarrowRes.OSVFailed, OSVEvaluated: r84NarrowRes.OSVEvaluated, OSVUnavailable: r84NarrowRes.OSVUnavailable, ReferenceNow: nowHyb,
		})
		r84PPAKept := false
		for _, f := range r84NarrowRes.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
				r84PPAKept = true
			}
		}
		if !r84PPAKept {
			t.Fatalf("R84 #6 narrowed wildcard bundle dropped prior PPA advisory despite OSVEvaluated=%v: %+v", r84NarrowRes.OSVEvaluated, r84NarrowRes.Findings)
		}

		// R84 #8: Coarse-only Debian linux@0:6.1.119-1 and whitespace-only positive PerPackage must fail closed without inventing phantom findings.
		r84CoarseOnly := &recordingOSV{vulns: map[string][]Vulnerability{
			"linux@0:6.1.119-1": {{ID: "DSA-R84-8C", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8408"}}},
		}}
		r84CoarseRes := New(r84CoarseOnly).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r84CoarseRes.OSVFailed || r84CoarseRes.KernelQuerySucceeded {
			t.Fatalf("R84 #8 coarse-only Debian linux@0:6.1.119-1 did not fail closed: osvFailed=%v kernelOK=%v", r84CoarseRes.OSVFailed, r84CoarseRes.KernelQuerySucceeded)
		}
		for _, f := range r84CoarseRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R84 #8 coarse-only Debian linux@0:6.1.119-1 invented phantom finding: %+v", f)
			}
		}
		r84BlankNameRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "   ", Version: "1.0", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-8W", Severity: models.SeverityHigh}}},
				},
			},
		}
		r84BlankNameRes := New(r84BlankNameRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r84BlankNameRes.OSVFailed || r84BlankNameRes.KernelQuerySucceeded {
			t.Fatalf("R84 #8 whitespace-only positive PerPackage did not fail closed: osvFailed=%v kernelOK=%v", r84BlankNameRes.OSVFailed, r84BlankNameRes.KernelQuerySucceeded)
		}

		// R84 #9: Clean archless -28 outcome followed by positive amd64 -28 outcome must keep kernel-reboot-required neutral.
		r84OrderRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "", Ecosystem: "Debian:12"},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-9", Severity: models.SeverityHigh}}},
					{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r84OrderRes := New(r84OrderRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r84OrderReb *models.Finding
		for i := range r84OrderRes.Findings {
			if r84OrderRes.Findings[i].RuleID == RuleKernelRebootRequired {
				r84OrderReb = &r84OrderRes.Findings[i]
			}
		}
		if r84OrderReb == nil || r84OrderReb.RemediationCmd != "" || strings.Contains(strings.ToLower(r84OrderReb.Title), "patched") {
			t.Fatalf("R84 #9 clean archless before positive amd64 produced patched reboot guidance: %+v", r84OrderReb)
		}

		// R84 #10: Canonical RHEL source outcome kernel@0:5.14.0-503.el9 must not leak RHSA into PPA kernel@0:5.14.0-503.el9 coarse fallback.
		r84SrcFacts := lane4aKernelTestFacts(nowHyb, "5.14.0-503.el9.x86_64", "", []models.PackageInfo{
			{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
			{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
		})
		r84SrcFacts.Host.Distro = "rhel"
		r84SrcFacts.Host.DistroVersion = "9.4"
		r84SrcFacts.Host.Arch = "x86_64"
		r84SrcFacts.Host.KernelVersion = "5.14.0-503.el9.x86_64"
		r84SrcLeakSnap := models.Snapshot{ID: "snap-r84-10", HostID: "r84-10-host", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r84SrcFacts}
		r84SrcLeakRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"kernel@0:5.14.0-503.el9": {{ID: "RHSA-R84-10", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8410"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
					{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R84-10", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8410"}}}},
				},
			},
		}
		r84SrcLeakRes := New(r84SrcLeakRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r84-10-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r84SrcLeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r84SrcCVEs []models.Finding
		for _, f := range r84SrcLeakRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r84SrcCVEs = append(r84SrcCVEs, f)
			}
		}
		if len(r84SrcCVEs) != 1 || r84SrcCVEs[0].Evidence["package"] != "kernel-core" {
			t.Fatalf("R84 #10 canonical source alias leaked into PPA kernel sibling: %+v", r84SrcCVEs)
		}

		// R84 #11: Sole RPM foo@0:1-1 with canonical PerPackage foo@1-1 [A] and coarse [A, B] must not silently drop B.
		r84DropRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1-1": {
					{ID: "RHSA-R84-11A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8411"}},
					{ID: "RHSA-R84-11B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8412"}},
				},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R84-11A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8411"}}}},
				},
			},
		}
		r84DropRes := New(r84DropRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-7-host", Distro: "rhel", DistroVersion: "9.4"}, r83BlankSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r84DropRes.OSVFailed {
			t.Fatalf("R84 #11 distinct coarse advisory B silently dropped with OSVFailed=false: %+v", r84DropRes.Findings)
		}

		// R84 #12: RHEL foo@0:1-1 x86_64 + PPA foo@1-1 amd64 with blank eco/arch positive must fail closed.
		r84AmbRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "ADV-R84-12", Severity: models.SeverityHigh}}},
				},
			},
		}
		r84AmbRes := New(r84AmbRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-6-host", Distro: "rhel", DistroVersion: "9.4"}, r83LeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r84AmbRes.OSVFailed {
			t.Fatalf("R84 #12 ambiguous blank-eco RHEL+PPA outcome did not fail closed: findings=%+v", r84AmbRes.Findings)
		}

		// R84 #13: Direct invalid GIT bundle in offline triage with custom Package/VersionLT must return ErrUnsupportedBundleRangeType instead of synthetic fallback.
		r84BadBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "CVE-2026-8413", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", RangeType: "GIT", Introduced: "0", Fixed: "deadbeef"}},
			}},
		}
		r84Triage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r84BadBundle})
		_, r84TriageErr := r84Triage.Evaluate(context.Background(), models.TriageRequest{
			CVEID:     "CVE-2026-8413",
			Package:   "widget",
			VersionLT: "1.0",
		}, []TriageHostInput{{
			Host:     models.Host{ID: "h-r84-13", Distro: "ubuntu", DistroVersion: "24.04"},
			Snapshot: &models.Snapshot{ID: "s-r84-13", Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}}},
		}})
		if !errors.Is(r84TriageErr, ErrUnsupportedBundleRangeType) {
			t.Fatalf("R84 #13 invalid GIT bundle triage err = %v, want ErrUnsupportedBundleRangeType", r84TriageErr)
		}

		// R85 #1 & #2: Bundle-only evaluation must require prior-ID coverage for official Debian packages and merge new critical advisories when preserving withdrawn ones.
		r85DebHost := models.Host{ID: "h-r85-deb", Hostname: "r85-deb", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
		r85DebFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": lane4aKernelTestReport(nowHyb),
			},
		}
		r85DebSnap := models.Snapshot{ID: "s-r85-deb", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r85DebFacts}
		r85BundleA := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
			}},
		}
		r85InitRes := New(r85BundleA).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r85Prev := make(map[string]models.Finding, 1)
		for _, f := range r85InitRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r85Prev[f.Fingerprint] = f
			}
		}
		r85BundleWildB := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R85-B", Severity: models.SeverityLow,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "2.0"}},
			}},
		}
		r85Res1 := New(r85BundleWildB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r85Res1, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r85Res1.OSVFailed, OSVEvaluated: r85Res1.OSVEvaluated, OSVUnavailable: r85Res1.OSVUnavailable, ReferenceNow: nowHyb,
		})
		r85KeptA := false
		for _, f := range r85Res1.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
				r85KeptA = true
			}
		}
		if !r85KeptA {
			t.Fatalf("R85 #1 replacing Debian A with unrelated wildcard B dropped A: %+v", r85Res1.Findings)
		}
		r85BundleMoveAddCrit := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
				{ID: "DSA-R85-CRIT", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-8502"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			},
		}
		r85Res2 := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r85Res2, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r85Res2.OSVFailed, OSVEvaluated: r85Res2.OSVEvaluated, OSVUnavailable: r85Res2.OSVUnavailable, ReferenceNow: nowHyb,
		})
		var r85Merged *models.Finding
		for i := range r85Res2.Findings {
			if r85Res2.Findings[i].RuleID == RuleCVEPackage {
				r85Merged = &r85Res2.Findings[i]
			}
		}
		if r85Merged == nil || r85Merged.Severity != models.SeverityCritical ||
			!slices.Contains(r85Merged.CVEIDs, "CVE-2026-8501") || !slices.Contains(r85Merged.CVEIDs, "CVE-2026-8502") ||
			r85Res2.FindingCounts.Critical != 1 {
			t.Fatalf("R85 #2 merged protected finding = %+v (counts=%+v), want critical with both CVEs", r85Merged, r85Res2.FindingCounts)
		}

		// R85 #3: Switching to empty or Ubuntu-only bundle must clear sudo reboot on carried Debian kernel CVE.
		for _, tc := range []struct {
			name   string
			bundle *OfflineBundle
		}{
			{name: "empty", bundle: &OfflineBundle{GeneratedAt: nowHyb}},
			{name: "ubuntu-only", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "USN-R85-3", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}}}}},
		} {
			r85Res3 := New(tc.bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			if r85Res3.KernelQuerySucceeded {
				t.Fatalf("R85 #3 %s bundle reported KernelQuerySucceeded=true for Debian kernel", tc.name)
			}
			CarryForwardUnverifiedFindingsWithOptions(&r85Res3, r83DebSnap.Facts, r84Prev, CarryForwardOptions{
				Host: r83DebHost, OSVFailed: r85Res3.OSVFailed, OSVEvaluated: r85Res3.OSVEvaluated, OSVUnavailable: r85Res3.OSVUnavailable,
				KernelQuerySucceeded: r85Res3.KernelQuerySucceeded, ReferenceNow: nowHyb,
			})
			var cveF, rebF *models.Finding
			for i := range r85Res3.Findings {
				if r85Res3.Findings[i].RuleID == RuleCVEPackage {
					cveF = &r85Res3.Findings[i]
				}
				if r85Res3.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &r85Res3.Findings[i]
				}
			}
			if cveF == nil || cveF.RemediationCmd == "sudo reboot" || strings.Contains(strings.ToLower(cveF.Remediation), "already installed") {
				t.Fatalf("R85 #3 %s bundle retained stale sudo reboot on carried kernel CVE: %+v", tc.name, cveF)
			}
			if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
				t.Fatalf("R85 #3 %s bundle left patched reboot finding: %+v", tc.name, rebF)
			}
		}

		// R85 #4: Detailed running -27 + coarse installed -28 sharing a CVE, AND coarse-only unqualified Debian must block sudo reboot and advisory_fixes.
		r85MixedRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"linux-image-6.1.0-28-amd64@6.1.120-1": {{ID: "OSV-R85-4B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R85-4A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}, Fixed: "6.1.120-1"}}},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r85UnqualSnap := r83DebSnap
		r85UnqualSnap.Facts.Packages = []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
			{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
		}
		r85CoarseUnqual := &recordingOSV{vulns: map[string][]Vulnerability{
			"linux-image-6.1.0-27-amd64@6.1.119-1": {{ID: "DSA-R85-4A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}, Fixed: "6.1.120-1"}},
			"linux-image-6.1.0-28-amd64@6.1.120-1": {{ID: "OSV-R85-4B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}}},
		}}
		for _, tc := range []struct {
			name string
			osv  OSVQuerier
			snap models.Snapshot
		}{
			{name: "mixed-perpkg-and-coarse", osv: r85MixedRep, snap: r83DebSnap},
			{name: "coarse-unqualified-debian", osv: r85CoarseUnqual, snap: r85UnqualSnap},
		} {
			res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, tc.snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var cveF, rebF *models.Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					cveF = &res.Findings[i]
				}
				if res.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &res.Findings[i]
				}
			}
			if cveF == nil || rebF == nil {
				t.Fatalf("R85 #4 %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
			}
			if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
				t.Fatalf("R85 #4 %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
			}
			if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
				t.Fatalf("R85 #4 %s emitted advisory_fixes despite peer affected: %+v", tc.name, cveF.Evidence)
			}
		}

		// R85 #6: Exact-key detailed [A] plus coarse [A, B] must fail closed instead of silently dropping B.
		r85ExactDropRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"widget@1.0": {
					{ID: "DSA-R85-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8561"}},
					{ID: "DSA-R85-6B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8562"}},
				},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R85-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8561"}}}},
				},
			},
		}
		r85ExactDropRes := New(r85ExactDropRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r85ExactDropRes.OSVFailed {
			t.Fatalf("R85 #6 exact-key coarse residual B silently dropped with OSVFailed=false: %+v", r85ExactDropRes.Findings)
		}

		// R85 #7: Blank-ecosystem RHEL source outcome kernel@0:5.14.0-503.el9 with PPA kernel@0:5.14.0-503.el9 installed must fail closed instead of assigning to PPA.
		r85BlankSrcRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
					{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R85-7", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8507"}}}},
				},
			},
		}
		r85BlankSrcRes := New(r85BlankSrcRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r84-10-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r84SrcLeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r85BlankSrcRes.OSVFailed {
			t.Fatalf("R85 #7 ambiguous blank-eco source outcome did not fail closed: findings=%+v", r85BlankSrcRes.Findings)
		}
		for _, f := range r85BlankSrcRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R85 #7 ambiguous blank-eco source outcome attributed to package: %+v", f)
			}
		}

		// R85 #9: Invalid GIT bundle passed through TriageOptions.OSV must return ErrUnsupportedBundleRangeType instead of synthetic fallback.
		for _, tc := range []struct {
			name        string
			airgap      bool
			offlineOnly bool
		}{
			{name: "airgap-via-osv", airgap: true, offlineOnly: false},
			{name: "airgap-via-osv-offline-only", airgap: true, offlineOnly: true},
			{name: "hybrid-via-osv", airgap: false, offlineOnly: false},
		} {
			osvC := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
			osvC.SetOfflineBundle(r84BadBundle, tc.airgap)
			tr := NewTriageEngine(TriageOptions{OSV: osvC, OfflineOnly: tc.offlineOnly})
			_, trErr := tr.Evaluate(context.Background(), models.TriageRequest{
				CVEID: "CVE-2026-8413", Package: "widget", VersionLT: "1.0",
			}, []TriageHostInput{{
				Host:     models.Host{ID: "h-r85-9", Distro: "ubuntu", DistroVersion: "24.04"},
				Snapshot: &models.Snapshot{ID: "s-r85-9", Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}}},
			}})
			if !errors.Is(trErr, ErrUnsupportedBundleRangeType) {
				t.Fatalf("R85 #9 %s err = %v, want ErrUnsupportedBundleRangeType", tc.name, trErr)
			}
		}

		// R86 #1: Upgrading widget 1.0 -> 1.1 while withdrawing high A and introducing critical B must preserve both historical 1.0 A and current 1.1 critical B.
		r86UpFacts := r85DebFacts
		r86UpFacts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		r86UpSnap := models.Snapshot{ID: "s-r86-up", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r86UpFacts}
		r86UpRes := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86UpSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r86UpRes, r86UpFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r86UpRes.OSVFailed, OSVEvaluated: r86UpRes.OSVEvaluated, OSVUnavailable: r86UpRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r86FoundV10High, r86FoundV11Crit bool
		for _, f := range r86UpRes.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			if f.Evidence["version"] == "1.0" && f.Severity == models.SeverityHigh && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
				r86FoundV10High = true
			}
			if f.Evidence["version"] == "1.1" && f.Severity == models.SeverityCritical && slices.Contains(f.CVEIDs, "CVE-2026-8502") {
				r86FoundV11Crit = true
			}
		}
		if !r86FoundV10High || !r86FoundV11Crit || r86UpRes.FindingCounts.Critical != 1 {
			t.Fatalf("R86 #1 upgrade 1.0->1.1 v10=%v v11=%v counts=%+v findings=%+v", r86FoundV10High, r86FoundV11Crit, r86UpRes.FindingCounts, r86UpRes.Findings)
		}

		// R86 #2 (unfixable command clear): Withdrawing A while adding unfixable B clears obsolete upgrade command.
		r86UnfixBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
				{ID: "DSA-R86-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8602"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}}},
			},
		}
		r86UnfixRes := New(r86UnfixBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r86UnfixRes, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r86UnfixRes.OSVFailed, OSVEvaluated: r86UnfixRes.OSVEvaluated, OSVUnavailable: r86UnfixRes.OSVUnavailable, ReferenceNow: nowHyb,
		})
		var r86UnfixF *models.Finding
		for i := range r86UnfixRes.Findings {
			if r86UnfixRes.Findings[i].RuleID == RuleCVEPackage {
				r86UnfixF = &r86UnfixRes.Findings[i]
			}
		}
		if r86UnfixF == nil || r86UnfixF.Evidence["fix_available"] != false || r86UnfixF.Evidence["fixed_version"] != nil || r86UnfixF.RemediationCmd == "sudo reboot" {
			t.Fatalf("R86 #2 unfixable merged finding kept stale aggregate fix proof: %+v", r86UnfixF)
		}
		if fixes, _, valid := extractPackageFixRequirements(r86UnfixF.Evidence); !valid || len(fixes) == 0 {
			t.Fatalf("R86 #2 mixed fixed+unfixed merge should preserve per-advisory fix for fixed A: %+v", r86UnfixF.Evidence)
		} else {
			for _, fx := range fixes {
				if strings.EqualFold(fx.AdvisoryID, "DSA-R86-UNFIX") || strings.EqualFold(fx.AdvisoryID, "CVE-2026-8602") {
					t.Fatalf("R86 #2 mixed merge invented fix requirement for unfixable B: %+v", fixes)
				}
			}
		}

		// R86 #3: Parsed bundle must preserve reverse aliases even when alias is another advisory's primary ID.
		r86RevBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"CVE-2026-8603","severity":"HIGH","affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"}]},{"id":"DSA-R86-3B","severity":"HIGH","aliases":["CVE-2026-8603"],"affected_packages":[{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r86 #3: %v", err)
		}
		r86RevRes := New(r86RevBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r86RevCVE, r86RevReb *models.Finding
		for i := range r86RevRes.Findings {
			if r86RevRes.Findings[i].RuleID == RuleCVEPackage && r86RevRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				r86RevCVE = &r86RevRes.Findings[i]
			}
			if r86RevRes.Findings[i].RuleID == RuleKernelRebootRequired {
				r86RevReb = &r86RevRes.Findings[i]
			}
		}
		if r86RevCVE == nil || r86RevReb == nil || r86RevCVE.RemediationCmd == "sudo reboot" || r86RevReb.RemediationCmd == "sudo reboot" {
			t.Fatalf("R86 #3 reverse alias primary-ID collision allowed sudo reboot: cve=%+v reb=%+v", r86RevCVE, r86RevReb)
		}
		if _, hasFixes := r86RevCVE.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("R86 #3 reverse alias primary-ID collision emitted advisory_fixes: %+v", r86RevCVE.Evidence)
		}
		r86RevPatchBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"CVE-2026-8501","severity":"HIGH","affected_packages":[{"name":"otherpkg","ecosystem":"Ubuntu:24.04","introduced":"0","fixed":"2.0"}]},{"id":"DSA-R85-A","severity":"HIGH","aliases":["CVE-2026-8501"],"affected_packages":[{"name":"widget","ecosystem":"Debian:12","introduced":"0","fixed":"1.0"}]}]}`))
		if err != nil {
			t.Fatalf("ParseOfflineBundle r86 #3 patch: %v", err)
		}
		r86RevPatchRes := New(r86RevPatchBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r86RevPatchRes, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r86RevPatchRes.OSVFailed, OSVEvaluated: r86RevPatchRes.OSVEvaluated, OSVUnavailable: r86RevPatchRes.OSVUnavailable, ReferenceNow: nowHyb,
		})
		for _, f := range r86RevPatchRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R86 #3 patched package stayed carried due to dropped reverse alias: %+v", f)
			}
		}

		// R86 #4: Blank and unqualified Debian running outcomes must stay running=true and block patched reboot when fix 6.1.130-1 > installed 6.1.120-1.
		for _, outEco := range []string{"", "Debian"} {
			r86EcoRep := &r73StubBatchReporter{
				out: map[string][]Vulnerability{},
				report: OSVBatchReport{
					OSVEvaluated: true,
					PerPackage: []OSVPackageAdvisoryOutcome{
						{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: outEco, Vulns: []Vulnerability{{ID: "DSA-R86-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8604"}, Fixed: "6.1.130-1"}}},
						{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
						{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
						{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
					},
				},
			}
			r86EcoRes := New(r86EcoRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r85UnqualSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			var cveF, rebF *models.Finding
			for i := range r86EcoRes.Findings {
				if r86EcoRes.Findings[i].RuleID == RuleCVEPackage {
					cveF = &r86EcoRes.Findings[i]
				}
				if r86EcoRes.Findings[i].RuleID == RuleKernelRebootRequired {
					rebF = &r86EcoRes.Findings[i]
				}
			}
			if cveF == nil || cveF.Evidence["running"] != true {
				t.Fatalf("R86 #4 eco=%q marked running kernel CVE running=%v, want true", outEco, cveF)
			}
			if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
				t.Fatalf("R86 #4 eco=%q emitted patched reboot despite 6.1.130-1 fix required: %+v", outEco, rebF)
			}
		}

		// R86 #5: Unscoped bundle covering only running -27 must not emit sudo reboot on raw AnalysisResult despite uncovered -28.
		r86Only27Bundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R86-ONLY27", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8605"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}},
			}},
		}
		r86Only27Res := New(r86Only27Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r86Only27Res.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R86 #5 unscoped -27-only bundle emitted sudo reboot despite uncovered -28: %+v", f)
			}
		}

		// R86 #6: Direct invalid GIT bundle + empty successful live OSV in hybrid mode must return Incomplete=true, OSVFailed=true, and preserve prior Debian finding.
		r86HybBadClient := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
		r86HybBadClient.SetOfflineBundle(r84BadBundle, false)
		_, r86HybRep, r86HybErr := r86HybBadClient.QueryBatchReport(context.Background(), r85DebFacts.Packages)
		if !errors.Is(r86HybErr, ErrUnsupportedBundleRangeType) || !r86HybRep.Incomplete() {
			t.Fatalf("R86 #6 hybrid invalid GIT bundle = (err=%v incomplete=%v), want ErrUnsupportedBundleRangeType + incomplete", r86HybErr, r86HybRep.Incomplete())
		}
		r86HybRes := New(r86HybBadClient).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r86HybRes.OSVFailed {
			t.Fatalf("R86 #6 hybrid invalid GIT bundle OSVFailed=false, want true")
		}
		CarryForwardUnverifiedFindingsWithOptions(&r86HybRes, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r86HybRes.OSVFailed, OSVEvaluated: r86HybRes.OSVEvaluated, OSVUnavailable: r86HybRes.OSVUnavailable, ReferenceNow: nowHyb,
		})
		r86HybKept := false
		for _, f := range r86HybRes.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
				r86HybKept = true
			}
		}
		if !r86HybKept {
			t.Fatalf("R86 #6 hybrid invalid GIT bundle dropped prior Debian finding: %+v", r86HybRes.Findings)
		}

		// R86 #7: Colliding Debian/Ubuntu widget@1.0 with clean detailed outcomes + critical coarse-only advisory must fail closed.
		r86CollSnap := r85DebSnap
		r86CollSnap.Facts.Packages = []models.PackageInfo{
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		}
		r86CollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"widget@1.0": {{ID: "CVE-2026-8607", Severity: models.SeverityCritical}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				},
			},
		}
		r86CollRes := New(r86CollRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r86CollRes.OSVFailed {
			t.Fatalf("R86 #7 colliding clean PerPackage + critical coarse advisory did not fail closed")
		}

		// R86 #8: Matching x86_64 architectures on RHEL source + PPA sibling with blank-eco outcome and duplicate coarse positive must fail closed without attributing to PPA.
		r86SameArchFacts := lane4aKernelTestFacts(nowHyb, "5.14.0-503.el9.x86_64", "", []models.PackageInfo{
			{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
			{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
		})
		r86SameArchFacts.Host.Distro = "rhel"
		r86SameArchFacts.Host.DistroVersion = "9.4"
		r86SameArchFacts.Host.Arch = "x86_64"
		r86SameArchFacts.Host.KernelVersion = "5.14.0-503.el9.x86_64"
		r86SameArchSnap := models.Snapshot{ID: "snap-r86-8", HostID: "r86-8-host", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r86SameArchFacts}
		r86SameArchRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"kernel@0:5.14.0-503.el9": {{ID: "RHSA-R86-8", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8608"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
					{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R86-8", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8608"}}}},
				},
			},
		}
		r86SameArchRes := New(r86SameArchRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r86-8-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r86SameArchSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r86SameArchRes.OSVFailed {
			t.Fatalf("R86 #8 matching-arch blank-eco RHEL source + PPA did not fail closed")
		}
		for _, f := range r86SameArchRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R86 #8 matching-arch ambiguous/duplicate coarse outcome attributed finding: %+v", f)
			}
		}

		// R86 #9: CarriedCollectors["packages"]=true must preserve prior high A verbatim without merging untrusted critical B.
		r86CarriedColRes := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r86CarriedColRes, r85DebFacts, r85Prev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r86CarriedColRes.OSVFailed, OSVEvaluated: r86CarriedColRes.OSVEvaluated, OSVUnavailable: r86CarriedColRes.OSVUnavailable,
			CarriedCollectors: map[string]bool{"packages": true}, ReferenceNow: nowHyb,
		})
		var r86CarriedColF *models.Finding
		for i := range r86CarriedColRes.Findings {
			if r86CarriedColRes.Findings[i].RuleID == RuleCVEPackage {
				r86CarriedColF = &r86CarriedColRes.Findings[i]
			}
		}
		if r86CarriedColF == nil || r86CarriedColF.Severity != models.SeverityHigh || slices.Contains(r86CarriedColF.CVEIDs, "CVE-2026-8502") {
			t.Fatalf("R86 #9 CarriedCollectors[packages]=true merged untrusted critical B into prior high A: %+v", r86CarriedColF)
		}

		// R87 #2: Colliding Debian/Ubuntu linux@6.1.119-1 clean outcomes + residual coarse positive + unrelated incomplete package must set KernelQuerySucceeded=false and keep prior running kernel CVE.
		r87SrcCollFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		})
		r87SrcCollSnap := models.Snapshot{ID: "snap-r87-2", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r87SrcCollFacts}
		r87SrcCollRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"linux@6.1.119-1": {{ID: "CVE-2026-8702", Severity: models.SeverityCritical}},
			},
			report: OSVBatchReport{
				OSVEvaluated:        true,
				PackageKeyCollision: true,
				IncompleteKeys:      map[string]bool{"debian:12\x00zlib\x001.2": true},
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				},
			},
		}
		r87SrcCollRes := New(r87SrcCollRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r87SrcCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r87SrcCollRes.KernelQuerySucceeded {
			t.Fatalf("R87 #2 colliding source residual coarse positive left KernelQuerySucceeded=true")
		}
		CarryForwardUnverifiedFindingsWithOptions(&r87SrcCollRes, r87SrcCollFacts, r84Prev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r87SrcCollRes.OSVFailed, OSVEvaluated: r87SrcCollRes.OSVEvaluated, OSVUnavailable: r87SrcCollRes.OSVUnavailable,
			KernelQuerySucceeded: r87SrcCollRes.KernelQuerySucceeded, ReferenceNow: nowHyb,
		})
		r87KeptRun := false
		for _, f := range r87SrcCollRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				r87KeptRun = true
			}
		}
		if !r87KeptRun {
			t.Fatalf("R87 #2 dropped prior running kernel CVE: %+v", r87SrcCollRes.Findings)
		}

		// R87 #3: Running -27 fixed by 6.1.120-1 with independent installed -28 advisory introduced at 6.1.120-1 fixed at 6.1.121-1 must not emit sudo reboot.
		r87IndepBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "DSA-R87-3A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8731"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
				{ID: "DSA-R87-3B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8732"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", Introduced: "6.1.120-1", Fixed: "6.1.121-1"}}},
			},
		}
		r87IndepRes := New(r87IndepBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r87IndepRes.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R87 #3 emitted sudo reboot despite independent advisory on installed -28: %+v", f)
			}
		}

		// R87 #4: Unscoped clean bundle covering only installed -28 must keep KernelQuerySucceeded=false and neutral kernel-reboot-required.
		r87Only28Bundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R87-ONLY28", Severity: models.SeverityLow,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}},
			}},
		}
		r87Only28Res := New(r87Only28Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r87Only28Res.KernelQuerySucceeded {
			t.Fatalf("R87 #4 unscoped -28-only bundle reported KernelQuerySucceeded=true")
		}
		var r87Only28Reb *models.Finding
		for i := range r87Only28Res.Findings {
			if r87Only28Res.Findings[i].RuleID == RuleKernelRebootRequired {
				r87Only28Reb = &r87Only28Res.Findings[i]
			}
		}
		if r87Only28Reb == nil || r87Only28Reb.RemediationCmd != "" || strings.Contains(strings.ToLower(r87Only28Reb.Title), "patched") {
			t.Fatalf("R87 #4 unscoped -28-only bundle produced patched reboot guidance: %+v", r87Only28Reb)
		}

		// R87 #5: Qualified Debian:12 inventory must match unqualified "Debian" binary and source outcomes.
		r87UnqualBinRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Vulns: []Vulnerability{{ID: "DSA-R87-5BIN", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8751"}}}},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Vulns: []Vulnerability{{ID: "DSA-R87-5SRC", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8752"}}}},
				},
			},
		}
		r87UnqualRes := New(r87UnqualBinRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r87UnqualCVE *models.Finding
		for i := range r87UnqualRes.Findings {
			if r87UnqualRes.Findings[i].RuleID == RuleCVEPackage {
				r87UnqualCVE = &r87UnqualRes.Findings[i]
			}
		}
		if r87UnqualCVE == nil || !slices.Contains(r87UnqualCVE.CVEIDs, "CVE-2026-8751") || !slices.Contains(r87UnqualCVE.CVEIDs, "CVE-2026-8752") {
			t.Fatalf("R87 #5 qualified Debian:12 missed unqualified Debian binary/source outcomes: %+v", r87UnqualRes.Findings)
		}

		// R87 #6: Rejected Ubuntu-only detailed source positive must not reappear on Debian via duplicate coarse entry.
		r87RejSrcRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"linux@6.1.119-1": {{ID: "USN-R87-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8761"}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-R87-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8761"}}}},
				},
			},
		}
		r87RejSrcRes := New(r87RejSrcRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r87RejSrcRes.OSVFailed {
			t.Fatalf("R87 #6 rejected Ubuntu source positive did not fail closed")
		}
		for _, f := range r87RejSrcRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R87 #6 rejected Ubuntu source positive leaked onto Debian via coarse fallback: %+v", f)
			}
		}

		// R87 #7: Coarse-only OSVBatchReporter omitting PackageKeyCollision on colliding Debian/Ubuntu widget@1.0 must fail closed without guessing.
		r87CoarseNoFlagRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"widget@1.0": {{ID: "CVE-2026-8771", Severity: models.SeverityHigh}},
			},
			report: OSVBatchReport{OSVEvaluated: true, PackageKeyCollision: false},
		}
		r87CoarseNoFlagRes := New(r87CoarseNoFlagRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r87CoarseNoFlagRes.OSVFailed {
			t.Fatalf("R87 #7 coarse-only reporter omitting PackageKeyCollision did not fail closed")
		}
		for _, f := range r87CoarseNoFlagRes.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R87 #7 coarse-only colliding key guessed an ecosystem: %+v", f)
			}
		}

		// R87 #8: QueryBatch and RefreshBatch with invalid direct GIT bundle + empty live OSV must return ErrUnsupportedBundleRangeType.
		if _, err := r86HybBadClient.QueryBatch(context.Background(), r85DebFacts.Packages); !errors.Is(err, ErrUnsupportedBundleRangeType) {
			t.Fatalf("R87 #8 QueryBatch err = %v, want ErrUnsupportedBundleRangeType", err)
		}
		if _, err := r86HybBadClient.RefreshBatch(context.Background(), r85DebFacts.Packages); !errors.Is(err, ErrUnsupportedBundleRangeType) {
			t.Fatalf("R87 #8 RefreshBatch err = %v, want ErrUnsupportedBundleRangeType", err)
		}

		// R87 #10: Retained unfixable A merged with fixable B must update remediation consistently with fix_available=true/fixed_version=2.0.
		r87UnfixInitBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "DSA-R87-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8710"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}},
			}},
		}
		r87UnfixRes1 := New(r87UnfixInitBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r87UnfixPrev := make(map[string]models.Finding, 1)
		for _, f := range r87UnfixRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r87UnfixPrev[f.Fingerprint] = f
			}
		}
		r87FixBundle2 := &OfflineBundle{
			GeneratedAt: nowHyb.Add(time.Minute),
			Advisories: []models.TriageAdvisory{
				{ID: "DSA-R87-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8710"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0"}}},
				{ID: "DSA-R87-FIXB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8711"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			},
		}
		r87FixRes2 := New(r87FixBundle2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r87FixRes2, r85DebFacts, r87UnfixPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r87FixRes2.OSVFailed, OSVEvaluated: r87FixRes2.OSVEvaluated, OSVUnavailable: r87FixRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r87MergedFix *models.Finding
		for i := range r87FixRes2.Findings {
			if r87FixRes2.Findings[i].RuleID == RuleCVEPackage {
				r87MergedFix = &r87FixRes2.Findings[i]
			}
		}
		if r87MergedFix == nil || r87MergedFix.Evidence["fix_available"] != false || r87MergedFix.Evidence["fixed_version"] != nil ||
			!strings.Contains(strings.ToLower(r87MergedFix.Remediation), "available fixes") || r87MergedFix.RemediationCmd == "" {
			t.Fatalf("R87 #10 / R94 #6 retained unfixable A + fixable B remediation/proof = %+v", r87MergedFix)
		}

		// R88 #1: Historical suppression on RHEL Widget@1-1 must not transfer to lowercase widget@2-1 across bundle replacement upgrade.
		r88RhelHost := models.Host{ID: "h-r88-1", OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"}
		makeR88RhelFacts := func(ts time.Time, name, ver string) models.SnapshotFacts {
			return models.SnapshotFacts{
				Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
				Packages: []models.PackageInfo{{Name: name, Version: ver, Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
		}
		r88B1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R88-1A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
				{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
			},
		}}}
		r88B2 := &OfflineBundle{GeneratedAt: nowHyb.Add(2 * time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R88-1B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
			},
		}}}
		r88F1 := makeR88RhelFacts(nowHyb, "Widget", "1-1")
		r88Res1 := New(r88B1).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-1", HostID: r88RhelHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var r88Upper models.Finding
		for _, f := range r88Res1.Findings {
			if f.RuleID == RuleCVEPackage {
				r88Upper = f
			}
		}
		r88Upper.Status = models.FindingStatusSuppressed
		r88Upper.Suppression = &models.Suppression{Fingerprint: r88Upper.Fingerprint}
		r88SupHist := map[string]models.Finding{r88Upper.Fingerprint: r88Upper}
		r88F2 := makeR88RhelFacts(nowHyb.Add(time.Minute), "widget", "1-1")
		r88Res2 := New(r88B1).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-2", HostID: r88RhelHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88F2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88Res2, r88F2, nil, CarryForwardOptions{
			Host: r88RhelHost, OSVFailed: r88Res2.OSVFailed, OSVEvaluated: r88Res2.OSVEvaluated, OSVUnavailable: r88Res2.OSVUnavailable,
			SuppressedHistory: r88SupHist, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r88Prev2 := make(map[string]models.Finding, 1)
		for _, f := range r88Res2.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Fingerprint == r88Upper.Fingerprint {
					t.Fatalf("R88 #1 step2 lowercase inherited uppercase fingerprint: %+v", f)
				}
				r88Prev2[f.Fingerprint] = f
			}
		}
		r88F3 := makeR88RhelFacts(nowHyb.Add(2*time.Minute), "widget", "2-1")
		r88Res3 := New(r88B2).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-3", HostID: r88RhelHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r88F3}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88Res3, r88F3, r88Prev2, CarryForwardOptions{
			Host: r88RhelHost, OSVFailed: r88Res3.OSVFailed, OSVEvaluated: r88Res3.OSVEvaluated, OSVUnavailable: r88Res3.OSVUnavailable,
			SuppressedHistory: r88SupHist, PreviousPackages: r88F2.Packages, ReferenceNow: nowHyb.Add(2 * time.Minute),
		})
		foundR88V2 := false
		for _, f := range r88Res3.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Fingerprint == r88Upper.Fingerprint {
					t.Fatalf("R88 #1 step3 lowercase widget@2-1 inherited suppressed Widget@1-1 fingerprint: %+v", f)
				}
				if f.Evidence["version"] == "2-1" {
					foundR88V2 = true
				}
			}
		}
		if !foundR88V2 {
			t.Fatalf("R88 #1 step3 missing widget@2-1 finding: %+v", r88Res3.Findings)
		}

		// R88 #2: Rebooting Debian -27 -> -28 below required fix 6.1.130-1, removing -27, and replacing bundle with unrelated widget advisory must preserve prior kernel CVE.
		r88KernFacts1 := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		})
		r88KernBundle1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R88-KERN", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
		}}}
		r88KernRes1 := New(r88KernBundle1).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k1", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88KernFacts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r88KernPrev := make(map[string]models.Finding, 1)
		for _, f := range r88KernRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r88KernPrev[f.Fingerprint] = f
			}
		}
		if len(r88KernPrev) != 1 {
			t.Fatalf("R88 #2 scan1 expected 1 kernel CVE, got %d", len(r88KernPrev))
		}
		r88KernFacts2 := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		})
		r88WidgetOnlyBundle := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "DSA-R88-WID", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r88KernRes2 := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k2", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88KernFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88KernRes2, r88KernFacts2, r88KernPrev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r88KernRes2.OSVFailed, OSVEvaluated: r88KernRes2.OSVEvaluated, OSVUnavailable: r88KernRes2.OSVUnavailable,
			KernelQuerySucceeded: r88KernRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r88Preserved := false
		for _, f := range r88KernRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				r88Preserved = true
			}
		}
		if !r88Preserved {
			t.Fatalf("R88 #2 prior kernel CVE falsely resolved after reboot below fix with unrelated bundle")
		}
		// Control: keeping original bundle and booting patched 6.1.130-1 cleanly resolves.
		r88KernFactsPatched := lane4aKernelTestFacts(nowHyb.Add(2*time.Minute), "6.1.0-29-amd64", "6.1.130-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-29-amd64", "6.1.130-1"),
		})
		r88KernResPatched := New(r88KernBundle1).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k3", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r88KernFactsPatched}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88KernResPatched, r88KernFactsPatched, r88KernPrev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r88KernResPatched.OSVFailed, OSVEvaluated: r88KernResPatched.OSVEvaluated, OSVUnavailable: r88KernResPatched.OSVUnavailable,
			KernelQuerySucceeded: r88KernResPatched.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(2 * time.Minute),
		})
		for _, f := range r88KernResPatched.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R88 #2 control: patched 6.1.130-1 with original bundle should resolve, got %+v", f)
			}
		}

		// R88 #3: Omitted PackageKeyCollision + unrelated incomplete key must not let colliding coarse kernel source resolve prior CVE.
		r88CollKernFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		})
		r88CollKernSnap := models.Snapshot{ID: "s-r88-3", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88CollKernFacts}
		r88R3Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"linux@6.1.119-1": {{ID: "CVE-2026-8803", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				IncompleteKeys: map[string]bool{"debian:12\x00zlib\x001.2": true},
			},
		}
		r88R3Res := New(r88R3Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88R3Res.OSVFailed || r88R3Res.KernelQuerySucceeded {
			t.Fatalf("R88 #3 colliding coarse kernel with unrelated incomplete key = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R3Res.OSVFailed, r88R3Res.KernelQuerySucceeded)
		}

		// R88 #4: Missing PackageKeyCollision flag with PerPackage omitting Debian linux source outcome must fail closed.
		r88R4Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
					{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r88R4Res := New(r88R4Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88R4Res.OSVFailed || r88R4Res.KernelQuerySucceeded {
			t.Fatalf("R88 #4 missing collision flag omitted Debian source = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R4Res.OSVFailed, r88R4Res.KernelQuerySucceeded)
		}

		// R88 #5: Unqualified "debian\x00linux\x006.1.119-1" incomplete key must mark KernelQuerySucceeded=false; complete collision report with unqualified "Debian" must succeed.
		r88R5IncRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated:   true,
				IncompleteKeys: map[string]bool{"debian\x00linux\x006.1.119-1": true},
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r88R5IncRes := New(r88R5IncRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88R5IncRes.OSVFailed || r88R5IncRes.KernelQuerySucceeded {
			t.Fatalf("R88 #5 unqualified incomplete key = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R5IncRes.OSVFailed, r88R5IncRes.KernelQuerySucceeded)
		}
		r88R5CompRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
					{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r88R5CompRes := New(r88R5CompRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r88R5CompRes.OSVFailed || !r88R5CompRes.KernelQuerySucceeded {
			t.Fatalf("R88 #5 complete unqualified Debian collision report = (OSVFailed=%v KernelQuerySucceeded=%v), want (false, true)", r88R5CompRes.OSVFailed, r88R5CompRes.KernelQuerySucceeded)
		}

		// R88 #6: Rejected Fedora 0:-prefixed RPM positive must not reappear on Red Hat 9 via epochless coarse fallback (package or kernel source alias).
		r88RpmKernHost := models.Host{ID: "h-r88-6", OS: "linux", Distro: "rhel", DistroVersion: "9", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}
		r88RpmFacts := models.SnapshotFacts{
			Host: models.HostMetadata{
				OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64",
				Kernel: "5.14.0-503.el9.x86_64", KernelBuild: "5.14.0-503.el9",
				KernelObservation: &models.Observation{State: models.ObservationStatePresent, ObservedAt: &nowHyb},
			},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, Capabilities: []string{models.CapabilityKernelPosture}},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb},
			},
		}
		r88R6Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"widget@1-1":            {{ID: "FEDORA-R88-6W", Severity: models.SeverityHigh}},
				"kernel@5.14.0-503.el9": {{ID: "FEDORA-R88-6K", Severity: models.SeverityHigh}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R88-6W", Severity: models.SeverityHigh}}},
					{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R88-6K", Severity: models.SeverityHigh}}},
				},
			},
		}
		r88R6Res := New(r88R6Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r88-6", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88RpmFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88R6Res.OSVFailed {
			t.Fatalf("R88 #6 rejected Fedora RPM outcomes did not fail closed")
		}
		for _, f := range r88R6Res.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R88 #6 rejected Fedora 0:-epoch advisory leaked onto Red Hat 9 via coarse fallback: %+v", f)
			}
		}

		// R88 #7: Rejected Ubuntu advisory USN-8897 (alias CVE-2026-8897) must block coarse duplicate keyed by CVE-2026-8897 (alias USN-8897).
		r88R7Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"widget@1.0": {{ID: "CVE-2026-8897", Aliases: []string{"USN-8897"}, Severity: models.SeverityHigh}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-8897", Aliases: []string{"CVE-2026-8897"}, Severity: models.SeverityHigh}}},
				},
			},
		}
		r88R7Res := New(r88R7Rep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88R7Res.OSVFailed {
			t.Fatalf("R88 #7 rejected Ubuntu alias outcome did not fail closed")
		}
		for _, f := range r88R7Res.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R88 #7 rejected alias advisory leaked onto Debian via coarse fallback: %+v", f)
			}
		}

		// R88 #8: Raw kernel CVE must not emit sudo reboot when installed latest binary/source is incomplete or running source is uncovered by unscoped bundle.
		r88R8Facts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		})
		r88R8Snap := models.Snapshot{ID: "s-r88-8", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88R8Facts}
		for _, incKey := range []string{"debian:12\x00linux-image-6.1.0-28-amd64\x006.1.120-1", "debian:12\x00linux\x006.1.120-1"} {
			r88R8Rep := &r73StubBatchReporter{
				out: map[string][]Vulnerability{},
				report: OSVBatchReport{
					OSVEvaluated:   true,
					IncompleteKeys: map[string]bool{incKey: true},
					PerPackage: []OSVPackageAdvisoryOutcome{
						{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R88-8", Severity: models.SeverityHigh, Fixed: "6.1.120-1"}}},
					},
				},
			}
			r88R8Res := New(r88R8Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88R8Snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			for _, f := range r88R8Res.Findings {
				if f.RuleID == RuleCVEPackage && f.RemediationCmd == "sudo reboot" {
					t.Fatalf("R88 #8 incomplete latest key %q still emitted sudo reboot: %+v", incKey, f)
				}
			}
		}
		r88SignedFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"},
			{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"},
		})
		r88UnscopedSrcBundle := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{
				{ID: "ADV-R88-8A", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}}},
				{ID: "ADV-R88-8B", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.119-1"}}},
			},
		}
		r88R8SignedRes := New(r88UnscopedSrcBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-8s", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88SignedFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r88R8SignedRes.KernelQuerySucceeded {
			t.Fatalf("R88 #8 unscoped bundle omitting linux-signed-amd64 set KernelQuerySucceeded=true")
		}
		for _, f := range r88R8SignedRes.Findings {
			if f.RuleID == RuleCVEPackage && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R88 #8 unscoped bundle omitting linux-signed-amd64 still emitted sudo reboot: %+v", f)
			}
		}

		// R88 #9: Protected toxic-service carry-forward must keep CVEIDs, evidence cve_ids, description, version, and PID consistent (both upgrade and same-version).
		r88CompleteTrue := true
		makeR88ToxicFacts := func(ts time.Time, ver string, pid int) models.SnapshotFacts {
			return models.SnapshotFacts{
				Host:      models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				Packages:  []models.PackageInfo{{Name: "nginx", Version: ver, Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Ports:     []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: pid, Public: true}},
				Processes: []models.ProcessInfo{{PID: pid, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
				Firewall:  models.FirewallPosture{Active: false},
				CollectorReports: map[string]models.CollectorReport{
					"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
					"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &r88CompleteTrue},
					"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
					"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
		}
		r88ToxB1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R88-9A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8891"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r88ToxB2 := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "DSA-R88-9B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8892"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r88ToxF1 := makeR88ToxicFacts(nowHyb, "1.0", 100)
		r88ToxRes1 := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88ToxF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r88ToxPrev := make(map[string]models.Finding)
		for _, f := range r88ToxRes1.Findings {
			if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
				r88ToxPrev[f.Fingerprint] = f
			}
		}
		// 9a: Same-version merge updates evidence cve_ids, description, and authoritative PID 200.
		r88ToxSameF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
		r88ToxSameRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9s", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88ToxSameF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88ToxSameRes, r88ToxSameF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r88ToxSameRes.OSVFailed, OSVEvaluated: r88ToxSameRes.OSVEvaluated, OSVUnavailable: r88ToxSameRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r88SameTox *models.Finding
		for i := range r88ToxSameRes.Findings {
			if r88ToxSameRes.Findings[i].RuleID == RuleToxicPublicService {
				r88SameTox = &r88ToxSameRes.Findings[i]
			}
		}
		if r88SameTox == nil || len(r88SameTox.CVEIDs) != 2 || r88SameTox.Evidence["pid"] != 200 ||
			!strings.Contains(r88SameTox.Description, "CVE-2026-8891") || !strings.Contains(r88SameTox.Description, "CVE-2026-8892") {
			t.Fatalf("R88 #9a same-version toxic merge inconsistent: %+v", r88SameTox)
		}
		if evCVEs, ok := r88SameTox.Evidence["cve_ids"].([]string); !ok || len(evCVEs) != 2 {
			t.Fatalf("R88 #9a evidence cve_ids = %#v, want 2 merged CVEs", r88SameTox.Evidence["cve_ids"])
		}
		// 9b: Upgraded 1.0 -> 1.1 with PID 200 preserves distinct version provenance without contradictory evidence.
		r88ToxUpgF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.1", 200)
		r88ToxUpgRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9u", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88ToxUpgF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r88ToxUpgRes, r88ToxUpgF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r88ToxUpgRes.OSVFailed, OSVEvaluated: r88ToxUpgRes.OSVEvaluated, OSVUnavailable: r88ToxUpgRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var sawTox10, sawTox11 bool
		for _, f := range r88ToxUpgRes.Findings {
			if f.RuleID != RuleToxicPublicService {
				continue
			}
			switch f.Evidence["version"] {
			case "1.0":
				sawTox10 = true
				if len(f.CVEIDs) != 1 || f.CVEIDs[0] != "CVE-2026-8891" {
					t.Fatalf("R88 #9b carried 1.0 toxic finding mixed CVEs: %+v", f)
				}
			case "1.1":
				sawTox11 = true
				if len(f.CVEIDs) != 1 || f.CVEIDs[0] != "CVE-2026-8892" || f.Evidence["pid"] != 200 {
					t.Fatalf("R88 #9b upgraded 1.1 toxic finding = %+v, want CVE-2026-8892 + pid 200", f)
				}
			}
		}
		if !sawTox10 || !sawTox11 {
			t.Fatalf("R88 #9b expected distinct 1.0 and 1.1 toxic findings, saw10=%v saw11=%v findings=%+v", sawTox10, sawTox11, r88ToxUpgRes.Findings)
		}

		// R88 #10: Scoped npm package @scope/widget@1.2.3 coarse positive must be accepted, while blank-name @1.2.3 stays rejected.
		r88NpmFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "@scope/widget", Version: "1.2.3", Ecosystem: "npm", Manager: "npm"}},
		}
		r88NpmRep := &r73StubBatchReporter{
			out:    map[string][]Vulnerability{"@scope/widget@1.2.3": {{ID: "GHSA-R88-10", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{OSVEvaluated: true},
		}
		r88NpmRes := New(r88NpmRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-10", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88NpmFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r88NpmFound := false
		for _, f := range r88NpmRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "@scope/widget" {
				r88NpmFound = true
			}
		}
		if r88NpmRes.OSVFailed || !r88NpmFound {
			t.Fatalf("R88 #10 scoped npm coarse positive failed: OSVFailed=%v found=%v findings=%+v", r88NpmRes.OSVFailed, r88NpmFound, r88NpmRes.Findings)
		}

		// R88 #11: Typed-nil *OfflineBundle passed to New() or QueryBatchOSVReport must not panic and must report OSVUnavailable=true.
		var r88TypedNilBundle *OfflineBundle
		if r88TypedNilBundle.CanEvaluateQueries() {
			t.Fatalf("R88 #11 typed-nil OfflineBundle CanEvaluateQueries=true, want false")
		}
		if _, rep, err := r88TypedNilBundle.QueryBatchOSVReport(context.Background(), r85DebFacts.Packages); err != nil || rep.BundleEvaluated {
			t.Fatalf("R88 #11 nil QueryBatchOSVReport = (rep=%+v, err=%v), want empty/nil", rep, err)
		}
		r88NilBundleRes := New(r88TypedNilBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if !r88NilBundleRes.OSVUnavailable || r88NilBundleRes.OSVEvaluated || r88NilBundleRes.OSVFailed {
			t.Fatalf("R88 #11 typed-nil OfflineBundle analysis = (unavail=%v eval=%v fail=%v), want (true, false, false)", r88NilBundleRes.OSVUnavailable, r88NilBundleRes.OSVEvaluated, r88NilBundleRes.OSVFailed)
		}

		// R89 #1, #2, #3, #5: Running kernel ABI change preserves prior finding even when old ABI stays installed, refuses cross-advisory scalar fix proof, keeps reboot neutral below retained fix, and clears uninstalled binary remediation.
		r89Signed27 := models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
		r89Signed28 := models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
		r89Signed29 := models.PackageInfo{Name: "linux-image-6.1.0-29-amd64", Version: "6.1.121-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
		r89Facts1 := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{r89Signed27, r89Signed28})
		r89ABIBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R89-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
		}}}
		r89Res1 := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-1a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r89Prev1 := make(map[string]models.Finding, 1)
		for _, f := range r89Res1.Findings {
			if f.RuleID == RuleCVEPackage {
				r89Prev1[f.Fingerprint] = f
			}
		}
		// #1: Old ABI -27 still installed after reboot to -28 (below 6.1.130-1) must preserve prior finding.
		r89Facts2Keep := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed27, r89Signed28})
		r89Res2Keep := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-1b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Keep}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89Res2Keep, r89Facts2Keep, r89Prev1, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r89Res2Keep.OSVFailed, OSVEvaluated: r89Res2Keep.OSVEvaluated, OSVUnavailable: r89Res2Keep.OSVUnavailable,
			KernelQuerySucceeded: r89Res2Keep.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r89KeepFound := false
		for _, f := range r89Res2Keep.Findings {
			if f.RuleID == RuleCVEPackage {
				r89KeepFound = true
			}
		}
		if !r89KeepFound {
			t.Fatalf("R89 #1 prior kernel CVE resolved while -27 remained installed and -28 was below fix")
		}
		// #5: Removing -27 must preserve prior finding AND clear obsolete package-specific RemediationCmd targeting -27.
		r89Facts2Rem := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed28})
		r89Res2Rem := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-5", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Rem}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89Res2Rem, r89Facts2Rem, r89Prev1, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r89Res2Rem.OSVFailed, OSVEvaluated: r89Res2Rem.OSVEvaluated, OSVUnavailable: r89Res2Rem.OSVUnavailable,
			KernelQuerySucceeded: r89Res2Rem.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r89RemFound := false
		for _, f := range r89Res2Rem.Findings {
			if f.RuleID == RuleCVEPackage {
				r89RemFound = true
				if f.RemediationCmd != "" || strings.Contains(f.Remediation, "linux-image-6.1.0-27-amd64") {
					t.Fatalf("R89 #5 carried kernel remediation still targets uninstalled -27: cmd=%q rem=%q", f.RemediationCmd, f.Remediation)
				}
			}
		}
		if !r89RemFound {
			t.Fatalf("R89 #5 prior kernel CVE lost when -27 removed")
		}
		// #2: Partial fix (A fixed at 6.1.120-1, B unfixable) must NOT use A's scalar fix as proof for B when rebooted to -28 at 6.1.120-1.
		r89PartBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "DSA-R89-2A", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
			{ID: "DSA-R89-2B", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0"}}},
		}}
		r89PartRes1 := New(r89PartBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-2a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r89PartPrev := make(map[string]models.Finding, 1)
		for _, f := range r89PartRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r89PartPrev[f.Fingerprint] = f
			}
		}
		r89PartRes2 := New(r89PartBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-2b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Rem}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89PartRes2, r89Facts2Rem, r89PartPrev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r89PartRes2.OSVFailed, OSVEvaluated: r89PartRes2.OSVEvaluated, OSVUnavailable: r89PartRes2.OSVUnavailable,
			KernelQuerySucceeded: r89PartRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r89PartFound := false
		for _, f := range r89PartRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				r89PartFound = true
			}
		}
		if !r89PartFound {
			t.Fatalf("R89 #2 scalar fixed_version from A falsely resolved unfixable advisory B")
		}
		// #3: Rebooting to -28 with -29 (6.1.121-1 < 6.1.130-1) installed and unrelated widget bundle must keep kernel-reboot-required neutral (no sudo reboot).
		r89FactsNext := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed28, r89Signed29})
		r89ResNext := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-3", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89FactsNext}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89ResNext, r89FactsNext, r89Prev1, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r89ResNext.OSVFailed, OSVEvaluated: r89ResNext.OSVEvaluated, OSVUnavailable: r89ResNext.OSVUnavailable,
			KernelQuerySucceeded: r89ResNext.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r89ResNext.Findings {
			if f.RuleID == RuleKernelRebootRequired && (f.RemediationCmd == "sudo reboot" || f.Evidence["installed_kernel_verified_patched"] == true) {
				t.Fatalf("R89 #3 reboot finding claimed 6.1.121-1 is patched below retained 6.1.130-1 fix: %+v", f)
			}
		}

		// R89 #4: Explicit SEMVER comparator rejection on Debian 1:0.9.0-1 must stay inconclusive (preserve prior finding, never return patched in triage).
		r89SemBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-8904", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"}},
		}}}
		r89SemF1 := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "0.9.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r89SemRes1 := New(r89SemBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-4a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89SemF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r89SemPrev := make(map[string]models.Finding, 1)
		for _, f := range r89SemRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r89SemPrev[f.Fingerprint] = f
			}
		}
		r89SemF2 := r89SemF1
		r89SemF2.Packages = []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		r89SemRes2 := New(r89SemBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-4b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89SemF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		if !r89SemRes2.OSVFailed {
			t.Fatalf("R89 #4 invalid SemVer comparison on 1:0.9.0-1 reported OSVFailed=false")
		}
		CarryForwardUnverifiedFindingsWithOptions(&r89SemRes2, r89SemF2, r89SemPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r89SemRes2.OSVFailed, OSVEvaluated: r89SemRes2.OSVEvaluated, OSVUnavailable: r89SemRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r89SemKept := false
		for _, f := range r89SemRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				r89SemKept = true
			}
		}
		if !r89SemKept {
			t.Fatalf("R89 #4 prior finding resolved despite explicit SemVer comparator error")
		}
		r89Triage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r89SemBundle})
		r89TriageResp, err := r89Triage.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, []TriageHostInput{{
			Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r89-4t", HostID: r85DebHost.ID, Facts: r89SemF2},
		}})
		if err != nil || len(r89TriageResp.Hosts) != 1 || r89TriageResp.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R89 #4 triage on 1:0.9.0-1 = (resp=%+v err=%v), want non-not_affected verdict", r89TriageResp, err)
		}

		// R89 #6 & #7: Mixed rejected Fedora 0:1-1 + coarse [A,B] keeps only B; Red Hat 1-1 detailed + 0:1-1 coarse succeeds cleanly.
		r89R6Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1-1": {{ID: "FEDORA-R89-A", Severity: models.SeverityHigh}, {ID: "RHSA-R89-B", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R89-A", Severity: models.SeverityHigh}}},
				},
			},
		}
		r89RpmOnlyFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		}
		r89R6Res := New(r89R6Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r89-6", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89RpmOnlyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r89R6Res.Findings {
			if f.RuleID == RuleCVEPackage {
				if vulns, _ := f.Evidence["vulnerabilities"].([]string); !slices.Equal(vulns, []string{"RHSA-R89-B"}) {
					t.Fatalf("R89 #6 mixed coarse leaked rejected A: %+v", vulns)
				}
			}
		}
		r89R7Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@0:1-1": {{ID: "RHSA-R89-7", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R89-7", Severity: models.SeverityHigh}}},
				},
			},
		}
		r89R7Res := New(r89R7Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r89-7", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89RpmOnlyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r89R7Res.OSVFailed {
			t.Fatalf("R89 #7 equivalent RPM 0:1-1 coarse duplicate falsely set OSVFailed=true")
		}

		// R89 #11, #12, #13: Protected package merge updates PID/snapshot/stopped state, clears stale public-IP note on private IP, and splits distinct toxic ecosystems.
		r89StoppedF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
		r89StoppedF2.Ports = nil
		r89StoppedF2.Processes = nil
		r89StoppedRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-11", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89StoppedF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89StoppedRes, r89StoppedF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r89StoppedRes.OSVFailed, OSVEvaluated: r89StoppedRes.OSVEvaluated, OSVUnavailable: r89StoppedRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r89StoppedRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["running"] != false || f.Evidence["exposed"] != false || f.Evidence["evidence_snapshot_id"] != "s-r89-11" {
					t.Fatalf("R89 #11 stopped-service package merge kept stale runtime evidence: %+v", f.Evidence)
				}
				if _, hasPID := f.Evidence["pid"]; hasPID {
					t.Fatalf("R89 #11 stopped-service package merge retained stale pid: %+v", f.Evidence)
				}
			}
		}
		r89PubHost := r85DebHost
		r89PubHost.IPs = []string{"203.0.113.10"}
		r89PubF1 := makeR88ToxicFacts(nowHyb, "1.0", 100)
		r89PubF1.Host.IPs = []string{"203.0.113.10"}
		r89PubF1.Firewall = models.FirewallPosture{Active: true, Backend: "ufw", DefaultInbound: "allow"}
		r89PubRes1 := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r89PubHost, models.Snapshot{ID: "s-r89-13a", HostID: r89PubHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89PubF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r89PubPrev := make(map[string]models.Finding)
		for _, f := range r89PubRes1.Findings {
			if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
				r89PubPrev[f.Fingerprint] = f
			}
		}
		r89PrivHost := r85DebHost
		r89PrivHost.IPs = []string{"10.0.0.1"}
		r89PrivF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 100)
		r89PrivF2.Host.IPs = []string{"10.0.0.1"}
		r89PrivF2.Firewall = models.FirewallPosture{Active: true, Backend: "ufw", DefaultInbound: "allow"}
		r89PrivRes2 := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r89PrivHost, models.Snapshot{ID: "s-r89-13b", HostID: r89PrivHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89PrivF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89PrivRes2, r89PrivF2, r89PubPrev, CarryForwardOptions{
			Host: r89PrivHost, OSVFailed: r89PrivRes2.OSVFailed, OSVEvaluated: r89PrivRes2.OSVEvaluated, OSVUnavailable: r89PrivRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r89PrivRes2.Findings {
			if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
				if _, hasNote := f.Evidence["exposure_note"]; hasNote {
					t.Fatalf("R89 #13 private IP retained stale public-IP exposure_note: %+v", f.Evidence)
				}
				if _, hasUp := f.Evidence["upstream_firewall_unverified"]; hasUp {
					t.Fatalf("R89 #13 private IP retained upstream_firewall_unverified: %+v", f.Evidence)
				}
			}
		}
		r89DualEcoF := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
		r89DualEcoF.Packages = append(r89DualEcoF.Packages, models.PackageInfo{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"})
		r89UbuB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "USN-R89-12", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8912"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}},
		}}}
		r89DualRes := New(r89UbuB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-12", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89DualEcoF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r89DualRes, r89DualEcoF, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r89DualRes.OSVFailed, OSVEvaluated: r89DualRes.OSVEvaluated, OSVUnavailable: r89DualRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r89ToxCount := 0
		for _, f := range r89DualRes.Findings {
			if f.RuleID == RuleToxicPublicService {
				r89ToxCount++
				if len(f.CVEIDs) != 1 {
					t.Fatalf("R89 #12 cross-ecosystem toxic findings merged into one: %+v", f)
				}
			}
		}
		if r89ToxCount != 2 {
			t.Fatalf("R89 #12 expected 2 separate ecosystem toxic findings, got %d", r89ToxCount)
		}

		// R89 #14, #16, #17: Rejected offline bundle validator blocks OSV fallback; typed-nil *OSVClient does not panic; MergePackageVulnerabilities does not alias equal-sized distinct bundles.
		r89RejEngine := NewTriageEngine(TriageOptions{OSV: r89SemBundle, OfflineOnly: true, OfflineBundle: r89SemBundle})
		r89RejEngine.SetOfflineBundleValidator(func() bool { return false })
		if _, err := r89RejEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
			t.Fatalf("R89 #14 validator-rejected offline bundle still served advisory via OSV fallback")
		}
		var r89NilClient *OSVClient
		r89NilEngine := NewTriageEngine(TriageOptions{OSV: r89NilClient, OfflineOnly: true})
		if _, err := r89NilEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
			t.Fatalf("R89 #16 typed-nil OSVClient offline triage unexpectedly succeeded")
		}
		r89BOneA := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R89-17", Aliases: []string{"ALIAS-A"}, Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2"}},
		}}}
		r89BOneB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R89-17", Aliases: []string{"ALIAS-B"}, Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3"}},
		}}}
		r89Pkg17 := models.PackageInfo{Name: "widget", Version: "1", Ecosystem: "Debian:12"}
		_, r89RepB, _ := r89BOneB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{r89Pkg17})
		r89Merged17 := MergePackageVulnerabilities("Debian:12", r89Pkg17, r89BOneA, &r89RepB, nil, []Vulnerability{{ID: "DSA-R89-17", Fixed: "2", matchedVersion: "1", affectedRanges: []versionRange{{introduced: "0", fixed: "2", ecosystem: "Debian:12"}}}})
		if len(r89Merged17) != 1 || r89Merged17[0].Fixed != "2" || !slices.Equal(r89Merged17[0].Aliases, []string{"ALIAS-A"}) {
			t.Fatalf("R89 #17 equal-sized distinct bundle aliased into MergePackageVulnerabilities: %+v", r89Merged17)
		}

		// R90 #1: Incomplete evaluation must merge newly confirmed critical positives and invalidate stale fix proof.
		r90F1 := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r90B1A := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-9100", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}},
		}}}
		r90B1B := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{
			{ID: "CVE-2026-9100", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}}},
			{ID: "CVE-2026-9101", Severity: models.SeverityCritical, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3:1.0.0-1"}}},
			{ID: "CVE-2026-9102", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"}}},
		}}
		r90Res1A := New(r90B1A).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-1a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r90Prev1 := make(map[string]models.Finding, 1)
		for _, f := range r90Res1A.Findings {
			if f.RuleID == RuleCVEPackage {
				r90Prev1[f.Fingerprint] = f
			}
		}
		r90Res1B := New(r90B1B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-1b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90Res1B, r90F1, r90Prev1, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r90Res1B.OSVFailed, OSVEvaluated: r90Res1B.OSVEvaluated, OSVUnavailable: r90Res1B.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r90Got1 *models.Finding
		for i := range r90Res1B.Findings {
			if r90Res1B.Findings[i].RuleID == RuleCVEPackage {
				r90Got1 = &r90Res1B.Findings[i]
			}
		}
		if r90Got1 == nil || r90Got1.Severity != models.SeverityCritical || !slices.Contains(r90Got1.CVEIDs, "CVE-2026-9100") || !slices.Contains(r90Got1.CVEIDs, "CVE-2026-9101") {
			t.Fatalf("R90 #1 incomplete merge lost confirmed critical CVE: %+v", r90Got1)
		}
		if r90Got1.Evidence["fix_status"] != "unknown" || r90Got1.Evidence["fixed_version"] != nil || r90Got1.Evidence["advisory_fixes"] != nil {
			t.Fatalf("R90 #1 incomplete merge kept stale fix proof: %+v", r90Got1.Evidence)
		}

		// R90 #2: Inconclusive SEMVER advisory on installed -28 must block sudo reboot on both CVE and reboot finding.
		r90Signed28Tilde := models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
		r90K2Facts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{r89Signed27, r90Signed28Tilde})
		r90K2Bundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "DSA-R90-2A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9201"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1~deb12u1"}}},
			{ID: "DSA-R90-2B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9202"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "6.1.130"}}},
		}}
		r90K2Res := New(r90K2Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-2", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90K2Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r90K2Res.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R90 #2 inconclusive installed-kernel lookup authorized sudo reboot: %+v", f)
			}
		}

		// R90 #3, #12, #13: Revised fix 6.1.120-1 -> 6.1.130-1 retains -27 CVE, clears -27 ABI remediation, and strips sudo reboot from current -28 CVE and reboot finding.
		r90Rev1Bundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-9100", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}},
		}}}
		r90Rev2Bundle := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{
			{ID: "CVE-2026-9100", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}}},
			{ID: "CVE-2026-9133", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"}}},
		}}
		r90RevRes1 := New(r90Rev1Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-3a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r90RevPrev := make(map[string]models.Finding, 1)
		for _, f := range r90RevRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r90RevPrev[f.Fingerprint] = f
			}
		}
		r90RevFacts2 := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed27, r89Signed28, r89Signed29})
		r90RevRes2 := New(r90Rev2Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-3b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90RevRes2, r90RevFacts2, r90RevPrev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r90RevRes2.OSVFailed, OSVEvaluated: r90RevRes2.OSVEvaluated, OSVUnavailable: r90RevRes2.OSVUnavailable,
			KernelQuerySucceeded: r90RevRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r90Saw27 := false
		for _, f := range r90RevRes2.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				r90Saw27 = true
				if strings.Contains(f.RemediationCmd, "linux-image-6.1.0-27-amd64") {
					t.Fatalf("R90 #12 carried -27 finding retained inactive ABI remediation cmd: %+v", f)
				}
			}
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R90 #3/#13 blocker left sudo reboot on %s: %+v", f.RuleID, f)
			}
		}
		if !r90Saw27 {
			t.Fatalf("R90 #3 revised kernel advisory closed against obsolete 6.1.120-1 fix")
		}

		// R90 #4: Invalid SEMVER boundary during OSV event normalization must fail closed and skip caching.
		var r90ReqCount atomic.Int32
		r90SemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r90ReqCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{
					"vulns": []map[string]any{{
						"id": "OSV-R90-4", "summary": "bad semver boundary",
						"affected": []map[string]any{{
							"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
							"ranges": []map[string]any{{
								"type": "SEMVER",
								"events": []map[string]any{
									{"introduced": "0"},
									{"fixed": "1.0.0"},
									{"introduced": "0.9.0~rc1"},
									{"fixed": "3.0.0"},
								},
							}},
						}},
					}},
				}},
			})
		}))
		defer r90SemSrv.Close()
		r90SemClient := NewOSVClient(r90SemSrv.URL, r90SemSrv.Client())
		r90SemPkgs := []models.PackageInfo{{Name: "widget", Version: "2.0.0", Ecosystem: "Debian:12"}}
		_, r90Rep4a, err := r90SemClient.QueryBatchReport(context.Background(), r90SemPkgs)
		if err != nil || !r90Rep4a.Incomplete() || len(r90Rep4a.IncompleteKeys) == 0 {
			t.Fatalf("R90 #4 first call = (rep=%+v err=%v), want Incomplete=true", r90Rep4a, err)
		}
		_, r90Rep4b, err := r90SemClient.QueryBatchReport(context.Background(), r90SemPkgs)
		if err != nil || !r90Rep4b.Incomplete() || r90ReqCount.Load() != 2 {
			t.Fatalf("R90 #4 second call cached false negative: reqs=%d rep=%+v err=%v", r90ReqCount.Load(), r90Rep4b, err)
		}
		if _, ok := osvRangeEffectiveLimitForEcosystemChecked("semver", []osvEvent{{Limit: "1.0.0"}, {Limit: "0.9.0~rc1"}}); ok {
			t.Fatalf("R90 #4 invalid SEMVER limit was accepted")
		}

		// R90 #6: Replacing Debian:12 suppressed toxic service with Ubuntu:22.04 must rekey instead of inheriting suppression.
		r90SupToxPrev := make(map[string]models.Finding, 1)
		var r90DebToxFP string
		for fp, f := range r88ToxPrev {
			if f.RuleID == RuleToxicPublicService {
				f.Status = models.FindingStatusSuppressed
				f.Suppression = &models.Suppression{ID: "sup-r90-6", Fingerprint: fp, HostID: r85DebHost.ID}
				r90SupToxPrev[fp] = f
				r90DebToxFP = fp
			}
		}
		r90UbuOnlyF := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
		r90UbuOnlyF.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}}
		r90UbuRes := New(r89UbuB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-6", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90UbuOnlyF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90UbuRes, r90UbuOnlyF, r90SupToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r90UbuRes.OSVFailed, OSVEvaluated: r90UbuRes.OSVEvaluated, OSVUnavailable: r90UbuRes.OSVUnavailable,
			ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
			Suppressions: []models.Suppression{{ID: "sup-r90-6", Fingerprint: r90DebToxFP, HostID: r85DebHost.ID}},
			ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r90GotTox *models.Finding
		for i := range r90UbuRes.Findings {
			if r90UbuRes.Findings[i].RuleID == RuleToxicPublicService {
				r90GotTox = &r90UbuRes.Findings[i]
			}
		}
		if r90GotTox == nil || r90GotTox.Fingerprint == r90DebToxFP || r90GotTox.Status == models.FindingStatusSuppressed {
			t.Fatalf("R90 #6 Ubuntu toxic service inherited Debian suppression: fp=%q debFP=%q status=%q", r90GotTox.Fingerprint, r90DebToxFP, r90GotTox.Status)
		}

		// R90 #9: Concurrent bundle reload must not validate an expired bundle against replacement metadata.
		r90OldBundle := &OfflineBundle{GeneratedAt: nowHyb.Add(-2 * time.Hour), Advisories: []models.TriageAdvisory{{
			ID: "DSA-OLD", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r90NewBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-NEW", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		entered := make(chan struct{})
		release := make(chan struct{})
		var swapped atomic.Bool
		var onceEnter sync.Once
		r90Validator := func() bool {
			onceEnter.Do(func() { close(entered); <-release })
			return swapped.Load()
		}
		r90ConcClient := NewOSVClient("http://127.0.0.1:1", nil)
		r90ConcClient.SetOfflineBundle(r90OldBundle, true)
		r90ConcClient.SetOfflineBundleValidator(r90Validator)
		doneAdv := make(chan error, 1)
		go func() {
			_, err := r90ConcClient.GetAdvisory(context.Background(), "DSA-OLD")
			doneAdv <- err
		}()
		<-entered
		swapped.Store(true)
		r90ConcClient.SetOfflineBundle(r90NewBundle, true)
		close(release)
		if err := <-doneAdv; err == nil {
			t.Fatalf("R90 #9 OSVClient served DSA-OLD validated against replacement metadata")
		}
		entered2 := make(chan struct{})
		release2 := make(chan struct{})
		var swapped2 atomic.Bool
		var onceEnter2 sync.Once
		r90ConcTriage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r90OldBundle})
		r90ConcTriage.SetOfflineBundleValidator(func() bool {
			onceEnter2.Do(func() { close(entered2); <-release2 })
			return swapped2.Load()
		})
		doneTriage := make(chan error, 1)
		go func() {
			_, err := r90ConcTriage.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-OLD"}, nil)
			doneTriage <- err
		}()
		<-entered2
		swapped2.Store(true)
		r90ConcTriage.SetOfflineBundle(r90NewBundle)
		close(release2)
		if err := <-doneTriage; err == nil {
			t.Fatalf("R90 #9 TriageEngine served DSA-OLD validated against replacement metadata")
		}

		// R90 #10 & #11: Malformed advisory_fixes reject scalar fallback; multiple requirements and inherited fix_comparator are enforced.
		for _, bad := range []any{[]any{}, []any{"corrupt"}, "bad"} {
			fBad := models.Finding{
				RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
				Evidence: map[string]any{"fixed_version": "6.1.120-1", "advisory_fixes": bad},
			}
			if kernelReplacementSatisfiesPriorFix(fBad, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
				t.Fatalf("R90 #10 malformed advisory_fixes=%#v fell back to scalar fixed_version", bad)
			}
		}
		fMultiReq := models.Finding{
			RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
			Evidence: map[string]any{
				"advisory_fixes": []models.PackageFixRequirement{
					{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.120-1"},
					{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.130-1"},
				},
			},
		}
		if kernelReplacementSatisfiesPriorFix(fMultiReq, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
			t.Fatalf("R90 #11 kernelReplacementSatisfiesPriorFix ignored second requirement")
		}
		fInheritSem := models.Finding{
			RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
			Evidence: map[string]any{
				"fix_comparator": "semver",
				"advisory_fixes": []models.PackageFixRequirement{
					{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.120"},
				},
			},
		}
		if kernelReplacementSatisfiesPriorFix(fInheritSem, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
			t.Fatalf("R90 #11 kernelReplacementSatisfiesPriorFix ignored inherited semver fix_comparator")
		}

		// R90 #14: Matching ECOSYSTEM range alongside inconclusive SEMVER range must preserve positive with FixUnknown=true, Incomplete=true, and skip cache.
		r90B14 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R90-14", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"},
				{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"},
			},
		}}}
		r90Cache14 := NewOfflineBundleMatchCache()
		r90Ctx14 := WithOfflineBundleMatchCache(context.Background(), r90Cache14)
		r90Out14, r90Rep14, err := r90B14.QueryBatchOSVReport(r90Ctx14, []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Ecosystem: "Debian:12"}})
		if err != nil || !r90Rep14.Incomplete() || len(r90Out14["widget@1:0.9.0-1"]) != 1 {
			t.Fatalf("R90 #14 mixed range result = (out=%+v rep=%+v err=%v), want 1 positive + Incomplete=true", r90Out14, r90Rep14, err)
		}
		if v := r90Out14["widget@1:0.9.0-1"][0]; !v.FixUnknown || v.Fixed != "" {
			t.Fatalf("R90 #14 mixed range positive = %+v, want FixUnknown=true and Fixed=\"\"", v)
		}
		if _, r90Rep14Warm, _ := r90B14.QueryBatchOSVReport(r90Ctx14, []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Ecosystem: "Debian:12"}}); !r90Rep14Warm.Incomplete() {
			t.Fatalf("R90 #14 inconclusive match entered bundle cache")
		}

		// R90 #15: TriageEngine with rejected bundle validator must not recover rejected advisory through OSVClient's embedded bundle.
		r90Cl15 := NewOSVClient("http://127.0.0.1:1", nil)
		r90Cl15.SetOfflineBundle(r89SemBundle, true)
		r90Eng15 := NewTriageEngine(TriageOptions{OSV: r90Cl15, OfflineBundle: r89SemBundle})
		r90Eng15.SetOfflineBundleValidator(func() bool { return false })
		if _, err := r90Eng15.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
			t.Fatalf("R90 #15 TriageEngine recovered validator-rejected bundle through OSVClient")
		}

		// R90 #16: Detailed RPM RHSA-R90 for widget@0:1-1 must not leak onto Debian widget@1-1 via coarse fallback while preserving independent Debian DSA.
		r90MixFacts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "widget", Version: "1-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		}
		r90MixRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1-1": {{ID: "RHSA-R90", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R90", Severity: models.SeverityHigh}}},
				},
			},
		}
		r90MixRes := New(r90MixRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-16", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90MixFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r90MixRes.Findings {
			if f.RuleID == RuleCVEPackage && strings.EqualFold(graphEvidenceString(f.Evidence, "ecosystem"), "Debian:12") {
				t.Fatalf("R90 #16 consumed RPM advisory leaked onto Debian:12: %+v", f)
			}
		}

		// R90 #17: Protected merges must not overwrite runtime/exposure/provenance when ports or processes are partial/carried.
		r90PartF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 300)
		r90PartF2.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 9090, BindAddress: "0.0.0.0", Process: "other", PID: 300, Public: true}}
		r90PartF2.Processes = []models.ProcessInfo{{PID: 300, Comm: "other", Exe: "/usr/bin/other"}}
		r90PartF2.CollectorReports["ports"] = models.CollectorReport{Status: models.CollectorStatusPartial, Truncated: true, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}
		r90PartF2.CollectorReports["processes"] = models.CollectorReport{Status: models.CollectorStatusPartial, Truncated: true, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}
		r90PartRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-17p", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90PartF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90PartRes, r90PartF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r90PartRes.OSVFailed, OSVEvaluated: r90PartRes.OSVEvaluated, OSVUnavailable: r90PartRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r90PartRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["running"] != true || f.Evidence["exposed"] != true || f.Evidence["evidence_snapshot_id"] != "s-r88-9a" {
					t.Fatalf("R90 #17 partial runtime collectors overwrote protected package evidence: %+v", f.Evidence)
				}
			}
		}
		r90CarrF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 100)
		r90CarrRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-17c", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90CarrF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90CarrRes, r90CarrF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r90CarrRes.OSVFailed, OSVEvaluated: r90CarrRes.OSVEvaluated, OSVUnavailable: r90CarrRes.OSVUnavailable,
			CarriedCollectors: map[string]bool{"ports": true, "processes": true}, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r90CarrRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["evidence_snapshot_id"] == "s-r90-17c" {
				t.Fatalf("R90 #17 carried ports/processes stamped stale PID with current snapshot provenance: %+v", f.Evidence)
			}
		}

		// R90 #18: Protected merge must split incompatible architectures (amd64/PID 100 -> arm64/PID 200) instead of combining evidence.
		r90ArmF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
		r90ArmF2.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		r90ArmRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-18", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90ArmF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r90ArmRes, r90ArmF2, r88ToxPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r90ArmRes.OSVFailed, OSVEvaluated: r90ArmRes.OSVEvaluated, OSVUnavailable: r90ArmRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r90SawAMD64, r90SawARM64 bool
		for _, f := range r90ArmRes.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			switch f.Evidence["arch"] {
			case "amd64":
				r90SawAMD64 = true
				if f.Evidence["pid"] != 100 || f.Evidence["evidence_snapshot_id"] != "s-r88-9a" {
					t.Fatalf("R90 #18 amd64 finding corrupted by arm64 evidence: %+v", f.Evidence)
				}
			case "arm64":
				r90SawARM64 = true
				if f.Evidence["pid"] != 200 || f.Evidence["evidence_snapshot_id"] != "s-r90-18" {
					t.Fatalf("R90 #18 arm64 finding missing fresh provenance: %+v", f.Evidence)
				}
			}
		}
		if !r90SawAMD64 || !r90SawARM64 {
			t.Fatalf("R90 #18 expected split amd64 and arm64 findings: sawAMD64=%v sawARM64=%v", r90SawAMD64, r90SawARM64)
		}

		// R90 #19: Authoritatively stopped service resolves toxic exposure while preserving package CVE.
		for _, f := range r89StoppedRes.Findings {
			if f.RuleID == RuleToxicPublicService {
				t.Fatalf("R90 #19 authoritatively stopped service retained open toxic finding: %+v", f)
			}
		}

		// R90 #22: BlankEcosystemMatcher indexes by (name, version) in O(1) across many same-name versions.
		r90Many := make([]models.PackageInfo, 2000)
		for i := range r90Many {
			r90Many[i] = models.PackageInfo{Name: "widget", Version: fmt.Sprintf("1.0.%d", i), Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}
		}
		r90Matcher := NewBlankEcosystemMatcher(r90Many, nil, r85DebHost, r90F1)
		for i := range r90Many {
			got := r90Matcher.Match("widget", fmt.Sprintf("1.0.%d", i), "amd64")
			if len(got) != 1 || got[0].Version != r90Many[i].Version {
				t.Fatalf("R90 #22 matcher lookup %d = %+v, want exact version", i, got)
			}
		}

		// R91 #1: Revised kernel fix must invalidate obsolete carried proof so Scan 3 without revised advisory still blocks sudo reboot.
		r91KernPrev2 := make(map[string]models.Finding)
		for _, f := range r90RevRes2.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] != nil {
					t.Fatalf("R91 #1 carried -27 finding retained obsolete 6.1.120-1 proof: %+v", f.Evidence)
				}
				r91KernPrev2[f.Fingerprint] = f
			}
		}
		r91KernRes3 := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r91-1c", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91KernRes3, r90RevFacts2, r91KernPrev2, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r91KernRes3.OSVFailed, OSVEvaluated: r91KernRes3.OSVEvaluated, OSVUnavailable: r91KernRes3.OSVUnavailable,
			KernelQuerySucceeded: r91KernRes3.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(2 * time.Minute),
		})
		for _, f := range r91KernRes3.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R91 #1 Scan 3 restored sudo reboot after revised advisory removal: %+v", f)
			}
		}

		// R91 #3: Comparator-incomplete unmatched carry must invalidate stale fixed_version and advisory_fixes.
		r91CompF := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r91CompB1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R91-3", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r91CompB2 := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R91-3", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
		}}}
		r91CompRes1 := New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-3a", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91CompF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r91CompPrev := make(map[string]models.Finding, 1)
		for _, f := range r91CompRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r91CompPrev[f.Fingerprint] = f
			}
		}
		r91CompRes2 := New(r91CompB2).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-3b", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91CompF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91CompRes2, r91CompF, r91CompPrev, CarryForwardOptions{
			Host: r88RpmKernHost, OSVFailed: r91CompRes2.OSVFailed, OSVEvaluated: r91CompRes2.OSVEvaluated, OSVUnavailable: r91CompRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r91CompCarried *models.Finding
		for i := range r91CompRes2.Findings {
			if r91CompRes2.Findings[i].RuleID == RuleCVEPackage {
				r91CompCarried = &r91CompRes2.Findings[i]
			}
		}
		if r91CompCarried == nil || r91CompCarried.Evidence["fix_status"] != "unknown" || r91CompCarried.Evidence["fixed_version"] != nil || r91CompCarried.Evidence["advisory_fixes"] != nil {
			t.Fatalf("R91 #3 comparator-incomplete unmatched carry kept stale fix proof: %+v", r91CompCarried)
		}

		// R91 #4: Paginated critical positive must split and survive across version (1.0->1.1) and architecture (arm64->amd64) changes.
		for _, tc := range []struct {
			name     string
			prevPkg  models.PackageInfo
			currPkg  models.PackageInfo
			prevSnap string
			currSnap string
		}{
			{
				name:     "version_change",
				prevPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				currPkg:  models.PackageInfo{Name: "widget", Version: "1.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				prevSnap: "s-r91-4va", currSnap: "s-r91-4vb",
			},
			{
				name:     "arch_change",
				prevPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
				currPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				prevSnap: "s-r91-4aa", currSnap: "s-r91-4ab",
			},
		} {
			fPrev := models.SnapshotFacts{
				Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: tc.prevPkg.Arch},
				Packages: []models.PackageInfo{tc.prevPkg},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
			resPrev := New(&r73StubBatchReporter{
				out:    map[string][]Vulnerability{tc.prevPkg.Name + "@" + tc.prevPkg.Version: {{ID: "CVE-2026-9104A", Severity: models.SeverityLow}}},
				report: OSVBatchReport{OSVEvaluated: true},
			}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: tc.prevSnap, HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: fPrev}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			prevMap := make(map[string]models.Finding, 1)
			for _, f := range resPrev.Findings {
				if f.RuleID == RuleCVEPackage {
					prevMap[f.Fingerprint] = f
				}
			}
			fCurr := fPrev
			fCurr.Host.Arch = tc.currPkg.Arch
			fCurr.Packages = []models.PackageInfo{tc.currPkg}
			fCurr.CollectorReports = map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion},
			}
			incKey := OSVPackageCacheKey(tc.currPkg)
			resCurr := New(&r73StubBatchReporter{
				out: map[string][]Vulnerability{tc.currPkg.Name + "@" + tc.currPkg.Version: {{ID: "CVE-2026-9104B", Severity: models.SeverityCritical}}},
				report: OSVBatchReport{
					OSVEvaluated: true, UnconsumedPagination: true,
					IncompleteKeys: map[string]bool{incKey: true},
				},
			}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: tc.currSnap, HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fCurr}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
			CarryForwardUnverifiedFindingsWithOptions(&resCurr, fCurr, prevMap, CarryForwardOptions{
				Host: r85DebHost, OSVFailed: resCurr.OSVFailed, OSVEvaluated: resCurr.OSVEvaluated, OSVUnavailable: resCurr.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
			})
			var sawA, sawB bool
			for _, f := range resCurr.Findings {
				if f.RuleID != RuleCVEPackage {
					continue
				}
				if slices.Contains(f.CVEIDs, "CVE-2026-9104A") {
					sawA = true
				}
				if slices.Contains(f.CVEIDs, "CVE-2026-9104B") && f.Severity == models.SeverityCritical {
					sawB = true
				}
			}
			if !sawA || !sawB {
				t.Fatalf("R91 #4 %s dropped paginated critical split: sawA=%v sawB=%v findings=%+v", tc.name, sawA, sawB, resCurr.Findings)
			}
		}

		// R91 #6: Empty installed version against version-dependent OSV range must be incomplete and preserve prior finding.
		r91EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{
					"vulns": []map[string]any{{
						"id": "DSA-R91-6", "summary": "version-dependent",
						"aliases": []string{"CVE-2026-9106"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
						}},
					}},
				}},
			})
		}))
		defer r91EmptySrv.Close()
		r91EmptyClient := NewOSVClient(r91EmptySrv.URL, r91EmptySrv.Client())
		_, r91EmptyRep, err := r91EmptyClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "", Ecosystem: "Debian:12", Manager: "dpkg"}})
		if err != nil || !r91EmptyRep.Incomplete() || len(r91EmptyRep.IncompleteKeys) == 0 {
			t.Fatalf("R91 #6 empty-version OSV query = (rep=%+v err=%v), want Incomplete=true", r91EmptyRep, err)
		}

		// R91 #7: Adding lowercase sibling widget@2.0-1 must keep case_disambiguated=true on restored Widget@1.0-1.
		r91CaseF2 := r91CompF
		r91CaseF2.Packages = []models.PackageInfo{
			{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		}
		r91CaseRes2 := New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-7", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91CaseF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91CaseRes2, r91CaseF2, r91CompPrev, CarryForwardOptions{
			Host: r88RpmKernHost, OSVFailed: r91CaseRes2.OSVFailed, OSVEvaluated: r91CaseRes2.OSVEvaluated, OSVUnavailable: r91CaseRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var r91CaseFound *models.Finding
		for i := range r91CaseRes2.Findings {
			if r91CaseRes2.Findings[i].RuleID == RuleCVEPackage && r91CaseRes2.Findings[i].Evidence["package"] == "Widget" {
				r91CaseFound = &r91CaseRes2.Findings[i]
			}
		}
		if r91CaseFound == nil || !evidenceBool(r91CaseFound.Evidence, "case_disambiguated") {
			t.Fatalf("R91 #7 reconciliation stripped case_disambiguated from Widget: %+v", r91CaseFound)
		}

		// R91 #9: Replacing active suppressed Nginx@1.0-1 toxic service with nginx@1.0-1 must rekey and stay open.
		r91ToxB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "RHSA-R91-9U", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
			{ID: "RHSA-R91-9L", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		}}
		completeFam := true
		makeR91CaseToxFacts := func(ts time.Time, pkgName string) models.SnapshotFacts {
			return models.SnapshotFacts{
				Host:      models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
				Packages:  []models.PackageInfo{{Name: pkgName, Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
				Ports:     []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}},
				Processes: []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
				Firewall:  models.FirewallPosture{Active: false},
				CollectorReports: map[string]models.CollectorReport{
					"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
					"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeFam},
					"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
					"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
		}
		r91ToxF1 := makeR91CaseToxFacts(nowHyb, "Nginx")
		r91ToxRes1 := New(r91ToxB).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-9a", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91ToxF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r91ToxPrev := make(map[string]models.Finding)
		var r91ToxUpperFP string
		for _, f := range r91ToxRes1.Findings {
			if f.RuleID == RuleToxicPublicService {
				f.Status = models.FindingStatusSuppressed
				f.Suppression = &models.Suppression{ID: "sup-r91-9", Fingerprint: f.Fingerprint, HostID: r88RpmKernHost.ID}
				r91ToxPrev[f.Fingerprint] = f
				r91ToxUpperFP = f.Fingerprint
			}
		}
		r91ToxF2 := makeR91CaseToxFacts(nowHyb.Add(time.Minute), "nginx")
		r91ToxRes2 := New(r91ToxB).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-9b", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91ToxF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91ToxRes2, r91ToxF2, r91ToxPrev, CarryForwardOptions{
			Host: r88RpmKernHost, OSVFailed: r91ToxRes2.OSVFailed, OSVEvaluated: r91ToxRes2.OSVEvaluated, OSVUnavailable: r91ToxRes2.OSVUnavailable,
			ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
			Suppressions: []models.Suppression{{ID: "sup-r91-9", Fingerprint: r91ToxUpperFP, HostID: r88RpmKernHost.ID}},
			ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r91ToxRes2.Findings {
			if f.RuleID == RuleToxicPublicService && (f.Fingerprint == r91ToxUpperFP || f.Status == models.FindingStatusSuppressed) {
				t.Fatalf("R91 #9 lowercase nginx toxic finding inherited active Nginx suppression: %+v", f)
			}
		}

		// R91 #10: Resolved arm64 package and toxic suppressions must not transfer to restored amd64 findings.
		r91ArchSupHist := make(map[string]models.Finding)
		var r91ArchSups []models.Suppression
		for _, f := range r90ArmRes.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService) && f.Evidence["arch"] == "arm64" {
				r91ArchSupHist[f.Fingerprint] = f
				r91ArchSups = append(r91ArchSups, models.Suppression{ID: "sup-r91-10-" + f.RuleID, Fingerprint: f.Fingerprint, HostID: r85DebHost.ID})
			}
		}
		r91AMD64F := makeR88ToxicFacts(nowHyb.Add(2*time.Minute), "1.0", 300)
		r91AMD64Res := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-10", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r91AMD64F}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91AMD64Res, r91AMD64F, nil, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r91AMD64Res.OSVFailed, OSVEvaluated: r91AMD64Res.OSVEvaluated, OSVUnavailable: r91AMD64Res.OSVUnavailable,
			ApplySuppressions: true, SuppressionNow: nowHyb.Add(2 * time.Minute),
			Suppressions: r91ArchSups, SuppressedHistory: r91ArchSupHist, ReferenceNow: nowHyb.Add(2 * time.Minute),
		})
		for _, f := range r91AMD64Res.Findings {
			if (f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService) && f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R91 #10 amd64 %s inherited resolved arm64 suppression: %+v", f.RuleID, f)
			}
		}

		// R91 #11 & #12: Direct-to-library exposure transition retains toxic finding during OSV outage; stopped library-linked service resolves it.
		r91SSLB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R91-11", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9111"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.0.14"}},
		}}}
		makeR91SSLCols := func(ts time.Time) map[string]models.CollectorReport {
			return map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeFam},
				"processes":        {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			}
		}
		r91DirectF := models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "openssl", PID: 110, Public: true}},
			Processes:        []models.ProcessInfo{{PID: 110, Comm: "openssl", Exe: "/usr/bin/openssl"}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: makeR91SSLCols(nowHyb),
		}
		r91DirectRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-11a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91DirectF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r91DirectPrev := make(map[string]models.Finding)
		for _, f := range r91DirectRes.Findings {
			if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
				r91DirectPrev[f.Fingerprint] = f
			}
		}
		r91LibF := models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
			Processes:        []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			LoadedLibraries:  []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: makeR91SSLCols(nowHyb.Add(time.Minute)),
		}
		r91FailOSV := &r73StubBatchReporter{err: errors.New("osv outage")}
		r91LibFailRes := New(r91FailOSV).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-11b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91LibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91LibFailRes, r91LibF, r91DirectPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: true, OSVEvaluated: false, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r91SawDirectToLibTox := false
		for _, f := range r91LibFailRes.Findings {
			if f.RuleID == RuleToxicPublicService {
				r91SawDirectToLibTox = true
			}
		}
		if !r91SawDirectToLibTox {
			t.Fatalf("R91 #11 direct-to-library exposure transition falsely closed toxic finding during OSV outage")
		}
		r91LibInitRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-12a", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91LibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		r91LibPrev := make(map[string]models.Finding)
		r91InitHasLibTox := false
		for _, f := range r91LibInitRes.Findings {
			if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
				r91LibPrev[f.Fingerprint] = f
			}
			if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
				r91InitHasLibTox = true
			}
		}
		if !r91InitHasLibTox {
			t.Fatalf("R91 #12 initial fixture did not emit a loaded-library toxic finding: %+v", r91LibInitRes.Findings)
		}
		r91StopLibF := r91LibF
		r91StopLibF.Ports = nil
		r91StopLibF.Processes = nil
		r91StopLibF.LoadedLibraries = nil
		r91StopLibF.CollectorReports = makeR91SSLCols(nowHyb.Add(2 * time.Minute))
		r91StopLibRes := New(r91FailOSV).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-12b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r91StopLibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91StopLibRes, r91StopLibF, r91LibPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: true, OSVEvaluated: false, ReferenceNow: nowHyb.Add(2 * time.Minute),
		})
		for _, f := range r91StopLibRes.Findings {
			if f.RuleID == RuleToxicPublicService {
				t.Fatalf("R91 #12 stopped library-linked service kept open toxic finding during OSV outage: %+v", f)
			}
		}

		// R91 #13: Carried packages collector with unrelated package pagination must not merge untrusted critical B into prior A.
		r91UnrelF := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r91UnrelRes1 := New(&r73StubBatchReporter{
			out:    map[string][]Vulnerability{"widget@1.0": {{ID: "CVE-2026-9113A", Severity: models.SeverityHigh}}},
			report: OSVBatchReport{OSVEvaluated: true},
		}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-13a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91UnrelF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r91UnrelPrev := make(map[string]models.Finding, 1)
		for _, f := range r91UnrelRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				r91UnrelPrev[f.Fingerprint] = f
			}
		}
		r91OtherKey := OSVPackageCacheKey(models.PackageInfo{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"})
		r91UnrelRes2 := New(&r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1.0": {{ID: "CVE-2026-9113B", Severity: models.SeverityCritical}}},
			report: OSVBatchReport{
				OSVEvaluated: true, UnconsumedPagination: true,
				IncompleteKeys: map[string]bool{r91OtherKey: true},
			},
		}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-13b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91UnrelF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r91UnrelRes2, r91UnrelF, r91UnrelPrev, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: r91UnrelRes2.OSVFailed, OSVEvaluated: r91UnrelRes2.OSVEvaluated, OSVUnavailable: r91UnrelRes2.OSVUnavailable,
			CarriedCollectors: map[string]bool{"packages": true}, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r91UnrelRes2.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-9113B") {
				t.Fatalf("R91 #13 carried packages with unrelated pagination merged untrusted B: %+v", f)
			}
		}

		// R91 #14: Explicit nil advisory_fixes must reject scalar fixed_version fallback.
		fNilFixes := models.Finding{
			RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9114"},
			Evidence: map[string]any{"fixed_version": "6.1.120-1", "advisory_fixes": nil},
		}
		if kernelReplacementSatisfiesPriorFix(fNilFixes, "CVE-2026-9114", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
			t.Fatalf("R91 #14 explicit advisory_fixes:nil fell back to scalar fixed_version")
		}

		// R91 #15: Protected merge must retain stronger duplicate requirement (6.1.130-1 over 6.1.120-1).
		r91DupPrev := models.Finding{
			ID: "f-r91-15-prev", RuleID: RuleCVEPackage, Severity: models.SeverityHigh, CVEIDs: []string{"CVE-2026-9115A"},
			Evidence: map[string]any{
				"package": "widget", "version": "6.1.119-1", "ecosystem": "Debian:12", "fixed_version": "6.1.130-1",
				"advisory_fixes": []models.PackageFixRequirement{
					{AdvisoryID: "CVE-2026-9115A", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.130-1"},
					{AdvisoryID: "CVE-2026-9115A", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.120-1"},
				},
			},
		}
		r91DupFresh := models.Finding{
			ID: "f-r91-15-fresh", RuleID: RuleCVEPackage, Severity: models.SeverityHigh, CVEIDs: []string{"CVE-2026-9115B"},
			Evidence: map[string]any{
				"package": "widget", "version": "6.1.119-1", "ecosystem": "Debian:12", "fixed_version": "6.1.125-1",
				"advisory_fixes": []models.PackageFixRequirement{
					{AdvisoryID: "CVE-2026-9115B", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.125-1"},
				},
			},
		}
		r91DupMerged := mergeProtectedCVEFinding(r91DupPrev, r91DupFresh, protectedMergeAuthority{packagesAuth: true})
		if kernelReplacementSatisfiesPriorFix(r91DupMerged, "CVE-2026-9115A", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
			t.Fatalf("R91 #15 protected merge discarded stronger duplicate requirement 6.1.130-1: %+v", r91DupMerged.Evidence["advisory_fixes"])
		}

		// R91 #17 & #18: Malformed fetched detail must not be cached; triage must emit warning and avoid asserting confirmed vulnerability.
		var r91DetailGets atomic.Int32
		var r91FixDetail atomic.Bool
		r91DetailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": []map[string]any{{"vulns": []map[string]any{{"id": "OSV-R91-17"}}}},
				})
				return
			}
			r91DetailGets.Add(1)
			fixed := "3.0.0~rc1"
			if r91FixDetail.Load() {
				fixed = "3.0.0"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "OSV-R91-17", "summary": "semver boundary test",
				"affected": []map[string]any{{
					"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": fixed}}}},
				}},
			})
		}))
		defer r91DetailSrv.Close()
		r91DetailClient := NewOSVClient(r91DetailSrv.URL, r91DetailSrv.Client())
		r91DetailPkgs := []models.PackageInfo{{Name: "widget", Version: "4.0.0", Ecosystem: "Debian:12"}}
		_, r91Rep17a, err := r91DetailClient.QueryBatchReport(context.Background(), r91DetailPkgs)
		if err != nil || !r91Rep17a.Incomplete() {
			t.Fatalf("R91 #17 first detail query = (rep=%+v err=%v), want Incomplete=true", r91Rep17a, err)
		}
		// R91 #18 triage on the malformed detail must emit warning and avoid asserting confirmed vulnerability.
		r91Triage18 := NewTriageEngine(TriageOptions{OSV: r91DetailClient})
		r91Resp18, err := r91Triage18.Evaluate(context.Background(), models.TriageRequest{CVEID: "OSV-R91-17"}, []TriageHostInput{{
			Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r91-18", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
				Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				Packages: []models.PackageInfo{{Name: "widget", Version: "4.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			}},
		}})
		if err != nil || len(r91Resp18.Warnings) == 0 || len(r91Resp18.Hosts) != 1 || r91Resp18.Hosts[0].Verdict == models.VerdictNotAffected || strings.Contains(strings.ToLower(strings.Join(r91Resp18.Hosts[0].Reasons, " ")), "vulnerable package") {
			t.Fatalf("R91 #18 malformed OSV triage = (resp=%+v err=%v), want warning + inconclusive non-not_affected reason", r91Resp18, err)
		}
		r91FixDetail.Store(true)
		beforeGets := r91DetailGets.Load()
		_, r91Rep17b, err := r91DetailClient.QueryBatchReport(context.Background(), r91DetailPkgs)
		if err != nil || r91Rep17b.Incomplete() || r91DetailGets.Load() <= beforeGets {
			t.Fatalf("R91 #17 malformed detail stayed cached after server fix: rep=%+v err=%v gets=%d->%d", r91Rep17b, err, beforeGets, r91DetailGets.Load())
		}

		// R91 #19: Offline SEMVER range with introduced=2.0.0 and fixed=* against 1.0.0 must be incomplete.
		r91StarBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "OSV-R91-19", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "2.0.0", Fixed: "*"}},
		}}}
		_, r91Rep19, err := r91StarBundle.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
		if err != nil || !r91Rep19.Incomplete() || len(r91Rep19.IncompleteKeys) == 0 {
			t.Fatalf("R91 #19 wildcard fixed boundary = (rep=%+v err=%v), want Incomplete=true", r91Rep19, err)
		}

		// R92 #3: Active amd64 suppressions must not transfer across architectures to arm64 package or toxic findings (1.0 and 1.1).
		r92SupPrev := make(map[string]models.Finding, len(r88ToxPrev))
		var r92Sups []models.Suppression
		r92SupFPs := make(map[string]struct{}, len(r88ToxPrev))
		for fp, f := range r88ToxPrev {
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &models.Suppression{ID: "sup-r92-3-" + f.RuleID, Fingerprint: fp, HostID: r85DebHost.ID}
			r92SupPrev[fp] = f
			r92SupFPs[fp] = struct{}{}
			r92Sups = append(r92Sups, *f.Suppression)
		}
		for _, ver := range []string{"1.0", "1.1"} {
			fArm := makeR88ToxicFacts(nowHyb.Add(time.Minute), ver, 200)
			fArm.Host.Arch = "arm64"
			fArm.Packages = []models.PackageInfo{{Name: "nginx", Version: ver, Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"}}
			hArm := r85DebHost
			hArm.Arch = "arm64"
			resArm := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", hArm, models.Snapshot{ID: "s-r92-3-" + ver, HostID: hArm.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fArm}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
			CarryForwardUnverifiedFindingsWithOptions(&resArm, fArm, r92SupPrev, CarryForwardOptions{
				Host: hArm, OSVFailed: resArm.OSVFailed, OSVEvaluated: resArm.OSVEvaluated, OSVUnavailable: resArm.OSVUnavailable,
				ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute), Suppressions: r92Sups, ReferenceNow: nowHyb.Add(time.Minute),
			})
			var openPkg, openTox int
			for _, f := range resArm.Findings {
				if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
					continue
				}
				if _, reused := r92SupFPs[f.Fingerprint]; reused || f.Status == models.FindingStatusSuppressed {
					t.Fatalf("R92 #3 ver=%s arm64 %s inherited active amd64 suppression: %+v", ver, f.RuleID, f)
				}
				if f.RuleID == RuleCVEPackage {
					openPkg++
				} else {
					openTox++
				}
			}
			if openPkg != 1 || openTox != 1 {
				t.Fatalf("R92 #3 ver=%s expected 1 open pkg and 1 open toxic finding, got pkg=%d tox=%d", ver, openPkg, openTox)
			}
		}

		// R92 #5: Paginated ECOSYSTEM fix revision (2.0-1 -> 3.0-1) must invalidate carried fix proof on unchanged 1.0-1 and upgraded 1.1-1.
		r92PagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{
					"next_page_token": "page-2",
					"vulns": []map[string]any{{
						"id": "RHSA-R91-3", "summary": "revised fix 3.0-1",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": "Widget", "ecosystem": "Red Hat:9"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "3.0-1"}}}},
						}},
					}},
				}},
			})
		}))
		defer r92PagSrv.Close()
		r92PagClient := NewOSVClient(r92PagSrv.URL, r92PagSrv.Client())
		for _, ver := range []string{"1.0-1", "1.1-1"} {
			fPag := r91CompF
			fPag.Packages = []models.PackageInfo{{Name: "Widget", Version: ver, Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
			resPag := New(r92PagClient).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r92-5-" + ver, HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fPag}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
			CarryForwardUnverifiedFindingsWithOptions(&resPag, fPag, r91CompPrev, CarryForwardOptions{
				Host: r88RpmKernHost, OSVFailed: resPag.OSVFailed, OSVEvaluated: resPag.OSVEvaluated, OSVUnavailable: resPag.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
			})
			for _, f := range resPag.Findings {
				if f.RuleID == RuleCVEPackage {
					if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] != nil || f.Evidence["fix_available"] != nil {
						t.Fatalf("R92 #5 ver=%s paginated revision retained stale fix proof: %+v", ver, f.Evidence)
					}
				}
			}
		}

		// R92 #7: ECOSYSTEM invalid sentinels (fixed="*" and fixed="0") must report incomplete on both Red Hat:9 and Debian:12 and skip caching.
		for _, eco := range []string{"Red Hat:9", "Debian:12"} {
			for _, badFix := range []string{"*", "0"} {
				bBad := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
					ID: "OSV-R92-7", Severity: models.SeverityHigh,
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: eco, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: badFix}},
				}}}
				_, repBad, err := bBad.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: eco}})
				if err != nil || !repBad.Incomplete() {
					t.Fatalf("R92 #7 offline %s fixed=%q = (rep=%+v err=%v), want Incomplete=true", eco, badFix, repBad, err)
				}
			}
		}
		var r92SentGets atomic.Int32
		var r92SentFixed atomic.Bool
		r92SentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{"vulns": []map[string]any{{"id": "OSV-R92-7D"}}}}})
				return
			}
			r92SentGets.Add(1)
			fx := "*"
			if r92SentFixed.Load() {
				fx = "2.0.0"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "OSV-R92-7D", "summary": "sentinel test",
				"affected": []map[string]any{{
					"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": fx}}}},
				}},
			})
		}))
		defer r92SentSrv.Close()
		r92SentClient := NewOSVClient(r92SentSrv.URL, r92SentSrv.Client())
		_, r92SRep1, err := r92SentClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
		if err != nil || !r92SRep1.Incomplete() {
			t.Fatalf("R92 #7 detail fixed=* = (rep=%+v err=%v), want Incomplete=true", r92SRep1, err)
		}
		r92SentFixed.Store(true)
		_, r92SRep2, err := r92SentClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
		if err != nil || r92SRep2.Incomplete() || r92SentGets.Load() < 2 {
			t.Fatalf("R92 #7 malformed sentinel stayed cached: rep=%+v err=%v gets=%d", r92SRep2, err, r92SentGets.Load())
		}

		// R92 #8: Bare Red Hat ecosystem on RHEL 9.4 must qualify to Red Hat:9 and ignore Red Hat:8 advisories in analysis, carry-forward, and triage.
		r92Rhel9Host := models.Host{ID: "h-r92-rhel9", Hostname: "rhel9", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"}
		r92BareRhelFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r92Rhel8B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R92-8", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:8", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r92Res8 := New(r92Rhel8B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r92Res8.Findings {
			if f.RuleID == RuleCVEPackage {
				t.Fatalf("R92 #8 Red Hat:8 advisory matched bare Red Hat on RHEL 9.4: %+v", f)
			}
		}
		freshTriageNow := time.Now().UTC()
		r92TriageReports := map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		r92Tr8, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92Rhel8B}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R92-8"}, []TriageHostInput{{
			Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r92-8t", HostID: r92Rhel9Host.ID, Facts: models.SnapshotFacts{
				Host: r92BareRhelFacts.Host, Packages: r92BareRhelFacts.Packages, CollectorReports: r92TriageReports,
			}},
		}})
		if err != nil || len(r92Tr8.Hosts) != 1 || r92Tr8.Hosts[0].Verdict != models.VerdictNotAffected {
			t.Fatalf("R92 #8 triage matched Red Hat:8 advisory on RHEL 9.4: resp=%+v err=%v", r92Tr8, err)
		}
		r92Rhel9B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R92-9", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r92Rhel8NarrowB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R92-9", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:8", Introduced: "0", Fixed: "1.0-1"}},
		}}}
		r92Res9a := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8a", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r92Prev9 := make(map[string]models.Finding, 1)
		for _, f := range r92Res9a.Findings {
			if f.RuleID == RuleCVEPackage {
				r92Prev9[f.Fingerprint] = f
			}
		}
		r92Res9b := New(r92Rhel8NarrowB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8b", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r92Res9b, r92BareRhelFacts, r92Prev9, CarryForwardOptions{
			Host: r92Rhel9Host, OSVFailed: r92Res9b.OSVFailed, OSVEvaluated: r92Res9b.OSVEvaluated, OSVUnavailable: r92Res9b.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		r92Kept9 := false
		for _, f := range r92Res9b.Findings {
			if f.RuleID == RuleCVEPackage {
				r92Kept9 = true
			}
		}
		if !r92Kept9 {
			t.Fatalf("R92 #8 revising Red Hat:9 advisory to Red Hat:8 dropped unchanged RHEL 9.4 finding")
		}

		// R92 #9: RPM bundle/triage/OSV matching must preserve exact case (Widget vs widget).
		r92CaseB := (&OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R92-CASE", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"},
				{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "1.0-1"},
			},
		}}}).Indexed()
		r92LowerRpmPkg := models.PackageInfo{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
		r92CaseOut, _, err := r92CaseB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{r92LowerRpmPkg})
		if err != nil || len(r92CaseOut["widget@1.0-1"]) != 0 {
			t.Fatalf("R92 #9 lowercase widget@1.0-1 matched uppercase Widget bounds: out=%+v err=%v", r92CaseOut, err)
		}
		r92TrCase, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92CaseB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R92-CASE"}, []TriageHostInput{{
			Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r92-9t", HostID: r92Rhel9Host.ID, Facts: models.SnapshotFacts{
				Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r92LowerRpmPkg}, CollectorReports: r92TriageReports,
			}},
		}})
		if err != nil || len(r92TrCase.Hosts) != 1 || r92TrCase.Hosts[0].Verdict != models.VerdictNotAffected {
			t.Fatalf("R92 #9 triage conflated Widget and widget on Red Hat:9: resp=%+v err=%v", r92TrCase, err)
		}

		// R92 #12: Missing snapshot and partial packages collector must yield VerdictUnknown, Summary.NotAffected=0, and warnings.
		r92NginxB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R92-12", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r92Tr12 := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92NginxB})
		r92Resp12a, err := r92Tr12.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-12"}, []TriageHostInput{{Host: r85DebHost}})
		if err != nil || r92Resp12a.Hosts[0].Verdict != models.VerdictUnknown || r92Resp12a.Summary.NotAffected != 0 || r92Resp12a.Summary.Unknown != 1 || len(r92Resp12a.Warnings) == 0 {
			t.Fatalf("R92 #12 nil snapshot triage = (resp=%+v err=%v), want unknown/summary.Unknown=1/warning", r92Resp12a, err)
		}
		r92PartialSnap := &models.Snapshot{ID: "s-r92-12p", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
			Host: r85DebFacts.Host,
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: nowHyb},
			},
		}}
		r92Resp12b, err := r92Tr12.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-12"}, []TriageHostInput{{Host: r85DebHost, Snapshot: r92PartialSnap}})
		if err != nil || r92Resp12b.Hosts[0].Verdict != models.VerdictUnknown || r92Resp12b.Summary.NotAffected != 0 || r92Resp12b.Summary.Unknown != 1 || len(r92Resp12b.Warnings) == 0 {
			t.Fatalf("R92 #12 partial packages triage = (resp=%+v err=%v), want unknown/summary.Unknown=1/warning", r92Resp12b, err)
		}

		// R92 #13: Inconclusive-only triage on exposed nginx@4.0.0 must yield VerdictUnknown with no public_unblocked amplifier and no "no patch available" remediation.
		r92BadSemB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R92-13", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
		}}}
		r92ExpF13 := makeR88ToxicFacts(nowHyb, "4.0.0", 120)
		r92Resp13, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92BadSemB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-13"}, []TriageHostInput{{
			Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-13", HostID: r85DebHost.ID, Facts: r92ExpF13},
		}})
		if err != nil || len(r92Resp13.Warnings) == 0 || r92Resp13.Hosts[0].Verdict != models.VerdictUnknown ||
			len(r92Resp13.Hosts[0].Amplifiers) != 0 || strings.Contains(strings.ToLower(r92Resp13.Hosts[0].Remediation), "no distribution patch") {
			t.Fatalf("R92 #13 inconclusive exposed triage = (resp=%+v err=%v), want unknown/no amplifiers/no false patch claim", r92Resp13, err)
		}

		// R92 #14: Unsupported named ecosystem (NuGet) must be inconclusive in bundle and triage (never silent patched).
		r92NugetB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "GHSA-R92-14", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Newtonsoft.Json", Ecosystem: "NuGet", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0.0"}},
		}}}
		_, r92NuRep, err := r92NugetB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "Newtonsoft.Json", Version: "1.0.0-1", Ecosystem: "NuGet"}})
		if err != nil || !r92NuRep.Incomplete() {
			t.Fatalf("R92 #14 NuGet bundle evaluation = (rep=%+v err=%v), want Incomplete=true", r92NuRep, err)
		}
		r92NuResp, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92NugetB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "GHSA-R92-14"}, []TriageHostInput{{
			Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-14", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
				Host: r85DebFacts.Host, Packages: []models.PackageInfo{{Name: "Newtonsoft.Json", Version: "1.0.0-1", Ecosystem: "NuGet"}},
				CollectorReports: r90F1.CollectorReports,
			}},
		}})
		if err != nil || r92NuResp.Hosts[0].Verdict != models.VerdictUnknown || len(r92NuResp.Warnings) == 0 {
			t.Fatalf("R92 #14 NuGet triage = (resp=%+v err=%v), want VerdictUnknown + warning", r92NuResp, err)
		}

		// R92 #15: Malformed offline intervals (empty explicit version, introduced>fixed, fixed+last_affected) must report Incomplete=true.
		for _, tc := range []struct {
			name string
			aff  models.AdvisoryAffectedPackage
		}{
			{"empty_explicit_version", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Versions: []string{""}}},
			{"inverted_introduced_fixed", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Introduced: "3.0.0", Fixed: "2.0.0"}},
			{"both_fixed_and_last_affected", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0.0", LastAffected: "1.0.0"}},
		} {
			bMalf := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
				ID: "DSA-R92-15-" + tc.name, Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{tc.aff},
			}}}
			_, repMalf, err := bMalf.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "nginx", Version: "1.0.1", Ecosystem: "Debian:12"}})
			if err != nil || !repMalf.Incomplete() {
				t.Fatalf("R92 #15 %s = (rep=%+v err=%v), want Incomplete=true", tc.name, repMalf, err)
			}
		}

		// R92 #16: Non-string comparator fields in JSON-shaped advisory_fixes must be rejected by kernelReplacementSatisfiesPriorFix.
		for _, badComp := range []any{[]any{"semver"}, true} {
			fBadComp := models.Finding{
				RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9216"},
				Evidence: map[string]any{
					"advisory_fixes": []any{map[string]any{
						"advisory_id": "CVE-2026-9216", "ecosystem": "Red Hat:9", "package_name": "widget",
						"required_fixed_version": "2.0.0", "comparator": badComp,
					}},
				},
			}
			if kernelReplacementSatisfiesPriorFix(fBadComp, "CVE-2026-9216", []models.PackageInfo{{Version: "2.0.0-1"}}, "Red Hat:9") {
				t.Fatalf("R92 #16 non-string comparator %#v downgraded to native comparison", badComp)
			}
		}

		// R92 #18: Invalidating fix proof must also clear stale fix_available and definitive remediation.
		r92NoFixB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-9100", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: r89Signed27.Name, Ecosystem: "Debian:12", Introduced: "0"}},
		}}}
		r92NoFixRes := New(r92NoFixB).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r92-18", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r92NoFixRes, r90RevFacts2, r90RevPrev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r92NoFixRes.OSVFailed, OSVEvaluated: r92NoFixRes.OSVEvaluated, OSVUnavailable: r92NoFixRes.OSVUnavailable,
			KernelQuerySucceeded: r92NoFixRes.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r92NoFixRes.Findings {
			if f.RuleID == RuleCVEPackage && f.Evidence["package"] == r89Signed27.Name {
				if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
					t.Fatalf("R92 #18 invalidated fix proof retained stale fix_available/remediation: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
				}
			}
		}

		// R92 #19: Inclusive last_affected must not be exposed as FixedVersion or "already patched (>= 1.0.0)".
		r92LastAffB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R92-19", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", LastAffected: "1.0.0"}},
		}}}
		r92Resp19, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92LastAffB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-19"}, []TriageHostInput{{
			Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-19", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
				Host: r85DebFacts.Host, Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: r92TriageReports,
			}},
		}})
		if err != nil || len(r92Resp19.Hosts) != 1 || r92Resp19.Hosts[0].Verdict != models.VerdictNotAffected ||
			len(r92Resp19.Hosts[0].MatchedAssets) != 1 || r92Resp19.Hosts[0].MatchedAssets[0].FixedVersion != "" ||
			!strings.Contains(strings.Join(r92Resp19.Hosts[0].Reasons, " "), "newer than the last affected version") {
			t.Fatalf("R92 #19 last_affected triage = (resp=%+v err=%v), want empty FixedVersion + newer than last affected", r92Resp19, err)
		}

		// R93 #4 & #21: Empty paginated responses invalidate unmatched carried fix proof; fresh/merged paginated positives clear definitive fix claims.
		r93PagEmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"next_page_token":"page-2","vulns":[]}]}`))
		}))
		defer r93PagEmptySrv.Close()
		r93W1Pkg := models.PackageInfo{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
		r93RhelFacts := models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r93W1Pkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r93Prev4 := map[string]models.Finding{
			Fingerprint(r92Rhel9Host.ID, RuleCVEPackage, "package", "widget", "red hat:9"): {
				Fingerprint: Fingerprint(r92Rhel9Host.ID, RuleCVEPackage, "package", "widget", "red hat:9"),
				RuleID:      RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
				CVEIDs: []string{"CVE-2026-98761"}, RemediationCmd: "sudo dnf upgrade -y Widget",
				Evidence: map[string]any{"package": "Widget", "version": "1.0-1", "ecosystem": "Red Hat:9", "arch": "x86_64", "fixed_version": "2.0-1", "fix_available": true},
			},
		}
		r93Res4 := New(NewOSVClient(r93PagEmptySrv.URL, r93PagEmptySrv.Client())).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-4", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&r93Res4, r93RhelFacts, r93Prev4, CarryForwardOptions{
			Host: r92Rhel9Host, OSVFailed: r93Res4.OSVFailed, OSVEvaluated: r93Res4.OSVEvaluated, ReferenceNow: nowHyb,
		})
		for _, f := range r93Res4.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
					t.Fatalf("R93 #4 unmatched empty paginated carry retained stale fix proof: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
				}
			}
		}

		// R93 #5 & #21: Fresh paginated positive clears definitive patch claims; reconciliation merges lower-severity unseen advisory IDs on same package.
		r93PagPosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"next_page_token":"page-2","vulns":[{"id":"RHSA-R93-5","aliases":["CVE-2026-98762"],"summary":"paginated high","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"Widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0-1"}]}]}]}]}]}`))
		}))
		defer r93PagPosSrv.Close()
		r93Res5 := New(NewOSVClient(r93PagPosSrv.URL, r93PagPosSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-5", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r93Res5.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
					t.Fatalf("R93 #21 fresh paginated positive retained definitive fix claim: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
				}
			}
		}
		CarryForwardUnverifiedFindingsWithOptions(&r93Res5, r93RhelFacts, r93Prev4, CarryForwardOptions{
			Host: r92Rhel9Host, OSVFailed: r93Res5.OSVFailed, OSVEvaluated: r93Res5.OSVEvaluated, ReferenceNow: nowHyb,
		})
		r93Merged5 := false
		for _, f := range r93Res5.Findings {
			if f.RuleID == RuleCVEPackage {
				r93Merged5 = true
				joined := strings.Join(f.CVEIDs, ",")
				if f.Severity != models.SeverityCritical || !strings.Contains(joined, "CVE-2026-98761") || !strings.Contains(joined, "CVE-2026-98762") || f.Evidence["fix_status"] != "unknown" || f.Evidence["fix_available"] != nil {
					t.Fatalf("R93 #5/#21 merged finding = sev=%s cves=%v ev=%+v", f.Severity, f.CVEIDs, f.Evidence)
				}
			}
		}
		if !r93Merged5 {
			t.Fatal("R93 #5 expected merged package finding")
		}

		// R93 #7 & #29: Manager-alias ecosystems (rpm/dnf/yum) on RHEL 9.4, collector-produced Red Hat on Rocky/CentOS/AlmaLinux 9.4, and Rocky/Amazon Linux normalization.
		for _, tc := range []struct {
			name, distro, dver, eco, mgr, wantEco string
		}{
			{"rhel_rpm_alias", "rhel", "9.4", "rpm", "rpm", "Red Hat:9"},
			{"rhel_dnf_alias", "rhel", "9.4", "dnf", "dnf", "Red Hat:9"},
			{"rhel_yum_alias", "rhel", "9.4", "yum", "yum", "Red Hat:9"},
			{"rocky_collector_rh", "rocky", "9.4", "Red Hat", "rpm", "Red Hat:9"},
			{"centos_collector_rh", "centos", "9.4", "Red Hat", "rpm", "Red Hat:9"},
			{"alma_collector_rh", "almalinux", "9.4", "Red Hat", "rpm", "Red Hat:9"},
			{"rocky_mgr_only", "rocky", "9.4", "", "rpm", "Rocky Linux:9"},
			{"amazon_mgr_only", "amzn", "2023", "", "rpm", "Amazon Linux:2023"},
		} {
			gotEco := NormalizeHostPackageEcosystem(models.PackageInfo{Name: "Widget", Version: "1.0-1", Ecosystem: tc.eco, Manager: tc.mgr}, models.HostMetadata{Distro: tc.distro, DistroVersion: tc.dver})
			if gotEco != tc.wantEco {
				t.Fatalf("R93 #7/#29 %s NormalizeHostPackageEcosystem = %q, want %q", tc.name, gotEco, tc.wantEco)
			}
			if _, ok := comparePackageVersionStrict(gotEco, "1.0-1", "2.0-1"); !ok {
				t.Fatalf("R93 #29 %s comparator unsupported for %q", tc.name, gotEco)
			}
		}

		// R93 #8: Debian 12 manager-only dpkg inventory must query Debian:12, not Ubuntu:12.
		r93DebHost := models.Host{ID: "h-r93-deb", Hostname: "deb12", OS: "linux", Distro: "debian", DistroVersion: "12"}
		r93DebBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R93-8", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r93DebFacts := models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0-1", Manager: "dpkg"}},
			CollectorReports: r92TriageReports,
		}
		r93DebRes := New(r93DebBundle).AnalyzeWithOptions(context.Background(), "ws", r93DebHost, models.Snapshot{ID: "s-r93-8", HostID: r93DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93DebFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r93DebFound := false
		for _, f := range r93DebRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r93DebFound = true
			}
		}
		if !r93DebFound {
			t.Fatalf("R93 #8 Debian 12 manager-only dpkg missed Debian:12 advisory: %+v", r93DebRes.Findings)
		}

		// R93 #9, #10, #11, #12: Live GetAdvisory RPM exact-case dedup, case-distinct selector override, invalid sentinels, and inverted/empty OSV ranges.
		r93AdvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/vulns/RHSA-R93-9":
				_, _ = w.Write([]byte(`{"id":"RHSA-R93-9","summary":"case dedup","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"Widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}]},{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}]}]}`))
			case "/v1/vulns/RHSA-R93-11":
				_, _ = w.Write([]byte(`{"id":"RHSA-R93-11","summary":"bad sentinel","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-1"},{"fixed":"0"}]}]}]}`))
			case "/v1/querybatch":
				_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"RHSA-R93-12","summary":"inverted","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.0-1"},{"fixed":"2.0-1"}]}]}]}]}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer r93AdvSrv.Close()
		r93OSVCl := NewOSVClient(r93AdvSrv.URL, r93AdvSrv.Client())
		r93TrEng := NewTriageEngine(TriageOptions{OSV: r93OSVCl})
		r93LowerFacts := models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
			},
		}
		if resp9, err := r93TrEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-9"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: r93LowerFacts}}}); err != nil || len(resp9.Hosts) != 1 || resp9.Hosts[0].Verdict != models.VerdictPresentMitigated {
			t.Fatalf("R93 #9 live RPM case dedup dropped lowercase widget: resp=%+v err=%v", resp9, err)
		}
		if resp11, err := r93TrEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-11"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: r93LowerFacts}}}); err != nil || len(resp11.Hosts) != 1 || resp11.Hosts[0].Verdict != models.VerdictUnknown || len(resp11.Warnings) == 0 {
			t.Fatalf("R93 #11 invalid fixed:0 sentinel returned non-unknown: resp=%+v err=%v", resp11, err)
		}
		r93BatchOut12, r93Rep12, err := r93OSVCl.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0-1", Ecosystem: "Red Hat:9", Manager: "rpm"}})
		if err != nil || !r93Rep12.Incomplete() || len(r93BatchOut12) != 0 {
			t.Fatalf("R93 #12 inverted range returned complete result: out=%+v rep=%+v err=%v", r93BatchOut12, r93Rep12, err)
		}
		r93UpperB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RHSA-R93-10", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		if resp10, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93UpperB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-10", Package: "widget", VersionLT: "1.0-1"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r93W1Pkg}, CollectorReports: r93LowerFacts.CollectorReports,
		}}}}); err != nil || len(resp10.Hosts) != 1 || resp10.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R93 #10 lowercase selector rewrote uppercase Widget RPM bounds: resp=%+v err=%v", resp10, err)
		}

		// R93 #13, #14, #15, #26, #27, #28: Triage authority, zero-selector unknown, per-asset exposure isolation, version list order, container inconclusive remediation, and partial runtime claims.
		r93WidB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R93-13", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r93Triage13 := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93WidB})
		for _, tc := range []struct {
			name  string
			facts models.SnapshotFacts
		}{
			{"partial_patched", models.SnapshotFacts{
				Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusPartial, Authoritative: false}},
			}},
			{"stale_30d", models.SnapshotFacts{
				Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow.Add(-30 * 24 * time.Hour)}},
			}},
			{"legacy_other", models.SnapshotFacts{
				Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			}},
			{"partial_container_pkgs", models.SnapshotFacts{
				Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "app:1", State: "running"}}},
				CollectorReports: map[string]models.CollectorReport{
					"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
					"container_packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: freshTriageNow},
				},
			}},
		} {
			resp, err := r93Triage13.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-13"}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: tc.facts}}})
			if err != nil || len(resp.Hosts) != 1 || resp.Hosts[0].Verdict != models.VerdictUnknown || len(resp.Warnings) == 0 {
				t.Fatalf("R93 #13 %s returned non-unknown: resp=%+v err=%v", tc.name, resp, err)
			}
		}
		if resp14p, err := NewTriageEngine(TriageOptions{OfflineOnly: true}).Evaluate(context.Background(), models.TriageRequest{Port: 42}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{"ports": {Status: models.CollectorStatusPartial, Authoritative: false}},
		}}}}); err != nil || len(resp14p.Hosts) != 1 || resp14p.Hosts[0].Verdict != models.VerdictUnknown || len(resp14p.Warnings) == 0 {
			t.Fatalf("R93 #14 partial port selector returned non-unknown: resp=%+v err=%v", resp14p, err)
		}
		r93EmptyAdvB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "CVE-2026-9314", Severity: models.SeverityHigh, Summary: "empty"}}}
		if resp14e, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93EmptyAdvB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9314"}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: r93DebFacts}}}); err != nil || len(resp14e.Hosts) != 1 || resp14e.Hosts[0].Verdict != models.VerdictUnknown || len(resp14e.Warnings) == 0 {
			t.Fatalf("R93 #14 empty advisory returned non-unknown: resp=%+v err=%v", resp14e, err)
		}
		r93SplitB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R93-15", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"},
				{Name: "second", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"},
			},
		}}}
		r93SplitResp, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93SplitB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-15"}, []TriageHostInput{{
			Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Host: r93DebFacts.Host,
				Packages: []models.PackageInfo{
					{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"},
					{Name: "second", Version: "1.0.0", Ecosystem: "Debian:12", Manager: "dpkg"},
				},
				Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 4444, BindAddress: "0.0.0.0", Process: "second", Public: true}},
				Firewall:         models.FirewallPosture{Active: false},
				CollectorReports: r93LowerFacts.CollectorReports,
			}},
		}})
		if err != nil || len(r93SplitResp.Hosts) != 1 || r93SplitResp.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(r93SplitResp.Hosts[0].Amplifiers, "public_unblocked") {
			t.Fatalf("R93 #15 inconclusive asset leaked exposure to confirmed inactive widget: resp=%+v err=%v", r93SplitResp, err)
		}
		r93VerOrderB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R93-26", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Versions: []string{"2.0", ""}}},
		}}}
		if resp26, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93VerOrderB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-26"}, []TriageHostInput{{
			Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: r93LowerFacts.CollectorReports,
			}},
		}}); err != nil || len(resp26.Hosts) != 1 || resp26.Hosts[0].Verdict != models.VerdictUnknown || len(resp26.Warnings) == 0 {
			t.Fatalf("R93 #26 versions:[2.0,\"\"] bypassed inconclusive check: resp=%+v err=%v", resp26, err)
		}
		r93ContIncB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R93-27", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
		}}}
		if resp27, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93ContIncB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-27"}, []TriageHostInput{{
			Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Host:   r93DebFacts.Host,
				Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "deb:12", State: "running"}}},
				ContainerPackages: []models.ContainerPackageInfo{{
					ContainerID: "c1", ContainerName: "web", Image: "deb:12", Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12", Manager: "dpkg",
				}},
			}},
		}}); err != nil || len(resp27.Hosts) != 1 || resp27.Hosts[0].Verdict != models.VerdictUnknown || strings.Contains(resp27.Hosts[0].Remediation, "No distribution patch is available yet") {
			t.Fatalf("R93 #27 inconclusive container triage claimed no patch: resp=%+v err=%v", resp27, err)
		}
		if resp28, err := r93Triage13.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-13"}, []TriageHostInput{{
			Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Host:     r93DebFacts.Host,
				Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
					"processes": {Status: models.CollectorStatusPartial, Authoritative: false},
					"services":  {Status: models.CollectorStatusPartial, Authoritative: false},
					"ports":     {Status: models.CollectorStatusPartial, Authoritative: false},
				},
			}},
		}}); err != nil || len(resp28.Hosts) != 1 || strings.Contains(strings.Join(resp28.Hosts[0].Reasons, " "), "is running but is not reachable") {
			t.Fatalf("R93 #28 partial runtime claimed running/unreachable: resp=%+v err=%v", resp28, err)
		}

		// R93 #18: kernelReplacementSatisfiesPriorFix rejects malformed comparators and incompatible requirement identities.
		r93KRep := []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"}}
		for _, tc := range []struct {
			name string
			ev   map[string]any
		}{
			{"malformed_comp", map[string]any{"fixed_version": "6.1.120", "fix_comparator": []any{"semver"}}},
			{"wrong_pkg", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "second", Ecosystem: "Debian:12", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}},
			{"wrong_arch", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Arch: "arm64", RequiredFixedVersion: "6.1.120-1"}}}},
			{"wrong_release", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:11", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}},
		} {
			if kernelReplacementSatisfiesPriorFix(models.Finding{Evidence: tc.ev}, "DSA-1", r93KRep, "Debian:12") {
				t.Fatalf("R93 #18 %s returned true for invalid kernel replacement proof", tc.name)
			}
		}

		// R93 #19: Adding unrelated package on RHEL 9.4 must not change blank-ecosystem manager-only RPM Widget fingerprint.
		r93Fp1Facts := models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"}},
		}
		r93Fp2Facts := models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{
				{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"},
				{Name: "other", Version: "2.0-1", Arch: "x86_64", Manager: "rpm"},
			},
		}
		r93FpRes1 := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-19-1", HostID: r92Rhel9Host.ID, Facts: r93Fp1Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r93FpRes2 := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-19-2", HostID: r92Rhel9Host.ID, Facts: r93Fp2Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var fp19a, fp19b string
		for _, f := range r93FpRes1.Findings {
			if f.RuleID == RuleCVEPackage {
				fp19a = f.Fingerprint
			}
		}
		for _, f := range r93FpRes2.Findings {
			if f.RuleID == RuleCVEPackage {
				fp19b = f.Fingerprint
			}
		}
		if fp19a == "" || fp19a != fp19b {
			t.Fatalf("R93 #19 unrelated package changed legacy RPM fingerprint: %q vs %q", fp19a, fp19b)
		}

		// R93 #22: Aggregate package evidence must set fix_available=false when any advisory is open-ended and publish strictest scalar when all fixed.
		r93MixFixB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "RHSA-R93-22A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98761"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
			{ID: "RHSA-R93-22B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98762"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0"}}},
		}}
		r93MixRes := New(r93MixFixB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-22m", HostID: r92Rhel9Host.ID, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r93MixRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["fix_available"] != false || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] == nil {
					t.Fatalf("R93 #22 mixed fixable/open-ended evidence = %+v, want fix_available=false, no fixed_version, retained advisory_fixes", f.Evidence)
				}
			}
		}
		r93DualFixB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "RHSA-R93-22C", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98763"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
			{ID: "RHSA-R93-22D", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98764"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3.0-1"}}},
		}}
		r93DualRes := New(r93DualFixB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-22d", HostID: r92Rhel9Host.ID, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r93DualRes.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["fix_available"] != true || f.Evidence["fixed_version"] != "3.0-1" {
					t.Fatalf("R93 #22 dual-fix scalar evidence = %+v, want fix_available=true fixed_version=3.0-1", f.Evidence)
				}
			}
		}

		// R94 #1: Incomplete or omitted PortsCompleteFamilies preserves loaded-library toxic findings during carry-forward.
		for _, tc := range []struct {
			name string
			pcf  *bool
		}{
			{"false_families", func() *bool { b := false; return &b }()},
			{"omitted_families", nil},
		} {
			r94LibCols := makeR91SSLCols(nowHyb)
			r94LibFacts := models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
				Processes:             []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
				LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
				Firewall:              models.FirewallPosture{Active: false},
				CollectorReports:      r94LibCols,
			}
			initRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-1a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94LibFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
			prevMap := make(map[string]models.Finding)
			initHasLibTox := false
			for _, f := range initRes.Findings {
				if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
					prevMap[f.Fingerprint] = f
				}
				if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
					initHasLibTox = true
				}
			}
			if !initHasLibTox {
				t.Fatalf("R94 #1 (%s) initial fixture did not emit loaded-library toxic finding: %+v", tc.name, initRes.Findings)
			}
			nextCols := makeR91SSLCols(nowHyb.Add(time.Minute))
			portsRep := nextCols["ports"]
			portsRep.PortsCompleteFamilies = tc.pcf
			nextCols["ports"] = portsRep
			nextFacts := r94LibFacts
			nextFacts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Process: "other", PID: 999, Public: true}}
			nextFacts.LoadedLibraries = nil
			nextFacts.CollectorReports = nextCols
			nextRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-1b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: nextFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
			CarryForwardUnverifiedFindingsWithOptions(&nextRes, nextFacts, prevMap, CarryForwardOptions{
				Host: r85DebHost, OSVFailed: nextRes.OSVFailed, OSVEvaluated: nextRes.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute),
			})
			keptTox := false
			for _, f := range nextRes.Findings {
				if f.RuleID == RuleToxicPublicService {
					keptTox = true
				}
			}
			if !keptTox {
				t.Fatalf("R94 #1 (%s) resolved loaded-library toxic finding despite incomplete port families", tc.name)
			}
		}

		// R94 #3: Switching loaded library arch between amd64 and i386 with identical multiarch inventory preserves suppression identity.
		r94MultiCols := makeR91SSLCols(nowHyb)
		r94MultiFactsA := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "openssl", Version: "3.0.13", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
			Processes:        []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			LoadedLibraries:  []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: r94MultiCols,
		}
		r94MultiResA := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-3a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94MultiFactsA}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r94MultiPrev := make(map[string]models.Finding)
		var r94Sup []models.Suppression
		r94MultiInitTox := false
		for _, f := range r94MultiResA.Findings {
			if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
				f.Status = models.FindingStatusSuppressed
				f.Suppression = &models.Suppression{HostID: r85DebHost.ID, Fingerprint: f.Fingerprint}
				r94MultiPrev[f.Fingerprint] = f
				r94Sup = append(r94Sup, models.Suppression{HostID: r85DebHost.ID, Fingerprint: f.Fingerprint})
			}
			if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
				r94MultiInitTox = true
			}
		}
		if !r94MultiInitTox {
			t.Fatalf("R94 #3 initial multiarch fixture did not emit loaded-library toxic finding: %+v", r94MultiResA.Findings)
		}
		r94MultiFactsB := r94MultiFactsA
		r94MultiFactsB.LoadedLibraries = []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "i386", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}}
		r94MultiFactsB.CollectorReports = makeR91SSLCols(nowHyb.Add(time.Minute))
		r94MultiResB := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-3b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r94MultiFactsB}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r94MultiResB, r94MultiFactsB, r94MultiPrev, CarryForwardOptions{
			Host: r85DebHost, OSVEvaluated: r94MultiResB.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute),
			Suppressions: r94Sup, ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
		})
		for _, f := range r94MultiResB.Findings {
			if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
				if _, existed := r94MultiPrev[f.Fingerprint]; !existed || f.Status != models.FindingStatusSuppressed {
					t.Fatalf("R94 #3 loaded-arch switch rekeyed or broke suppression: %+v", f)
				}
			}
		}

		// R94 #4 (kernel proof): Reject conflicting aliases, null metadata, sentinel "0", unsupported fix_comparator, and missing replacement manager.
		r94RepPkg := []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		for _, tc := range []struct {
			name string
			ev   map[string]any
			reps []models.PackageInfo
		}{
			{"conflicting_fix_aliases", map[string]any{"advisory_fixes": []any{map[string]any{"advisory_id": "CVE-2026-9404", "ecosystem": "Debian:12", "package_name": "linux-image-6.1.0-27-amd64", "arch": "amd64", "required_fixed_version": "6.1.120-1", "fixed_version": "6.1.130-1"}}}, r94RepPkg},
			{"null_fix_comparator", map[string]any{"fixed_version": "6.1.120-1", "fix_comparator": nil}, r94RepPkg},
			{"null_fix_available", map[string]any{"fixed_version": "6.1.120-1", "fix_available": nil}, r94RepPkg},
			{"sentinel_zero_scalar", map[string]any{"fixed_version": "0"}, r94RepPkg},
			{"sentinel_zero_req", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9404", Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64", RequiredFixedVersion: "0"}}}, r94RepPkg},
			{"unsupported_top_comparator", map[string]any{"fixed_version": "6.1.120-1", "fix_comparator": "bogus"}, r94RepPkg},
			{"missing_replacement_manager_req", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9404", Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}, []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"}}},
			{"missing_replacement_manager_scalar", map[string]any{"manager": "dpkg", "fixed_version": "6.1.120-1"}, []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"}}},
		} {
			if kernelReplacementSatisfiesPriorFix(models.Finding{RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9404"}, Evidence: tc.ev}, "CVE-2026-9404", tc.reps, "Debian:12") {
				t.Fatalf("R94 #4 kernel proof accepted invalid case %s", tc.name)
			}
		}

		// R94 #5: Incomplete matched positives must invalidate stale fix proof with partial inventory OR unscoped DetailFetchFailed.
		r94Fix5B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r94Facts5 := models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion}},
		}
		r94Init5 := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5a", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r94Prev5 := map[string]models.Finding{}
		for _, f := range r94Init5.Findings {
			if f.RuleID == RuleCVEPackage {
				r94Prev5[f.Fingerprint] = f
			}
		}
		r94Part5 := r94Facts5
		r94Part5.CollectorReports = map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}}
		r94ScopedRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"}, Fixed: "2.0"}}},
			report: OSVBatchReport{
				OSVEvaluated:         true,
				UnconsumedPagination: true,
				IncompleteKeys:       map[string]bool{OSVPackageCacheKey(models.PackageInfo{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}): true},
			},
		}
		r94Res5a := New(r94ScopedRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5b", HostID: r85DebHost.ID, Facts: r94Part5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r94Res5a, r94Part5, r94Prev5, CarryForwardOptions{Host: r85DebHost, OSVFailed: r94Res5a.OSVFailed, OSVEvaluated: r94Res5a.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
		for _, f := range r94Res5a.Findings {
			if f.RuleID == RuleCVEPackage && (f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "") {
				t.Fatalf("R94 #5 partial-inv scoped incomplete kept stale fix proof: %+v", f)
			}
		}
		r94UnscopedRep := &r73StubBatchReporter{
			out:    map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"}, Fixed: "2.0"}}},
			report: OSVBatchReport{OSVEvaluated: true, DetailFetchFailed: true},
		}
		r94Res5b := New(r94UnscopedRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5c", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r94Res5b, r94Facts5, r94Prev5, CarryForwardOptions{Host: r85DebHost, OSVFailed: r94Res5b.OSVFailed, OSVEvaluated: r94Res5b.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
		for _, f := range r94Res5b.Findings {
			if f.RuleID == RuleCVEPackage && (f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "") {
				t.Fatalf("R94 #5 unscoped DetailFetchFailed kept stale fix proof: %+v", f)
			}
		}

		// R94 #6: Carrying unfixed A and merging fixed B at the same version must keep fix_available=false and per-advisory fix only for B.
		r94UnfixAB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R94-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9406"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}},
		}}}
		r94FixBB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
			{ID: "DSA-R94-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9406"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0"}}},
			{ID: "DSA-R94-6B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9407"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
		}}
		r94Init6 := New(r94UnfixAB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-6a", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r94Prev6 := map[string]models.Finding{}
		for _, f := range r94Init6.Findings {
			if f.RuleID == RuleCVEPackage {
				r94Prev6[f.Fingerprint] = f
			}
		}
		r94Res6 := New(r94FixBB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-6b", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&r94Res6, r94Facts5, r94Prev6, CarryForwardOptions{Host: r85DebHost, OSVEvaluated: r94Res6.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
		for _, f := range r94Res6.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			if f.Evidence["fix_available"] != false || f.Evidence["fixed_version"] != nil {
				t.Fatalf("R94 #6 merged unfixed A + fixed B invented aggregate fix: %+v", f.Evidence)
			}
			fixes, _, valid := extractPackageFixRequirements(f.Evidence)
			if !valid || len(fixes) == 0 {
				t.Fatalf("R94 #6 missing per-advisory fix for B: %+v", f.Evidence)
			}
			hasB := false
			for _, fx := range fixes {
				if fx.AdvisoryID == "CVE-2026-9406" || fx.AdvisoryID == "DSA-R94-6A" {
					t.Fatalf("R94 #6 invented fix for unfixed A: %+v", fixes)
				}
				if fx.AdvisoryID == "CVE-2026-9407" {
					hasB = true
				}
			}
			if !hasB {
				t.Fatalf("R94 #6 lost per-advisory fix for B: %+v", fixes)
			}
		}

		// R94 #7, #8, #16, #17: Triage current-schema authority, partial Docker, stale runtime, empty Docker + skipped container_packages, and confirmed-asset remediation.
		r94TriageNow := time.Now().UTC()
		r94AdvPkg := models.TriageAdvisory{ID: "CVE-2026-9408", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}}
		r94Eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9408": r94AdvPkg}})
		for _, tc := range []struct {
			name string
			rep  models.CollectorReport
		}{
			{"bad_coverage_ver", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: 99}},
			{"missing_collected_at", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion}},
		} {
			f := models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				CollectorReports:      map[string]models.CollectorReport{"packages": tc.rep},
			}
			resp, err := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f}}})
			if err != nil || len(resp.Hosts) != 1 || resp.Hosts[0].Verdict != models.VerdictUnknown {
				t.Fatalf("R94 #7 triage %s verdict=%+v err=%v, want unknown", tc.name, resp.Hosts, err)
			}
		}
		// Partial Docker must return unknown for package and service selectors; authoritative empty Docker + skipped container_packages returns not_affected.
		completeTrue := true
		r94PartDockerF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
				"docker":   {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		respR94Pkg, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8p", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94PartDockerF}}})
		if respR94Pkg.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R94 #8 partial docker package verdict = %s, want unknown", respR94Pkg.Hosts[0].Verdict)
		}
		respR94Svc, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "nginx"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8s", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94PartDockerF}}})
		if respR94Svc.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R94 #8 partial docker service verdict = %s, want unknown", respR94Svc.Hosts[0].Verdict)
		}
		r94EmptyDockerF := r94PartDockerF
		r94EmptyDockerF.CollectorReports = map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusSkipped, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		respR94EmptyD, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-16", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94EmptyDockerF}}})
		if respR94EmptyD.Hosts[0].Verdict != models.VerdictNotAffected {
			t.Fatalf("R94 #16 authoritative empty docker + skipped container_packages verdict = %s, want not_affected", respR94EmptyD.Hosts[0].Verdict)
		}
		// 24h-stale process/service reports must NOT produce present_mitigated.
		r94StaleRuntime := r94TriageNow.Add(-24 * time.Hour)
		r94StaleF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		respR94Stale, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8r", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94StaleF}}})
		if respR94Stale.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R94 #8 stale 24h process/service report produced present_mitigated: %+v", respR94Stale.Hosts[0])
		}
		// R94 #17: Inconclusive widget + confirmed unfixed other must cite other; inconclusive zero-day container must not recommend redeploy.
		r94MixTriageAdv := models.TriageAdvisory{
			ID: "CVE-2026-9417", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"},
				{Name: "other", Ecosystem: "Debian:12", Introduced: "0"},
			},
		}
		r94MixEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9417": r94MixTriageAdv}})
		r94MixFacts := models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		}
		respR94Mix, _ := r94MixEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9417"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-17a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94MixFacts}}})
		if !strings.Contains(respR94Mix.Hosts[0].Remediation, "other") || strings.Contains(respR94Mix.Hosts[0].Remediation, "widget") {
			t.Fatalf("R94 #17 remediation cited inconclusive widget instead of confirmed other: %q", respR94Mix.Hosts[0].Remediation)
		}
		r94ZDAdv := models.TriageAdvisory{
			ID: "CVE-2026-9418", Source: "zero_day", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}},
		}
		r94ZDEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9418": r94ZDAdv}})
		r94ZDFacts := models.SnapshotFacts{
			Host:              models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "running"}}},
			ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c1", ContainerName: "app", Image: "app:1", Name: "widget", Version: "1.0~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		}
		respR94ZD, _ := r94ZDEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9418"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-17b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94ZDFacts}}})
		if strings.Contains(strings.ToLower(respR94ZD.Hosts[0].Remediation), "rebuild and redeploy") {
			t.Fatalf("R94 #17 inconclusive zero-day container recommended redeploy: %q", respR94ZD.Hosts[0].Remediation)
		}

		// R94 #9: RPM loaded-library attribution, blank-ecosystem osvAffectedPackages dedup, and triage selector override preserve exact case.
		r94RPMFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 310, Public: true}},
			Processes:        []models.ProcessInfo{{PID: 310, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			LoadedLibraries:  []models.LoadedLibrary{{PID: 310, ProcessStart: 54321, PackageName: "widget", Version: "1.0-1", Architecture: "x86_64", SONAME: "libwidget.so.1", Provenance: "verified_package_owner"}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: makeR91SSLCols(nowHyb),
		}
		r94RPMExp := resolveHostPackageExposure(&models.Snapshot{ID: "s-r94-9", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94RPMFacts}, r94RPMFacts, newFirewallIndex(r94RPMFacts.Firewall), nil, nowHyb, "Widget", []models.PackageInfo{r94RPMFacts.Packages[0]})
		if r94RPMExp.loaded || r94RPMExp.exposed {
			t.Fatalf("R94 #9 loaded lowercase widget was attributed to uppercase RPM Widget: %+v", r94RPMExp)
		}
		r94Aff := osvAffectedPackages([]osvAffected{
			{Package: osvAffectedPackage{Name: "Widget", Ecosystem: ""}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}},
			{Package: osvAffectedPackage{Name: "widget", Ecosystem: ""}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}},
		})
		if len(r94Aff) != 2 {
			t.Fatalf("R94 #9 blank-ecosystem osvAffectedPackages collapsed case-distinct entries: %+v", r94Aff)
		}
		r94BlankAdv := &models.TriageAdvisory{
			ID: "CVE-2026-9409", AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "", Introduced: "0", Fixed: "9.0"}},
		}
		r94Q := newTriageQuery(models.TriageRequest{CVEID: "CVE-2026-9409", Package: "widget", VersionLT: "2.0"}, r94BlankAdv)
		for _, tgt := range r94Q.targets {
			if tgt.name == "Widget" {
				for _, r := range tgt.ranges {
					if r.fixed == "2.0" {
						t.Fatalf("R94 #9 lowercase selector overrode uppercase blank-ecosystem target: %+v", r94Q.targets)
					}
				}
			}
		}

		// R94 #10: Manager-only packages without host DistroVersion map to host distro (Debian dpkg / Rocky rpm) in both analyzer and triage.
		r94NoVerDebHost := models.Host{ID: "h-r94-10d", Hostname: "r94-10d", OS: "linux", Distro: "debian", Arch: "amd64"}
		r94NoVerDebFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Manager: "dpkg"}},
		}
		r94NoVerDebB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R94-10D", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9410"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian", Introduced: "0", Fixed: "2.0"}},
		}}}
		r94NoVerDebRes := New(r94NoVerDebB).AnalyzeWithOptions(context.Background(), "ws", r94NoVerDebHost, models.Snapshot{ID: "s-r94-10d", HostID: r94NoVerDebHost.ID, Facts: r94NoVerDebFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r94NoVerDebRes.FindingCounts.High == 0 {
			t.Fatalf("R94 #10 Debian dpkg without DistroVersion produced zero findings: %+v", r94NoVerDebRes.Findings)
		}
		r94NoVerRockyHost := models.Host{ID: "h-r94-10r", Hostname: "r94-10r", OS: "linux", Distro: "rocky", Arch: "x86_64"}
		r94NoVerRockyFacts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rocky", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"}},
		}
		r94NoVerRockyB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "RLSA-R94-10R", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9411"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Rocky Linux", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r94NoVerRockyRes := New(r94NoVerRockyB).AnalyzeWithOptions(context.Background(), "ws", r94NoVerRockyHost, models.Snapshot{ID: "s-r94-10r", HostID: r94NoVerRockyHost.ID, Facts: r94NoVerRockyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r94NoVerRockyRes.FindingCounts.High == 0 {
			t.Fatalf("R94 #10 Rocky rpm without DistroVersion produced zero findings: %+v", r94NoVerRockyRes.Findings)
		}
		r94Triage10 := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{
			"CVE-2026-9410": r94NoVerDebB.Advisories[0],
			"CVE-2026-9411": r94NoVerRockyB.Advisories[0],
		}})
		respR94D10, _ := r94Triage10.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9410"}, []TriageHostInput{{Host: r94NoVerDebHost, Snapshot: &models.Snapshot{ID: "s-r94-10td", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94NoVerDebFacts}}})
		if respR94D10.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R94 #10 triage Debian dpkg without DistroVersion returned not_affected")
		}
		respR94R10, _ := r94Triage10.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9411"}, []TriageHostInput{{Host: r94NoVerRockyHost, Snapshot: &models.Snapshot{ID: "s-r94-10tr", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94NoVerRockyFacts}}})
		if respR94R10.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R94 #10 triage Rocky rpm without DistroVersion returned not_affected")
		}

		// R94 #14: Equivalent distro alias Rocky:9 detailed outcome must match Rocky Linux:9 inventory.
		r94Rocky9Host := models.Host{ID: "h-r94-14", Hostname: "r94-14", OS: "linux", Distro: "rocky", DistroVersion: "9.4", Arch: "x86_64"}
		r94Rocky9Facts := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rocky", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Rocky Linux:9", Manager: "rpm"}},
		}
		r94Rocky9Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{"widget@1.0-1": {{ID: "RLSA-R94-14", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9414"}, Fixed: "2.0-1"}}},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{{
					Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Rocky:9",
					Vulns: []Vulnerability{{ID: "RLSA-R94-14", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9414"}, Fixed: "2.0-1"}},
				}},
			},
		}
		r94Rocky9Res := New(r94Rocky9Rep).AnalyzeWithOptions(context.Background(), "ws", r94Rocky9Host, models.Snapshot{ID: "s-r94-14", HostID: r94Rocky9Host.ID, Facts: r94Rocky9Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r94Rocky9Res.FindingCounts.High == 0 {
			t.Fatalf("R94 #14 Rocky:9 detailed outcome disappeared against Rocky Linux:9 inventory: %+v", r94Rocky9Res.Findings)
		}

		// R95 #2: Carry-forward must reject legacy CoverageVersion=99 and schema-2 observations missing ObservedAt.
		r95BaseF := models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion}},
		}
		r95PrevRes := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r95-2a", HostID: r85DebHost.ID, Facts: r95BaseF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		r95Prev := map[string]models.Finding{}
		for _, f := range r95PrevRes.Findings {
			if f.RuleID == RuleCVEPackage {
				r95Prev[f.Fingerprint] = f
			}
		}
		for _, tc := range []struct {
			name  string
			facts models.SnapshotFacts
		}{
			{"legacy_bad_coverage_ver", models.SnapshotFacts{
				Host:             r95BaseF.Host,
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: 99}},
			}},
			{"schema2_missing_observed_at", models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  r95BaseF.Host,
				CollectorReports: map[string]models.CollectorReport{"packages": {
					Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion,
					Observation: &models.Observation{State: models.ObservationStatePresent},
				}},
			}},
		} {
			emptyRes := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r95-2b-" + tc.name, HostID: r85DebHost.ID, Facts: tc.facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
			CarryForwardUnverifiedFindingsWithOptions(&emptyRes, tc.facts, r95Prev, CarryForwardOptions{Host: r85DebHost, OSVEvaluated: true, ReferenceNow: nowHyb.Add(time.Minute)})
			if emptyRes.FindingCounts.High == 0 {
				t.Fatalf("R95 #2 %s dropped prior CVE finding during carry-forward: %+v", tc.name, emptyRes.Findings)
			}
		}

		// R95 #3, #4, #6, #7: Triage partial Docker with running container, stale exited container, 24h-stale listener, and RPM Widget reachability with lowercase widget loaded.
		r95RunPartDockerF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "running"}}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		respR95PartD, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-3", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95RunPartDockerF}}})
		if respR95PartD.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R95 #3 running container + partial docker yielded %s, want unknown", respR95PartD.Hosts[0].Verdict)
		}
		r95StaleExitedF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "exited"}}},
			ContainerPackages:     []models.ContainerPackageInfo{{ContainerID: "c1", ContainerName: "app", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		respR95Exited, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-4", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StaleExitedF}}})
		if respR95Exited.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R95 #4 stale docker exited container produced present_mitigated: %+v", respR95Exited.Hosts[0])
		}
		r95StalePortF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "widget", PID: 400, Public: true}},
			Processes:             []models.ProcessInfo{{PID: 400, Comm: "widget", Exe: "/usr/bin/widget"}},
			Firewall:              models.FirewallPosture{Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		respR95Port, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-6", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
		if respR95Port.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(respR95Port.Hosts[0].Amplifiers, "public_unblocked") {
			t.Fatalf("R95 #6 24h-stale listener yielded exploitable_now/public_unblocked: %+v", respR95Port.Hosts[0])
		}
		respR95PortQ, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Port: 443}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-6b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
		if respR95PortQ.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(respR95PortQ.Hosts[0].Amplifiers, "public_unblocked") {
			t.Fatalf("R95 #6 port-selector 24h-stale listener yielded exploitable_now/public_unblocked: %+v", respR95PortQ.Hosts[0])
		}
		// R95 #7: Querying RPM Widget when only lowercase widget is installed and loaded must NOT return Reachable.
		r95LowerOnlyRPM := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 310, Public: true}},
			Processes:             []models.ProcessInfo{{PID: 310, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 310, ProcessStart: 54321, PackageName: "widget", Version: "1.0-1", Architecture: "x86_64", SONAME: "libwidget.so.1", Provenance: "verified_package_owner"}},
			Firewall:              models.FirewallPosture{Active: false},
			CollectorReports:      makeR91SSLCols(r94TriageNow),
		}
		r95RPMWidgetAdv := models.TriageAdvisory{ID: "RHSA-R95-7", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}}
		r95RPMEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"RHSA-R95-7": r95RPMWidgetAdv}})
		respR95Reach, _ := r95RPMEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R95-7"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r95-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95LowerOnlyRPM}}})
		if respR95Reach.Hosts[0].Verdict != models.VerdictNotAffected || (respR95Reach.Hosts[0].Reachability != nil && respR95Reach.Hosts[0].Reachability.State == models.Reachable) {
			t.Fatalf("R95 #7 RPM Widget with only lowercase widget loaded returned verdict=%s reach=%+v", respR95Reach.Hosts[0].Verdict, respR95Reach.Hosts[0].Reachability)
		}

		// R95 #5: Wildcard lowercase widget advisory must NOT report coverage for uppercase RPM Widget in indexed or unindexed bundles.
		r95WildLowerB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "ADV-R95-5", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r95UpperRPMPkg := models.PackageInfo{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
		if r95WildLowerB.CoversPackageEcosystem(r95UpperRPMPkg) || r95WildLowerB.Indexed().CoversPackageEcosystem(r95UpperRPMPkg) {
			t.Fatalf("R95 #5 wildcard lowercase widget falsely covered uppercase RPM Widget")
		}

		// R96 #5: Rejected container identity, duplicate container names, or empty container state must NOT produce present_mitigated.
		for _, tc := range []struct {
			name       string
			containers []models.DockerContainer
			contPkgs   []models.ContainerPackageInfo
		}{
			{"rejected_prefix", []models.DockerContainer{{ID: "abcdef111111", Name: "one", Image: "app:1", State: "running"}, {ID: "abcdef222222", Name: "two", Image: "app:1", State: "running"}}, []models.ContainerPackageInfo{{ContainerID: "abcdef", ContainerName: "one", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
			{"duplicate_names", []models.DockerContainer{{ID: "c11111111111", Name: "dup", Image: "app:1", State: "exited"}, {ID: "c22222222222", Name: "dup", Image: "app:1", State: "running"}}, []models.ContainerPackageInfo{{ContainerID: "c11111111111", ContainerName: "dup", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
			{"empty_state", []models.DockerContainer{{ID: "c33333333333", Name: "empty", Image: "app:1", State: ""}}, []models.ContainerPackageInfo{{ContainerID: "c33333333333", ContainerName: "empty", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
		} {
			f96 := models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				Docker:                models.DockerPosture{Available: true, Containers: tc.containers},
				ContainerPackages:     tc.contPkgs,
				CollectorReports: map[string]models.CollectorReport{
					"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
			resp96, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-5-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f96}}})
			if resp96.Hosts[0].Verdict == models.VerdictPresentMitigated {
				t.Fatalf("R96 #5 %s produced present_mitigated: %+v", tc.name, resp96.Hosts[0])
			}
		}

		// R96 #6: Unavailable/errored ports reports must not yield exploitable_now, and 24h-stale sockets must not confirm running services.
		for _, tc := range []struct {
			name string
			rep  models.CollectorReport
		}{
			{"unavailable_ports", models.CollectorReport{Status: models.CollectorStatusUnavailable, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
			{"errored_ports", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: false, Error: "netlink failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
		} {
			f96p := r95StalePortF
			f96p.CollectorReports = map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     tc.rep,
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			}
			resp96p, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-6-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f96p}}})
			if resp96p.Hosts[0].Verdict == models.VerdictExploitableNow {
				t.Fatalf("R96 #6 %s yielded exploitable_now: %+v", tc.name, resp96p.Hosts[0])
			}
		}
		resp96StaleSvc, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-6s", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
		if resp96StaleSvc.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(resp96StaleSvc.Hosts[0].Amplifiers, "public_unblocked") {
			t.Fatalf("R96 #6 24h-stale service socket yielded exploitable_now/public_unblocked: %+v", resp96StaleSvc.Hosts[0])
		}
		for _, reason := range resp96StaleSvc.Hosts[0].Reasons {
			if strings.Contains(reason, "asset is running") {
				t.Fatalf("R96 #6 24h-stale service socket confirmed running service: %v", resp96StaleSvc.Hosts[0].Reasons)
			}
		}

		// R96 #7: Schema-2 loaded_libraries observation missing ObservedAt must not yield Reachable or complete coverage.
		r96ReachF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"loaded_libraries": {
					Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
					Observation: &models.Observation{State: models.ObservationStatePresent},
				},
			},
		}
		r96Dec := EvaluateReachability(ReachabilityRequest{
			Snapshot:    &models.Snapshot{ID: "s-r96-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r96ReachF},
			PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow,
		})
		if r96Dec.State == models.Reachable || r96Dec.Coverage == models.ReachabilityCoverageComplete {
			t.Fatalf("R96 #7 missing schema-2 library observation timestamp returned reachable/complete: %+v", r96Dec)
		}

		// R97 #1: Facts schema 0 + ports report schema 2 with omitted family coverage must preserve existing sensitive-port finding.
		r97PortFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: 0,
			Host:                  models.HostMetadata{Hostname: "r97-port-host", OS: "linux", IPs: []string{"203.0.113.10"}},
			Firewall:              models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r97PrevPort := models.Finding{
			ID: "f-r97-port", HostID: r85DebHost.ID, RuleID: RuleExposureSensitive, Category: models.CategoryExposure,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Port: 3306,
			Fingerprint: Fingerprint(r85DebHost.ID, RuleExposureSensitive, "port", "3306", "tcp"),
			Evidence:    map[string]any{"port": 3306, "protocol": "tcp"},
		}
		r97PortRes := AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(&r97PortRes, r97PortFacts, map[string]models.Finding{r97PrevPort.Fingerprint: r97PrevPort}, CarryForwardOptions{
			Host: r85DebHost, ReferenceNow: r94TriageNow, CheckFreshness: true,
		})
		if len(r97PortRes.Findings) != 1 || r97PortRes.Findings[0].Fingerprint != r97PrevPort.Fingerprint {
			t.Fatalf("R97 #1 facts schema 0 + ports schema 2 omitted families dropped sensitive-port finding: %+v", r97PortRes.Findings)
		}

		// R97 #5: Facts schema 0 + packages report schema 2 with present observation missing ObservedAt must yield unknown (not not_affected).
		r97TriageObsF := models.SnapshotFacts{
			EvidenceSchemaVersion: 0,
			Host:                  models.HostMetadata{Hostname: "r97-5", OS: "linux", Distro: "debian", DistroVersion: "12"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {
					Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow,
					CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
					Observation: &models.Observation{State: models.ObservationStatePresent},
				},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-5", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97TriageObsF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R97 #5 report schema-2 missing ObservedAt returned %q, want unknown", resp.Hosts[0].Verdict)
		}

		// R97 #7: Fresh Docker with container state "unknown", unavailable container_packages, no host pkg -> unknown (not not_affected).
		r97UnkCtrF := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "r97-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker: models.DockerPosture{
				Available:  true,
				Containers: []models.DockerContainer{{ID: "c-unk", Name: "app", State: "unknown", Image: "app:1"}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnkCtrF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R97 #7 unknown-state container with unavailable container_packages returned %q, want unknown", resp.Hosts[0].Verdict)
		}

		// R97 #8: Unattributed container package (blank ID/name) must never yield present_mitigated or assert host runtime.
		r97UnattrRunF := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "r97-8a", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker: models.DockerPosture{
				Available:  true,
				Containers: []models.DockerContainer{{ID: "c-app", Name: "app", State: "running", Image: "app:1"}},
			},
			ContainerPackages: []models.ContainerPackageInfo{{Image: "app:1", Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-8a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnattrRunF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R97 #8 unattributed container pkg with running container yielded present_mitigated: %+v", resp.Hosts[0])
		}
		r97UnattrEmptyF := r97UnattrRunF
		r97UnattrEmptyF.Docker = models.DockerPosture{Available: true}
		resp97UnattrEmpty, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-8b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnattrEmptyF}}})
		if resp97UnattrEmpty.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(resp97UnattrEmpty.Hosts[0].Reasons, "\n"), "actively running on the host") {
			t.Fatalf("R97 #8 unattributed container pkg with empty docker asserted host runtime or mitigated: %+v", resp97UnattrEmpty.Hosts[0])
		}

		// R97 #9: Stale/errored socket, carried process, or patched container sibling must NOT confirm host runtime.
		stale25h := r94TriageNow.Add(-25 * time.Hour)
		for _, tc := range []struct {
			name  string
			facts models.SnapshotFacts
		}{
			{
				name: "stale_socket",
				facts: models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "r97-9a", OS: "linux", Distro: "debian", DistroVersion: "12"},
					Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
					Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8080, Process: "widget"}},
					CollectorReports: map[string]models.CollectorReport{
						"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
					},
				},
			},
			{
				name: "errored_socket",
				facts: models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "r97-9b", OS: "linux", Distro: "debian", DistroVersion: "12"},
					Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
					Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8080, Process: "widget"}},
					CollectorReports: map[string]models.CollectorReport{
						"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"ports":     {Status: models.CollectorStatusPartial, Error: "ss failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					},
				},
			},
			{
				name: "carried_process",
				facts: models.SnapshotFacts{
					Host:      models.HostMetadata{Hostname: "r97-9c", OS: "linux", Distro: "debian", DistroVersion: "12"},
					Packages:  []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
					Processes: []models.ProcessInfo{{PID: 50, Comm: "widget", Args: "/usr/bin/widget"}},
					CollectorReports: map[string]models.CollectorReport{
						"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"processes": {
							Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
							Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow},
						},
						"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					},
				},
			},
			{
				name: "patched_container_sibling",
				facts: models.SnapshotFacts{
					Host:              models.HostMetadata{Hostname: "r97-9d", OS: "linux", Distro: "debian", DistroVersion: "12"},
					Packages:          []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
					Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-patch", Name: "app", State: "running", Image: "app:2"}}},
					ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c-patch", ContainerName: "app", Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
					CollectorReports: map[string]models.CollectorReport{
						"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
						"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					},
				},
			},
		} {
			resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-9-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: tc.facts}}})
			if strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "actively running on the host") {
				t.Fatalf("R97 #9 %s falsely confirmed host runtime: %v", tc.name, resp.Hosts[0].Reasons)
			}
		}

		// R97 #10: Missing legacy runtime reports or empty service ActiveState must not yield present_mitigated; stale service/docker must not confirm running.
		r97MissLegacyF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-10a", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97MissLegacyF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R97 #10 missing legacy runtime reports yielded present_mitigated: %+v", resp.Hosts[0])
		}
		r97BlankSvcF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-10b", OS: "linux"},
			Services: []models.ServiceInfo{{Unit: "widget.service", ActiveState: ""}},
			CollectorReports: map[string]models.CollectorReport{
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97BlankSvcF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R97 #10 blank service ActiveState yielded present_mitigated: %+v", resp.Hosts[0])
		}
		r97StaleSvcF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-10c", OS: "linux"},
			Services: []models.ServiceInfo{{Unit: "widget.service", ActiveState: "active"}},
			CollectorReports: map[string]models.CollectorReport{
				"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleSvcF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "asset is running") {
			t.Fatalf("R97 #10 stale service confirmed running: %v", resp.Hosts[0].Reasons)
		}
		r97StaleDockerF := models.SnapshotFacts{
			Host:   models.HostMetadata{Hostname: "r97-10d", OS: "linux"},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-stale", Name: "web", Image: "nginx:1.0", State: "running"}}},
			CollectorReports: map[string]models.CollectorReport{
				"docker": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Image: "nginx:1.0"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10d", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleDockerF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "asset is running") {
			t.Fatalf("R97 #10 stale docker confirmed running: %v", resp.Hosts[0].Reasons)
		}

		// R97 #11: Schema-2 ports/firewall missing ObservedAt must block listening/exposed promotion; errored complete reports must block not_observed+complete while partial positive stays reachable.
		r97ReachPromoF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 220, Process: "nginx", Public: true}},
			Firewall:              models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent}},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent}},
			},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r97-11a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97ReachPromoF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.HighestStage == models.ReachabilityStageListening || dec.HighestStage == models.ReachabilityStageExposed {
			t.Fatalf("R97 #11 schema-2 ports/firewall missing ObservedAt promoted reachability stage: %+v", dec)
		}
		r97ReachErrF := r97ReachPromoF
		r97ReachErrF.LoadedLibraries = nil
		r97ReachErrF.CollectorReports = map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, Error: "dpkg warn", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "proc read failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r97-11b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97ReachErrF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.NotObserved || dec.Coverage == models.ReachabilityCoverageComplete {
			t.Fatalf("R97 #11 errored complete reports yielded not_observed/complete: %+v", dec)
		}

		// R97 #12: 24h-stale firewall observation or stale host IP report must qualify exposure scope; stale deny evidence must not assert blocking.
		r97ScopeSock := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}
		r97StaleFWObsF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-12a", IPs: []string{"203.0.113.10"}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}}},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {
					Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
					Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &stale25h},
				},
			},
		}
		if sc := classifyExposureScope(r97ScopeSock, models.Host{}, r97StaleFWObsF, newFirewallIndex(r97StaleFWObsF.Firewall), r94TriageNow, true); sc != ExposureScopeUnverifiedFirewall {
			t.Fatalf("R97 #12 24h-stale firewall observation scope = %q, want unverified_firewall", sc)
		}
		r97StaleHostF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-12b", IPs: []string{"203.0.113.10"}},
			Firewall: r97StaleFWObsF.Firewall,
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if sc := classifyExposureScope(r97ScopeSock, models.Host{}, r97StaleHostF, newFirewallIndex(r97StaleHostF.Firewall), r94TriageNow, true); sc != ExposureScopeMissingIPInventory {
			t.Fatalf("R97 #12 stale host IP inventory scope = %q, want missing_ip_inventory", sc)
		}
		r97StaleDenyF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r97-12c", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"203.0.113.10"}},
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "widget", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-12c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleDenyF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "host firewall blocks or restricts inbound access") {
			t.Fatalf("R97 #12 stale deny firewall evidence asserted firewall blocking: %v", resp.Hosts[0].Reasons)
		}

		// R97 #14 (Gate 3 fingerprint stability): Unambiguous single-package Fedora 40, CentOS, Rocky, and Debian PPA preserve legacy fingerprints.
		r97WildB := &OfflineBundle{
			GeneratedAt: r94TriageNow,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R97-14", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "0", Fixed: "2.0"}},
			}},
		}
		r97WildClient := NewOSVClient("http://127.0.0.1:1", nil)
		r97WildClient.SetOfflineBundle(r97WildB, true)
		for _, tc := range []struct {
			name      string
			host      models.Host
			pkg       models.PackageInfo
			wantFPEco string
		}{
			{"fedora40_rpm_empty_eco", models.Host{ID: "h-fed40", Distro: "fedora", DistroVersion: "40"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
			{"centos9_rpm_empty_eco", models.Host{ID: "h-cen9", Distro: "centos", DistroVersion: "9"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
			{"rocky9_rpm_empty_eco", models.Host{ID: "h-rock9", Distro: "rocky", DistroVersion: "9"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
			{"debian_ppa_raw_eco", models.Host{ID: "h-ppa12", Distro: "debian", DistroVersion: "12"}, models.PackageInfo{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}, "debian:12"},
		} {
			f14 := models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: tc.host.ID, OS: "linux", Distro: tc.host.Distro, DistroVersion: tc.host.DistroVersion},
				Packages: []models.PackageInfo{tc.pkg},
			}
			res14 := New(r97WildClient).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, tc.host, models.Snapshot{ID: "s-r97-14-" + tc.name, HostID: tc.host.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f14}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
			cves14 := ruleFindings(res14.Findings, RuleCVEPackage)
			wantFP := Fingerprint(tc.host.ID, RuleCVEPackage, "package", "widget", tc.wantFPEco)
			if len(cves14) != 1 || cves14[0].Fingerprint != wantFP {
				t.Fatalf("R97 #14 %s fingerprint = %+v, want legacy %s", tc.name, cves14, wantFP)
			}
		}

		// R98 #2: Facts schema 0 + FIM report schema 2 + resource obs schema 1 absent missing ObservedAt must NOT resolve preload finding.
		r98PreloadPrev := models.Finding{
			ID: "f-r98-fim", HostID: r85DebHost.ID, RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Fingerprint: Fingerprint(r85DebHost.ID, RuleFIMLdSoPreloadPresent, ldSoPreloadPath),
			Evidence:    map[string]any{"path": ldSoPreloadPath},
		}
		r98FIMFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: 0,
			FIM: []models.FIMEntry{{
				Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found",
				Observation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion},
			}},
			CollectorReports: map[string]models.CollectorReport{
				"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion},
			},
		}
		r98FIMRes := AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(&r98FIMRes, r98FIMFacts, map[string]models.Finding{r98PreloadPrev.Fingerprint: r98PreloadPrev}, CarryForwardOptions{
			Host: r85DebHost, ReferenceNow: r94TriageNow, CheckFreshness: true,
		})
		if len(r98FIMRes.Findings) != 1 || r98FIMRes.Findings[0].Fingerprint != r98PreloadPrev.Fingerprint {
			t.Fatalf("R98 #2 missing FIM resource ObservedAt resolved preload finding: %+v", r98FIMRes.Findings)
		}

		// R98 #5 & #13 & #14: Fresh package with copied port/process must not claim verified running/exposed; carried web port & stale firewall denial must qualify titles.
		r98NginxB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R98-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9805"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r98NginxCli := NewOSVClient("http://127.0.0.1:1", nil)
		r98NginxCli.SetOfflineBundle(r98NginxB, true)
		r98CarriedDetail := models.FormatCarriedInventoryDetail("s-prev-98", r94TriageNow.Add(-time.Minute))
		r98FreshPkgStalePortF := models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "r98-5", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"203.0.113.10"}},
			Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			Processes: []models.ProcessInfo{{PID: 77, Comm: "nginx", Args: "nginx: master"}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow, Detail: r98CarriedDetail}},
				"processes": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow, Detail: r98CarriedDetail}},
			},
		}
		r98Res5 := New(r98NginxCli).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, r85DebHost, models.Snapshot{ID: "s-r98-5", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98FreshPkgStalePortF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		for _, f := range r98Res5.Findings {
			if f.RuleID == RuleCVEPackage && (f.Evidence["running"] == true || f.Evidence["exposed"] == true) {
				t.Fatalf("R98 #5 fresh cve-pkg inherited stale port/process as verified running/exposed: %+v", f.Evidence)
			}
			if f.RuleID == RuleExposurePublicPort && strings.Contains(strings.ToLower(f.Title), "exposed to the internet") {
				t.Fatalf("R98 #13 carried web port 443 claimed confirmed internet exposure: %q", f.Title)
			}
		}
		r98StaleDenyF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r98-14", OS: "linux", IPs: []string{"203.0.113.10"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 3306, Process: "mysqld", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			CollectorReports: map[string]models.CollectorReport{
				"ports": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall": {
					Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
					Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &stale25h},
				},
			},
		}
		r98Res14 := New(nil).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, r85DebHost, models.Snapshot{ID: "s-r98-14", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleDenyF}, nil, models.Policy{}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		if fwF := ruleFindings(r98Res14.Findings, RuleExposureFirewalled); len(fwF) != 1 || strings.Contains(fwF[0].Title, "is blocked by the host firewall") {
			t.Fatalf("R98 #14 stale firewall denial claimed confirmed protection: %+v", fwF)
		}

		// R98 #6: Carried unknown/stale package inventory must NOT confirm exploitable_now or public_unblocked (host or running container).
		r98Eng := NewTriageEngine(TriageOptions{
			OfflineOnly: true,
			StaticAdvisories: map[string]models.TriageAdvisory{
				"CVE-2026-9806": {
					ID: "CVE-2026-9806", Severity: models.SeverityCritical,
					AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
				},
			},
		})
		r98StaleHostPkgF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r98-6h", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-6h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleHostPkgF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown || slices.Contains(resp.Hosts[0].Amplifiers, "public_unblocked") || len(resp.Hosts[0].MatchedAssets) == 0 {
			t.Fatalf("R98 #6 stale host package inventory yielded wrong verdict/amplifiers: %+v", resp.Hosts[0])
		}
		r98StaleContPkgF := models.SnapshotFacts{
			Host:              models.HostMetadata{Hostname: "r98-6c", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "ctr-98", Name: "web", Image: "nginx:1", State: "running"}}},
			ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "ctr-98", ContainerName: "web", Image: "nginx:1", Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:             []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, ContainerID: "ctr-98", ContainerName: "web", Public: true}},
			Firewall:          models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
				"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-6c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleContPkgF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown || slices.Contains(resp.Hosts[0].Amplifiers, "public_unblocked") || len(resp.Hosts[0].MatchedAssets) == 0 {
			t.Fatalf("R98 #6 stale container package inventory yielded wrong verdict/amplifiers: %+v", resp.Hosts[0])
		}

		// R98 #7: Unattributed Ubuntu container package must NOT contaminate unattributed Debian container package distro identity.
		r98UnattrMixF := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "r98-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
			ContainerPackages: []models.ContainerPackageInfo{
				{Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
				{Image: "ubuntu:24.04", Name: "zlib", Version: "1.0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98UnattrMixF}}}); resp.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R98 #7 unattributed Ubuntu sibling contaminated Debian nginx into not_affected: %+v", resp.Hosts[0])
		}

		// R98 #10: Unknown service state must prevent present_mitigated for package queries too; R98 #11: container-NS process must not confirm host runtime; R98 #13: carried listener must not contradict triage reasons.
		r98UnkSvcPkgF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r98-10", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Services: []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "unknown"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-10", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98UnkSvcPkgF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R98 #10 unknown nginx.service yielded present_mitigated for package query: %+v", resp.Hosts[0])
		}
		r98CtrNSProcF := models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "r98-11", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Processes: []models.ProcessInfo{{PID: 88, Comm: "nginx", Args: "nginx -g daemon off;", NamespaceObserved: true, InContainerNS: true}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-11", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98CtrNSProcF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "actively running on the host") {
			t.Fatalf("R98 #11 container-NS process confirmed host runtime: %v", resp.Hosts[0].Reasons)
		}
		r98CarriedSockTriageF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r98-13", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
			},
		}
		resp98T13, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-13", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98CarriedSockTriageF}}})
		if resp98T13.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(resp98T13.Hosts[0].Reasons, "\n"), "is listening on a host port") {
			t.Fatalf("R98 #13 carried listener produced definitive/contradictory triage output: %+v", resp98T13.Hosts[0])
		}

		// R98 #12: Inverted timestamps on packages/loaded_libraries must not yield not_observed/complete; errored complete loaded_libraries must not promote to reachable.
		r98InvReachF := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r98-12a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98InvReachF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.NotObserved || dec.Coverage == models.ReachabilityCoverageComplete {
			t.Fatalf("R98 #12 inverted timestamps yielded not_observed/complete: %+v", dec)
		}
		r98ErrLibReachF := models.SnapshotFacts{
			Host:            models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			LoadedLibraries: []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "maps error", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r98-12b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98ErrLibReachF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.Reachable {
			t.Fatalf("R98 #12 errored complete loaded_libraries yielded reachable: %+v", dec)
		}

		// R99 #1: Gate 3 standalone legacy fingerprints must remain identical to HEAD with coinstalled clean siblings and untrimmed raw ecosystem.
		r99FPB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R99-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9901"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r99FPHost := models.Host{ID: "h", Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"}
		r99FPRes1 := New(r99FPB).AnalyzeWithOptions(context.Background(), "ws", r99FPHost, models.Snapshot{
			ID: "s-r99-1a", HostID: "h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages: []models.PackageInfo{
					{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
					{Name: "widget", Version: "2.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
				},
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
			},
		}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		wantLegFP := Fingerprint("h", RuleCVEPackage, "package", "widget", "debian:12")
		cve991 := mustRule(t, r99FPRes1.Findings, RuleCVEPackage)
		if cve991.Fingerprint != wantLegFP || cve991.Evidence["version_disambiguated"] != true {
			t.Fatalf("R99 #1 sole vulnerable + clean sibling FP=%q (want %q), evidence=%+v", cve991.Fingerprint, wantLegFP, cve991.Evidence)
		}
		r99FPRes2 := New(r99FPB).AnalyzeWithOptions(context.Background(), "ws", r99FPHost, models.Snapshot{
			ID: "s-r99-1b", HostID: "h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
			Facts: models.SnapshotFacts{
				Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: " Debian:12 ", Manager: "dpkg"}},
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
			},
		}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		wantSpaceFP := Fingerprint("h", RuleCVEPackage, "package", "widget", " debian:12 ")
		if got := mustRule(t, r99FPRes2.Findings, RuleCVEPackage); got.Fingerprint != wantSpaceFP {
			t.Fatalf("R99 #1 untrimmed raw ecosystem FP=%q, want %q", got.Fingerprint, wantSpaceFP)
		}

		// R99 #5: Collector-shaped Red Hat/rpm packages on Oracle Linux 9 must match Oracle Linux:9 advisories in Analyzer and Triage.
		r99OLB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
			ID: "ELSA-2026-9905", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9905"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Oracle Linux:9", Introduced: "0", Fixed: "2.0-1"}},
		}}}
		r99OLHost := models.Host{ID: "h-r99-ol", Hostname: "ol9", OS: "linux", Distro: "ol", DistroVersion: "9"}
		r99OLSnap := models.Snapshot{
			ID: "s-r99-ol", HostID: r99OLHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
			Facts: models.SnapshotFacts{
				Host:             models.HostMetadata{OS: "linux", Distro: "ol", DistroVersion: "9"},
				Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
			},
		}
		r99OLRes := New(r99OLB).AnalyzeWithOptions(context.Background(), "ws", r99OLHost, r99OLSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		if got := mustRule(t, r99OLRes.Findings, RuleCVEPackage); !slices.Contains(got.CVEIDs, "CVE-2026-9905") {
			t.Fatalf("R99 #5 collector-shaped Oracle Linux missed ELSA advisory: %+v", got)
		}
		r99OLEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9905": r99OLB.Advisories[0]}})
		if tr, _ := r99OLEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9905"}, []TriageHostInput{{Host: r99OLHost, Snapshot: &r99OLSnap}}); tr.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R99 #5 triage returned not_affected for collector-shaped Oracle Linux: %+v", tr.Hosts[0])
		}

		// R99 #7: Empty Docker inventory + duplicate container name "web" with conflicting Debian/Ubuntu images must NOT contaminate Debian nginx.
		r99DupNameF := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "r99-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerName: "web", Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
				{ContainerName: "web", Image: "ubuntu:24.04", Name: "libc6", Version: "2.39-0ubuntu8", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99DupNameF}}}); tr.Hosts[0].Verdict == models.VerdictNotAffected {
			t.Fatalf("R99 #7 unresolved duplicate container name contaminated Debian nginx: %+v", tr.Hosts[0])
		}

		// R99 #8: Stale host nginx + fresh 443 listener + fresh exited container nginx must NOT yield present_mitigated.
		r99MixEvF := models.SnapshotFacts{
			Host:              models.HostMetadata{Hostname: "r99-8", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.8"}},
			Packages:          []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:             []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 77, Public: true}},
			Processes:         []models.ProcessInfo{{PID: 77, Comm: "nginx", Args: "nginx"}},
			Firewall:          models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-exit", Name: "web-exited", Image: "debian:12", State: "exited"}}},
			ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c-exit", ContainerName: "web-exited", Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
				"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		tr998, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-8", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99MixEvF}}})
		if tr998.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(tr998.Hosts[0].Reasons, "\n"), "actively running on the host") {
			t.Fatalf("R99 #8 mixed stale host + fresh exited container falsely claimed present_mitigated/running: %+v", tr998.Hosts[0])
		}

		// R99 #9: Fresh socket owned by container-NS PID 88 must NOT attribute running/exposed/exploitable_now to host package.
		r99CtrSockF := r98CtrNSProcF
		r99CtrSockF.Host.IPs = []string{"198.51.100.9"}
		r99CtrSockF.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 88, Public: true}}
		r99CtrSockF.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
		r99CtrSockF.CollectorReports = map[string]models.CollectorReport{
			"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		r99CtrSockB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R99-9", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9806"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}}}
		r99CtrSockRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-9", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CtrSockF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		if cve := mustRule(t, r99CtrSockRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true {
			t.Fatalf("R99 #9 container-NS PID socket leaked into host CVE attribution: %+v", cve.Evidence)
		}
		if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-9", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CtrSockF}}}); tr.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("R99 #9 container-NS PID socket yielded exploitable_now in triage: %+v", tr.Hosts[0])
		}

		// R99 #10: Fresh socket with only ContainerID + stale Docker inventory must NOT yield exploitable_now for Service:"web".
		r99StaleDockF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r99-10", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.10"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, ContainerID: "ctr10", Public: true}},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "ctr10", Name: "web", Image: "nginx:1", State: "running"}}},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{Service: "web"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-10", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleDockF}}}); tr.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("R99 #10 stale Docker identity yielded exploitable_now for service query: %+v", tr.Hosts[0])
		}

		// R99 #13: Graph must NOT reconstruct confirmed internet-exposed path from carried/stale port inventory.
		r99GraphF := r98CarriedSockTriageF
		r99GraphF.Host.IPs = []string{"198.51.100.13"}
		r99GraphF.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
		r99GraphF.CollectorReports["host"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}
		r99GraphF.CollectorReports["firewall"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}
		r99GraphSnap := models.Snapshot{ID: "s-r99-13", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99GraphF}
		r99GraphRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r99GraphSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		r99Graph := BuildHostRiskExplanation(GraphHostInput{Host: r85DebHost, Snapshot: &r99GraphSnap, Findings: r99GraphRes.Findings}, GraphOptions{Now: r94TriageNow})
		for _, p := range r99Graph.AttackPaths {
			if strings.Contains(p.Title, "Internet-exposed nginx") {
				t.Fatalf("R99 #13 graph reconstructed confirmed Internet-exposed path from carried listener: %+v", p)
			}
		}

		// R99 #14: Carried exposure findings must set evidence_unverified=true and qualify definitive historical claims.
		r99CarryPrev := map[string]models.Finding{
			"fp-pub": {
				Fingerprint: "fp-pub", RuleID: RuleExposurePublicPort, Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen,
				Title: "Web port 443 exposed to the internet", Description: "Port 443 is reachable from the internet.",
				Evidence: map[string]any{"port": 443},
			},
			"fp-blk": {
				Fingerprint: "fp-blk", RuleID: RuleExposureFirewalled, Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen,
				Title: "Sensitive service port 3306 is blocked by the host firewall", Description: "mysqld listens on port 3306, but the host firewall blocks or restricts inbound access.",
				Evidence: map[string]any{"port": 3306},
			},
		}
		r99CarryOut := AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(&r99CarryOut, models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"ports":    {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow},
				"firewall": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow},
			},
		}, r99CarryPrev, CarryForwardOptions{Host: r85DebHost, ReferenceNow: r94TriageNow})
		for _, f := range r99CarryOut.Findings {
			if f.Evidence["evidence_unverified"] != true || strings.Contains(f.Title, "exposed to the internet") || strings.Contains(f.Title, "is blocked by the host firewall") {
				t.Fatalf("R99 #14 carried finding retained definitive claim or lacked evidence_unverified: %+v", f)
			}
		}

		// R99 #15: Two schema-0 FIM snapshots without collector reports must NOT emit removal findings, drift, or logs.
		r99FIMPrev := models.Snapshot{ID: "s-fim1", HostID: r85DebHost.ID, CreatedAt: r94TriageNow.Add(-time.Minute), Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aaa"}}}}
		r99FIMCurr := models.Snapshot{ID: "s-fim2", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: false, MissingReason: "not_found"}}}}
		f99FIM, d99FIM, l99FIM := EvaluateFIMWithOptions("ws", r85DebHost, r99FIMCurr, &r99FIMPrev, nil, r94TriageNow, nil)
		if len(f99FIM) != 0 || len(d99FIM) != 0 || len(l99FIM) != 0 {
			t.Fatalf("R99 #15 legacy FIM without collector reports emitted findings/drift/logs: f=%d d=%d l=%d", len(f99FIM), len(d99FIM), len(l99FIM))
		}

		// R99 #16 & #18 & #21: Directly stale packages/ports, explicit CarriedCollectors runtime mask, stale patched/blocked/loopback triage wording, and R99 #22 modern empty IPs.
		r99StalePkgF := r99CtrSockF
		r99StalePkgF.Processes = []models.ProcessInfo{{PID: 55, Comm: "nginx", Args: "nginx"}}
		r99StalePkgF.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 55, Public: true}}
		r99StalePkgF.CollectorReports = map[string]models.CollectorReport{
			"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-25 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		r99StalePkgRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-16", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StalePkgF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		if cve := mustRule(t, r99StalePkgRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true || cve.Evidence["evidence_unverified"] != true || !strings.Contains(strings.ToLower(cve.Title), "unverified") {
			t.Fatalf("R99 #16 25h-stale package report produced verified/unqualified CVE: %+v", cve)
		}
		r99CarryMaskF := r99StalePkgF
		r99CarryMaskF.CollectorReports = map[string]models.CollectorReport{
			"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		r99CarryMaskRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-18", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CarryMaskF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow, CarriedCollectors: map[string]bool{"ports": true, "processes": true}})
		if cve := mustRule(t, r99CarryMaskRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true {
			t.Fatalf("R99 #18 explicit CarriedCollectors did not suppress running/exposed: %+v", cve.Evidence)
		}

		// R99 #19: deactivating service state must NOT establish present_mitigated.
		r99DeactF := r98UnkSvcPkgF
		r99DeactF.Services = []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "deactivating"}}
		if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-19", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99DeactF}}}); tr.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R99 #19 deactivating service yielded present_mitigated: %+v", tr.Hosts[0])
		}

		// R99 #20: Inverted package timestamps, stale loaded_libraries, and non-authoritative complete loaded_libraries must align coverage and verdict.
		r99InvPkgOnlyF := r98InvReachF
		r99InvPkgOnlyF.CollectorReports = map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99InvPkgOnlyF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
			t.Fatalf("R99 #20 inverted packages yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
		}
		r99StaleLibF := r98ErrLibReachF
		r99StaleLibF.CollectorReports = map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleLibF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
			t.Fatalf("R99 #20 stale loaded_libraries yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
		}
		r99NonAuthLibF := r98ErrLibReachF
		r99NonAuthLibF.CollectorReports = map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99NonAuthLibF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
			t.Fatalf("R99 #20 non-authoritative complete loaded_libraries yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
		}

		// R99 #21: Directly stale web port, copied privileged container, stale patched nginx 3.0, and stale loopback listener must all be qualified.
		r99StaleWebF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r99-21", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.21"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", ContainerID: "c-priv", Public: true}},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-priv", Name: "privweb", Image: "nginx:1", State: "running", Privileged: true}}},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		r99StaleWebRes := New(nil).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-21", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleWebF}, nil, models.DefaultPolicy("ws"), nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		if wp := mustRule(t, r99StaleWebRes.Findings, RuleExposurePublicPort); strings.Contains(wp.Title, "exposed to the internet") {
			t.Fatalf("R99 #21 directly stale web port claimed internet exposure: %+v", wp)
		}
		if td := mustRule(t, r99StaleWebRes.Findings, RuleToxicPublicDocker); strings.Contains(td.Title, "Internet-exposed") {
			t.Fatalf("R99 #21 stale-port privileged container claimed Internet-exposed: %+v", td)
		}
		r99StalePatchedF := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "r99-21p", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "3.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-21p", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StalePatchedF}}}); strings.Contains(strings.Join(tr.Hosts[0].Reasons, "\n"), "is already patched") {
			t.Fatalf("R99 #21 stale patched nginx 3.0 claimed already patched: %v", tr.Hosts[0].Reasons)
		}

		// R99 #22: Complete modern host report with empty current IPs must NOT promote historical host.IPs to public_host_ip.
		r99HistIPHost := models.Host{ID: "h-r99-22", Hostname: "h-r99-22", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"8.8.8.8"}}
		r99ModernEmptyIPF := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: "h-r99-22", OS: "linux", Distro: "debian", DistroVersion: "12"},
			Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
			CollectorReports: map[string]models.CollectorReport{
				"host":     {Status: models.CollectorStatusComplete, Authoritative: true, SchemaVersion: models.CurrentEvidenceSchemaVersion, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, SchemaVersion: models.CurrentEvidenceSchemaVersion, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		if scope := classifyExposureScope(models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}, r99HistIPHost, r99ModernEmptyIPF, newFirewallIndex(r99ModernEmptyIPF.Firewall), r94TriageNow, true); scope != ExposureScopeMissingIPInventory {
			t.Fatalf("R99 #22 complete modern host with empty IPs promoted historical host.IPs to %q, want %q", scope, ExposureScopeMissingIPInventory)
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
