package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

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
	var c lruTTLCache[int]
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
