package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
