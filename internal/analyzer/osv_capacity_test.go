package analyzer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVEvictedPackageHistoryInvalidatesCachedDetail(t *testing.T) {
	t.Parallel()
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
}

func TestOSVCapacityEvictionIdleASharingAdvisoryD(t *testing.T) {
	t.Parallel()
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
	waitForDetailFlightWaiters(t, client, "OSV-SHARED-D", 2)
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
}

func TestOSVCapacity1ReplacementHistoryRefreshCancellation(t *testing.T) {
	t.Parallel()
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
	flightDeadline := time.Now().Add(2 * time.Second)
	flightTicker := time.NewTicker(time.Millisecond)
	for {
		c2.detailFlights.mu.Lock()
		refrFlight := c2.detailFlights.calls["OSV-REFR-D"]
		c2.detailFlights.mu.Unlock()
		if refrFlight == nil {
			break
		}
		if time.Now().After(flightDeadline) {
			flightTicker.Stop()
			cancelRef()
			close(releaseRD)
			t.Fatal("timed out waiting for OSV-REFR-D detail flight to finish")
		}
		<-flightTicker.C
	}
	flightTicker.Stop()
	cancelRef()
	<-refDone
	c2.mu.RLock()
	_, leakedRefD := c2.rawDetails.entries["OSV-REFR-D"]
	c2.mu.RUnlock()
	if leakedRefD {
		t.Fatal("OSV-REFR-D remained cached without history after refresh eviction and cancellation")
	}
}

func TestOSVCapacity1EvictionPreservesActiveDetailOwnership(t *testing.T) {
	t.Parallel()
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
	waitForDetailFlightWaiters(t, client, "OSV-ACT-D", 2)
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
}

func TestOSVCancelingAWhileGetAdvisorySharesFlight(t *testing.T) {
	t.Parallel()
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
	waitForDetailFlightWaiters(t, client, "OSV-CAN-D", 2)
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
}

func TestOSVGetAdvisoryDoesNotCacheOrphanedDetail(t *testing.T) {
	t.Parallel()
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
	waitForDetailFlightWaiters(t, client, "OSV-ORPH-D", 2)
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
}
