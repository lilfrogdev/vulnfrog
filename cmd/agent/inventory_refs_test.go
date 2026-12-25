package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type recordedSnapshot struct {
	path      string
	req       SnapshotRequest
	wireBytes int
}

func decodeSnapshotBody(t *testing.T, r *http.Request) (SnapshotRequest, int, bool) {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("read snapshot body: %v", err)
		return SnapshotRequest{}, 0, false
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Errorf("gzip.NewReader: %v", err)
		return SnapshotRequest{}, 0, false
	}
	body, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Errorf("decompress snapshot body: %v", err)
		return SnapshotRequest{}, 0, false
	}
	var req SnapshotRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Errorf("decode snapshot request: %v", err)
		return SnapshotRequest{}, 0, false
	}
	return req, len(raw), true
}

func inventoryTestFacts(pkgCount, containerPkgCount int) models.SnapshotFacts {
	started := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	collected := started.Add(2 * time.Second)
	packages := make([]models.PackageInfo, 0, pkgCount)
	for i := 0; i < pkgCount; i++ {
		packages = append(packages, models.PackageInfo{
			Name:      fmt.Sprintf("sample-package-%04d", i),
			Version:   fmt.Sprintf("1.%d.%d-1ubuntu%d", i%17, i%11, i%5),
			Arch:      "amd64",
			Ecosystem: "deb",
			Manager:   "dpkg",
			Source:    fmt.Sprintf("src-%04d", i),
			Origin:    "ubuntu",
		})
	}
	containerPackages := make([]models.ContainerPackageInfo, 0, containerPkgCount)
	for i := 0; i < containerPkgCount; i++ {
		containerPackages = append(containerPackages, models.ContainerPackageInfo{
			ContainerID:   fmt.Sprintf("container%03d", i%25),
			ContainerName: fmt.Sprintf("svc-%02d", i%25),
			Image:         fmt.Sprintf("registry.example/svc-%02d:1.%d", i%25, i%7),
			Name:          fmt.Sprintf("container-package-%04d", i),
			Version:       fmt.Sprintf("2.%d.%d", i%13, i%5),
			Arch:          "amd64",
			Ecosystem:     "deb",
			Manager:       "dpkg",
		})
	}
	return models.SnapshotFacts{
		Host:              models.HostMetadata{Hostname: "web-01", OS: "linux"},
		Packages:          packages,
		ContainerPackages: containerPackages,
		SnapshotMode:      models.SnapshotModeFull,
		CollectorReports: map[string]models.CollectorReport{
			"packages": {
				Status:          models.CollectorStatusComplete,
				StartedAt:       started,
				CollectedAt:     collected,
				Authoritative:   true,
				CoverageVersion: models.CurrentCoverageVersion,
			},
			"container_packages": {
				Status:          models.CollectorStatusComplete,
				StartedAt:       started,
				CollectedAt:     collected,
				Authoritative:   true,
				CoverageVersion: models.CurrentCoverageVersion,
			},
		},
	}
}

func cloneCollectorReports(in map[string]models.CollectorReport) map[string]models.CollectorReport {
	out := make(map[string]models.CollectorReport, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type inventoryRefsConfirm struct {
	pkgDigest  string
	cpkgDigest string
}

func (c *inventoryRefsConfirm) apply(req SnapshotRequest) (models.SnapshotInventoryRefs, bool) {
	if len(req.Facts.Packages) > 0 {
		_, digest, err := models.CanonicalPackagesJSON(req.Facts.Packages)
		if err != nil {
			return models.SnapshotInventoryRefs{}, false
		}
		c.pkgDigest = digest
	} else if req.InventoryRefs != nil && req.InventoryRefs.PackagesSHA256 != "" {
		if req.InventoryRefs.PackagesSHA256 != c.pkgDigest {
			return models.SnapshotInventoryRefs{}, false
		}
	}
	if len(req.Facts.ContainerPackages) > 0 {
		_, digest, err := models.CanonicalContainerPackagesJSON(req.Facts.ContainerPackages)
		if err != nil {
			return models.SnapshotInventoryRefs{}, false
		}
		c.cpkgDigest = digest
	} else if req.InventoryRefs != nil && req.InventoryRefs.ContainerPackagesSHA256 != "" {
		if req.InventoryRefs.ContainerPackagesSHA256 != c.cpkgDigest {
			return models.SnapshotInventoryRefs{}, false
		}
	}
	return models.SnapshotInventoryRefs{
		PackagesSHA256:          c.pkgDigest,
		ContainerPackagesSHA256: c.cpkgDigest,
	}, true
}

type inventoryRefsState struct {
	mu      sync.Mutex
	confirm inventoryRefsConfirm
}

func (s *inventoryRefsState) apply(req SnapshotRequest) (models.SnapshotInventoryRefs, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirm.apply(req)
}

func writeInventorySnapshotResponse(w http.ResponseWriter, refs models.SnapshotInventoryRefs) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
	_ = json.NewEncoder(w).Encode(SnapshotResponse{
		SnapshotID:    "snap-1",
		HostID:        "host-1",
		InventoryRefs: &refs,
	})
}

func TestInventoryRefsCapabilityNegotiation(t *testing.T) {
	t.Parallel()
	t.Run("heartbeat header toggles capability and clears confirmed digests", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		headerCap := true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			mu.Lock()
			capNow := headerCap
			mu.Unlock()
			if capNow {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			}
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		if _, err := client.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "test"}); err != nil {
			t.Fatalf("Heartbeat() error = %v", err)
		}
		client.mu.Lock()
		supported := client.supportsInventoryRefs
		client.confirmedPackagesSHA256 = strings.Repeat("a", 64)
		client.confirmedContainerPackagesSHA256 = strings.Repeat("b", 64)
		client.lastInlinePackagesAt = time.Now()
		client.lastInlineContainerPackagesAt = time.Now()
		client.mu.Unlock()
		if !supported {
			t.Fatal("supportsInventoryRefs = false after heartbeat with capability header, want true")
		}

		mu.Lock()
		headerCap = false
		mu.Unlock()
		if _, err := client.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "test"}); err != nil {
			t.Fatalf("Heartbeat() second error = %v", err)
		}
		client.mu.Lock()
		supported = client.supportsInventoryRefs
		pkgDigest := client.confirmedPackagesSHA256
		cpkgDigest := client.confirmedContainerPackagesSHA256
		lastInlinePkg := client.lastInlinePackagesAt
		lastInlineCPkg := client.lastInlineContainerPackagesAt
		client.mu.Unlock()
		if supported {
			t.Fatal("supportsInventoryRefs = true after heartbeat without capability header, want false")
		}
		if pkgDigest != "" || cpkgDigest != "" || !lastInlinePkg.IsZero() || !lastInlineCPkg.IsZero() {
			t.Fatalf("confirmed state not cleared on downgrade: pkg=%q cpkg=%q lastPkg=%v lastCPkg=%v", pkgDigest, cpkgDigest, lastInlinePkg, lastInlineCPkg)
		}
	})

	t.Run("snapshot header enables capability", func(t *testing.T) {
		t.Parallel()
		state := &inventoryRefsState{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, _, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			refs, confirmed := state.apply(req)
			if !confirmed {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				return
			}
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		facts := inventoryTestFacts(4, 2)
		client := NewClient(srv.URL, "agent-tok", false)
		if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
			CollectedAt:  time.Now().UTC(),
			Facts:        facts,
			SnapshotMode: facts.SnapshotMode,
		}); err != nil {
			t.Fatalf("SubmitSnapshot() error = %v", err)
		}
		_, pkgDigest, _ := models.CanonicalPackagesJSON(facts.Packages)
		_, cpkgDigest, _ := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
		client.mu.Lock()
		supported := client.supportsInventoryRefs
		gotPkg := client.confirmedPackagesSHA256
		gotCPkg := client.confirmedContainerPackagesSHA256
		client.mu.Unlock()
		if !supported {
			t.Fatal("supportsInventoryRefs = false after snapshot with capability header, want true")
		}
		if gotPkg != pkgDigest || gotCPkg != cpkgDigest {
			t.Fatalf("confirmed digests = (%q, %q), want (%q, %q)", gotPkg, gotCPkg, pkgDigest, cpkgDigest)
		}
	})

	t.Run("older hub without header always gets inline payloads", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var snapshots []SnapshotRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, _, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			snapshots = append(snapshots, req)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SnapshotResponse{
				SnapshotID:    "snap-1",
				HostID:        "host-1",
				InventoryRefs: &models.SnapshotInventoryRefs{PackagesSHA256: strings.Repeat("a", 64)},
			})
		}))
		defer srv.Close()

		facts := inventoryTestFacts(4, 2)
		client := NewClient(srv.URL, "agent-tok", false)
		req := SnapshotRequest{
			CollectedAt:  time.Now().UTC(),
			Facts:        facts,
			SnapshotMode: facts.SnapshotMode,
		}
		for i := 0; i < 2; i++ {
			if _, err := client.SubmitSnapshot(context.Background(), req); err != nil {
				t.Fatalf("SubmitSnapshot #%d error = %v", i+1, err)
			}
		}
		mu.Lock()
		got := append([]SnapshotRequest(nil), snapshots...)
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("snapshot requests = %d, want 2", len(got))
		}
		for i, sent := range got {
			if !sent.InventoryRefs.IsEmpty() {
				t.Fatalf("request %d inventory_refs = %+v, want empty", i+1, sent.InventoryRefs)
			}
			if len(sent.Facts.Packages) != len(facts.Packages) {
				t.Fatalf("request %d inline packages = %d, want %d", i+1, len(sent.Facts.Packages), len(facts.Packages))
			}
			if len(sent.Facts.ContainerPackages) != len(facts.ContainerPackages) {
				t.Fatalf("request %d inline container packages = %d, want %d", i+1, len(sent.Facts.ContainerPackages), len(facts.ContainerPackages))
			}
		}
	})
}

func TestInventoryRefsUnchangedFullUploadShrinksWireBytes(t *testing.T) {
	t.Parallel()
	facts := inventoryTestFacts(1200, 300)
	state := &inventoryRefsState{}
	var mu sync.Mutex
	var recorded []recordedSnapshot
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != snapshotPath && r.URL.Path != snapshotRefsPath {
			http.NotFound(w, r)
			return
		}
		req, wireBytes, ok := decodeSnapshotBody(t, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
		mu.Unlock()
		refs, confirmed := state.apply(req)
		if !confirmed {
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
			return
		}
		writeInventorySnapshotResponse(w, refs)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "agent-tok", false)
	req := SnapshotRequest{
		CollectedAt:   time.Now().UTC(),
		Facts:         facts,
		Tags:          map[string]string{"env": "prod"},
		SnapshotMode:  facts.SnapshotMode,
		InventoryHash: facts.InventoryHash,
	}
	for i := 0; i < 2; i++ {
		if _, err := client.SubmitSnapshot(context.Background(), req); err != nil {
			t.Fatalf("SubmitSnapshot #%d error = %v", i+1, err)
		}
	}
	mu.Lock()
	got := append([]recordedSnapshot(nil), recorded...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("snapshot requests = %d, want 2", len(got))
	}

	first, second := got[0], got[1]
	if first.path != snapshotPath || second.path != snapshotRefsPath {
		t.Fatalf("snapshot paths = (%q, %q), want (%q, %q)", first.path, second.path, snapshotPath, snapshotRefsPath)
	}
	if !first.req.InventoryRefs.IsEmpty() {
		t.Fatalf("first request inventory_refs = %+v, want empty", first.req.InventoryRefs)
	}
	if len(first.req.Facts.Packages) != len(facts.Packages) || len(first.req.Facts.ContainerPackages) != len(facts.ContainerPackages) {
		t.Fatalf("first request inline counts = (%d, %d), want (%d, %d)",
			len(first.req.Facts.Packages), len(first.req.Facts.ContainerPackages), len(facts.Packages), len(facts.ContainerPackages))
	}

	_, wantPkgDigest, _ := models.CanonicalPackagesJSON(facts.Packages)
	_, wantCPkgDigest, _ := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
	if second.req.InventoryRefs == nil {
		t.Fatal("second request inventory_refs = nil, want digests")
	}
	if second.req.InventoryRefs.PackagesSHA256 != wantPkgDigest || second.req.InventoryRefs.ContainerPackagesSHA256 != wantCPkgDigest {
		t.Fatalf("second request inventory_refs = %+v, want pkg=%q cpkg=%q", second.req.InventoryRefs, wantPkgDigest, wantCPkgDigest)
	}
	if len(second.req.Facts.Packages) != 0 || len(second.req.Facts.ContainerPackages) != 0 {
		t.Fatalf("second request inline package counts = (%d, %d), want (0, 0)",
			len(second.req.Facts.Packages), len(second.req.Facts.ContainerPackages))
	}
	for _, key := range []string{"packages", "container_packages"} {
		wantRep, ok := facts.CollectorReports[key]
		gotRep, gotOK := second.req.Facts.CollectorReports[key]
		if !ok || !gotOK || !reflect.DeepEqual(gotRep, wantRep) {
			t.Fatalf("%s report = %+v, want preserved metadata %+v", key, gotRep, wantRep)
		}
		if !gotRep.Authoritative || gotRep.Truncated || gotRep.StartedAt.IsZero() || gotRep.CollectedAt.IsZero() {
			t.Fatalf("%s report lost evidence metadata: %+v", key, gotRep)
		}
	}

	if second.wireBytes >= first.wireBytes {
		t.Fatalf("ref upload wire bytes = %d, want < inline %d", second.wireBytes, first.wireBytes)
	}
	reduction := 100 * (1 - float64(second.wireBytes)/float64(first.wireBytes))
	t.Logf("compressed snapshot wire bytes: inline=%d refs=%d reduction=%.1f%%", first.wireBytes, second.wireBytes, reduction)
	if second.wireBytes*10 >= first.wireBytes {
		t.Fatalf("ref upload wire bytes = %d, want dramatic shrink vs inline %d", second.wireBytes, first.wireBytes)
	}
}

func TestInventoryRefsPartialChangeSendsInlineChangedBlock(t *testing.T) {
	t.Parallel()
	facts := inventoryTestFacts(4, 2)
	changed := facts
	changed.Packages = append([]models.PackageInfo(nil), facts.Packages...)
	changed.Packages[0].Version = "9.9.9-1ubuntu1"

	state := &inventoryRefsState{}
	var mu sync.Mutex
	var recorded []recordedSnapshot
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, wireBytes, ok := decodeSnapshotBody(t, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
		mu.Unlock()
		refs, confirmed := state.apply(req)
		if !confirmed {
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
			return
		}
		writeInventorySnapshotResponse(w, refs)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "agent-tok", false)
	for i, f := range []models.SnapshotFacts{facts, changed} {
		if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
			CollectedAt:  time.Now().UTC(),
			Facts:        f,
			SnapshotMode: f.SnapshotMode,
		}); err != nil {
			t.Fatalf("SubmitSnapshot #%d error = %v", i+1, err)
		}
	}
	mu.Lock()
	got := append([]recordedSnapshot(nil), recorded...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("snapshot requests = %d, want 2", len(got))
	}
	second := got[1].req
	if len(second.Facts.Packages) != len(changed.Packages) {
		t.Fatalf("second request inline packages = %d, want %d", len(second.Facts.Packages), len(changed.Packages))
	}
	if second.Facts.Packages[0].Version != "9.9.9-1ubuntu1" {
		t.Fatalf("second request inline package version = %q, want changed version", second.Facts.Packages[0].Version)
	}
	if len(second.Facts.ContainerPackages) != 0 {
		t.Fatalf("second request inline container packages = %d, want 0", len(second.Facts.ContainerPackages))
	}
	_, wantCPkgDigest, _ := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
	if second.InventoryRefs == nil || second.InventoryRefs.PackagesSHA256 != "" || second.InventoryRefs.ContainerPackagesSHA256 != wantCPkgDigest {
		t.Fatalf("second request inventory_refs = %+v, want only container_packages_sha256=%q", second.InventoryRefs, wantCPkgDigest)
	}
}

func TestInventoryRefsMissing409ClearsAndRetriesOnce(t *testing.T) {
	t.Parallel()
	entries := []struct {
		name   string
		submit func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error)
	}{
		{
			name: "client.SubmitSnapshot",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return client.SubmitSnapshot(context.Background(), SnapshotRequest{
					CollectedAt:  time.Now().UTC(),
					Facts:        facts,
					SnapshotMode: facts.SnapshotMode,
				})
			},
		},
		{
			name: "submitSnapshotWithRetryAbortOpts",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false)
			},
		},
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			t.Run("retries once with full inline payload", func(t *testing.T) {
				t.Parallel()
				facts := inventoryTestFacts(4, 2)
				state := &inventoryRefsState{}
				var mu sync.Mutex
				var recorded []recordedSnapshot
				conflictsRemaining := 1
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					req, wireBytes, ok := decodeSnapshotBody(t, r)
					if !ok {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
					usedRef := !req.InventoryRefs.IsEmpty()
					conflictNow := usedRef && conflictsRemaining > 0
					if conflictNow {
						conflictsRemaining--
					}
					mu.Unlock()
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.Header().Set("Content-Type", "application/json")
					if conflictNow {
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
						return
					}
					refs, confirmed := state.apply(req)
					if !confirmed {
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
						return
					}
					_ = json.NewEncoder(w).Encode(SnapshotResponse{
						SnapshotID:    "snap-1",
						HostID:        "host-1",
						InventoryRefs: &refs,
					})
				}))
				defer srv.Close()

				client := NewClient(srv.URL, "agent-tok", false)
				if _, err := entry.submit(client, facts); err != nil {
					t.Fatalf("first submit error = %v", err)
				}
				if _, err := entry.submit(client, facts); err != nil {
					t.Fatalf("second submit error = %v", err)
				}
				mu.Lock()
				got := append([]recordedSnapshot(nil), recorded...)
				mu.Unlock()
				if len(got) != 3 {
					t.Fatalf("snapshot requests = %d, want 3 (initial, ref, single retry)", len(got))
				}
				if got[1].req.InventoryRefs == nil || len(got[1].req.Facts.Packages) != 0 {
					t.Fatalf("second request did not use refs: refs=%+v packages=%d", got[1].req.InventoryRefs, len(got[1].req.Facts.Packages))
				}
				if !got[2].req.InventoryRefs.IsEmpty() {
					t.Fatalf("retry request inventory_refs = %+v, want empty", got[2].req.InventoryRefs)
				}
				if len(got[2].req.Facts.Packages) != len(facts.Packages) || len(got[2].req.Facts.ContainerPackages) != len(facts.ContainerPackages) {
					t.Fatalf("retry inline counts = (%d, %d), want (%d, %d)",
						len(got[2].req.Facts.Packages), len(got[2].req.Facts.ContainerPackages), len(facts.Packages), len(facts.ContainerPackages))
				}
				client.mu.Lock()
				supported := client.supportsInventoryRefs
				client.mu.Unlock()
				if !supported {
					t.Fatal("supportsInventoryRefs downgraded on 409 with capability header, want true")
				}
			})

			t.Run("does not loop when 409 repeats", func(t *testing.T) {
				t.Parallel()
				facts := inventoryTestFacts(4, 2)
				state := &inventoryRefsState{}
				var mu sync.Mutex
				var recorded []recordedSnapshot
				requests := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					req, wireBytes, ok := decodeSnapshotBody(t, r)
					if !ok {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
					requests++
					n := requests
					mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					if n == 1 {
						w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
						refs, _ := state.apply(req)
						_ = json.NewEncoder(w).Encode(SnapshotResponse{
							SnapshotID:    "snap-1",
							HostID:        "host-1",
							InventoryRefs: &refs,
						})
						return
					}
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				}))
				defer srv.Close()

				client := NewClient(srv.URL, "agent-tok", false)
				if _, err := entry.submit(client, facts); err != nil {
					t.Fatalf("first submit error = %v", err)
				}
				_, err := entry.submit(client, facts)
				if err == nil {
					t.Fatal("second submit error = nil, want 409 inventory_ref_missing")
				}
				if !isInventoryRefMissingError(err) {
					t.Fatalf("second submit error = %v, want inventory_ref_missing", err)
				}
				var statusErr *apiStatusError
				if !errors.As(err, &statusErr) || statusErr.Code != models.ErrorCodeInventoryRefMissing {
					t.Fatalf("status error code = %+v, want %q", statusErr, models.ErrorCodeInventoryRefMissing)
				}
				mu.Lock()
				got := append([]recordedSnapshot(nil), recorded...)
				mu.Unlock()
				if len(got) != 3 {
					t.Fatalf("snapshot requests after second submit = %d, want 3 (ref attempt + one inline retry)", len(got))
				}
				if got[1].req.InventoryRefs.IsEmpty() || len(got[2].req.Facts.Packages) != len(facts.Packages) || !got[2].req.InventoryRefs.IsEmpty() {
					t.Fatalf("expected ref attempt then inline retry; second refs=%+v retry refs=%+v retry packages=%d",
						got[1].req.InventoryRefs, got[2].req.InventoryRefs, len(got[2].req.Facts.Packages))
				}
				client.mu.Lock()
				supported := client.supportsInventoryRefs
				pkg := client.confirmedPackagesSHA256
				cpkg := client.confirmedContainerPackagesSHA256
				lastInlinePkg := client.lastInlinePackagesAt
				lastInlineCPkg := client.lastInlineContainerPackagesAt
				client.mu.Unlock()
				if !supported {
					t.Fatal("supportsInventoryRefs downgraded on 409 without capability header, want unchanged true")
				}
				if pkg != "" || cpkg != "" || !lastInlinePkg.IsZero() || !lastInlineCPkg.IsZero() {
					t.Fatalf("confirmed state after 409 was not cleared: pkg=%q cpkg=%q lastPkg=%v lastCPkg=%v", pkg, cpkg, lastInlinePkg, lastInlineCPkg)
				}

				if _, err := entry.submit(client, facts); !isInventoryRefMissingError(err) {
					t.Fatalf("third submit error = %v, want inventory_ref_missing", err)
				}
				mu.Lock()
				finalCount := len(recorded)
				lastReq := recorded[len(recorded)-1].req
				mu.Unlock()
				if finalCount != 4 {
					t.Fatalf("snapshot requests after third submit = %d, want 4 (cleared state must go straight inline)", finalCount)
				}
				if !lastReq.InventoryRefs.IsEmpty() || len(lastReq.Facts.Packages) != len(facts.Packages) {
					t.Fatalf("third submit request must be inline without refs: refs=%+v packages=%d", lastReq.InventoryRefs, len(lastReq.Facts.Packages))
				}
			})
		})
	}
}

func TestInventoryRefsEvidenceEpochForcesInline(t *testing.T) {
	t.Run("forceInline sends inline full even when digests match", func(t *testing.T) {
		facts := inventoryTestFacts(4, 2)
		state := &inventoryRefsState{}
		var mu sync.Mutex
		var recorded []recordedSnapshot
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			mu.Unlock()
			refs, confirmed := state.apply(req)
			if !confirmed {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				return
			}
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		cfg := config.AgentConfig{}
		for i, forceInline := range []bool{false, false, true, false} {
			if _, err := submitSnapshotWithRetryAbortOpts(context.Background(), nil, cfg, client, facts, forceInline); err != nil {
				t.Fatalf("submit #%d error = %v", i+1, err)
			}
		}
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 4 {
			t.Fatalf("snapshot requests = %d, want 4", len(got))
		}
		if !got[0].req.InventoryRefs.IsEmpty() || len(got[0].req.Facts.Packages) != len(facts.Packages) {
			t.Fatalf("first request refs=%+v packages=%d, want inline full with %d packages", got[0].req.InventoryRefs, len(got[0].req.Facts.Packages), len(facts.Packages))
		}
		if got[1].req.InventoryRefs.IsEmpty() || len(got[1].req.Facts.Packages) != 0 {
			t.Fatal("second request must use inventory refs")
		}
		if !got[2].req.InventoryRefs.IsEmpty() || len(got[2].req.Facts.Packages) != len(facts.Packages) {
			t.Fatalf("forced inline request refs=%+v packages=%d, want inline full", got[2].req.InventoryRefs, len(got[2].req.Facts.Packages))
		}
		if len(got[2].req.Facts.ContainerPackages) != len(facts.ContainerPackages) {
			t.Fatalf("forced inline container packages = %d, want %d", len(got[2].req.Facts.ContainerPackages), len(facts.ContainerPackages))
		}
		if got[3].req.InventoryRefs.IsEmpty() || len(got[3].req.Facts.Packages) != 0 {
			t.Fatal("request after confirmed inline force must resume inventory refs")
		}
	})

	t.Run("daemon evidence epoch change uploads inline full", func(t *testing.T) {
		origCollect, origID := collectFactsFn, scheduleIdentityFn
		t.Cleanup(func() {
			collectFactsFn, scheduleIdentityFn = origCollect, origID
		})
		scheduleIdentityFn = func(config.AgentConfig) string { return "" }

		baseFacts := inventoryTestFacts(4, 2)
		collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
			facts := baseFacts
			facts.SnapshotMode = mode
			return facts
		}

		var servedEpoch atomic.Value
		servedEpoch.Store("epoch-1")
		state := &inventoryRefsState{}
		snaps := make(chan recordedSnapshot, 64)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/ingest/heartbeat":
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true, EvidenceEpoch: servedEpoch.Load().(string)})
			case snapshotPath, snapshotRefsPath:
				req, wireBytes, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				snaps <- recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes}
				refs, confirmed := state.apply(req)
				if !confirmed {
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
					return
				}
				writeInventorySnapshotResponse(w, refs)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = srv.URL
		cfg.AgentToken = "agent-tok"
		cfg.Interval = 25 * time.Millisecond
		cfg.InventoryInterval = 24 * time.Hour
		cfg.Heartbeat = 20 * time.Millisecond
		cfg.LogsEnabled = false
		cfg.EBPFEnabled = false

		done := make(chan int, 1)
		go func() {
			done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), make(chan os.Signal, 1))
		}()
		defer func() {
			cancel()
			<-done
		}()

		waitEpochSnapshot := func(epoch string) recordedSnapshot {
			t.Helper()
			timer := time.NewTimer(4 * time.Second)
			defer timer.Stop()
			for {
				select {
				case snap := <-snaps:
					if snap.req.Facts.EvidenceEpoch == epoch {
						return snap
					}
				case <-timer.C:
					t.Fatalf("timed out waiting for snapshot epoch %q", epoch)
					return recordedSnapshot{}
				}
			}
		}

		first := waitEpochSnapshot("epoch-1")
		if first.req.SnapshotMode != models.SnapshotModeFull {
			t.Fatalf("epoch-1 snapshot mode = %q, want full", first.req.SnapshotMode)
		}
		if !first.req.InventoryRefs.IsEmpty() || len(first.req.Facts.Packages) != len(baseFacts.Packages) {
			t.Fatalf("epoch-1 snapshot refs=%+v packages=%d, want inline full", first.req.InventoryRefs, len(first.req.Facts.Packages))
		}

		servedEpoch.Store("epoch-2")
		second := waitEpochSnapshot("epoch-2")
		if second.req.SnapshotMode != models.SnapshotModeFull {
			t.Fatalf("epoch-2 snapshot mode = %q, want full", second.req.SnapshotMode)
		}
		if !second.req.InventoryRefs.IsEmpty() {
			t.Fatalf("epoch-2 snapshot inventory_refs = %+v, want empty on forced inline", second.req.InventoryRefs)
		}
		if len(second.req.Facts.Packages) != len(baseFacts.Packages) || len(second.req.Facts.ContainerPackages) != len(baseFacts.ContainerPackages) {
			t.Fatalf("epoch-2 snapshot inline counts = (%d, %d), want (%d, %d)",
				len(second.req.Facts.Packages), len(second.req.Facts.ContainerPackages), len(baseFacts.Packages), len(baseFacts.ContainerPackages))
		}
	})
}

func TestInventoryRefsInlineCeilingForcesRefresh(t *testing.T) {
	origNow, origCeiling := agentNowFn, inventoryRefInlineCeiling
	t.Cleanup(func() {
		agentNowFn, inventoryRefInlineCeiling = origNow, origCeiling
	})
	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	now := base
	agentNowFn = func() time.Time { return now }
	inventoryRefInlineCeiling = time.Hour

	facts := inventoryTestFacts(4, 2)
	state := &inventoryRefsState{}
	var mu sync.Mutex
	var recorded []recordedSnapshot
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, wireBytes, ok := decodeSnapshotBody(t, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
		mu.Unlock()
		refs, confirmed := state.apply(req)
		if !confirmed {
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
			return
		}
		writeInventorySnapshotResponse(w, refs)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "agent-tok", false)
	submit := func() {
		t.Helper()
		if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
			CollectedAt:  now.UTC(),
			Facts:        facts,
			SnapshotMode: facts.SnapshotMode,
		}); err != nil {
			t.Fatalf("SubmitSnapshot() error = %v", err)
		}
	}
	submit()
	now = base.Add(30 * time.Minute)
	submit()
	now = base.Add(time.Hour)
	submit()
	now = base.Add(time.Hour + 5*time.Minute)
	submit()

	mu.Lock()
	got := append([]recordedSnapshot(nil), recorded...)
	mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("snapshot requests = %d, want 4", len(got))
	}
	wantRefs := []bool{false, true, false, true}
	for i, wantRef := range wantRefs {
		usedRef := !got[i].req.InventoryRefs.IsEmpty()
		if usedRef != wantRef {
			t.Fatalf("request %d usedRef = %v, want %v (refs=%+v packages=%d)", i+1, usedRef, wantRef, got[i].req.InventoryRefs, len(got[i].req.Facts.Packages))
		}
		if !wantRef && len(got[i].req.Facts.Packages) != len(facts.Packages) {
			t.Fatalf("request %d inline packages = %d, want %d", i+1, len(got[i].req.Facts.Packages), len(facts.Packages))
		}
		if wantRef && len(got[i].req.Facts.Packages) != 0 {
			t.Fatalf("request %d inline packages = %d, want 0", i+1, len(got[i].req.Facts.Packages))
		}
	}
}

func TestInventoryRefsDaemonFullIntervalsCollectEveryTime(t *testing.T) {
	origCollect, origPkg, origID := collectFactsFn, packageDBFingerprintFn, scheduleIdentityFn
	t.Cleanup(func() {
		collectFactsFn, packageDBFingerprintFn, scheduleIdentityFn = origCollect, origPkg, origID
	})
	scheduleIdentityFn = func(config.AgentConfig) string { return "" }
	packageDBFingerprintFn = func([]string) string { return "unchanged-package-db-fingerprint" }

	var fullCollects, allCollects atomic.Int32
	baseFacts := inventoryTestFacts(4, 2)
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		allCollects.Add(1)
		if mode == models.SnapshotModeFull {
			fullCollects.Add(1)
		}
		facts := baseFacts
		facts.SnapshotMode = mode
		return facts
	}

	state := &inventoryRefsState{}
	var mu sync.Mutex
	fullSnapshots, inlineFull, refFull := 0, 0, 0
	notify := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		case snapshotPath, snapshotRefsPath:
			req, _, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			refs, confirmed := state.apply(req)
			if !confirmed {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				return
			}
			writeInventorySnapshotResponse(w, refs)
			if req.SnapshotMode != models.SnapshotModeFull {
				return
			}
			mu.Lock()
			fullSnapshots++
			if req.InventoryRefs.IsEmpty() {
				inlineFull++
			} else {
				refFull++
			}
			mu.Unlock()
			select {
			case notify <- struct{}{}:
			default:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Interval = 20 * time.Millisecond
	cfg.InventoryInterval = 40 * time.Millisecond
	cfg.Heartbeat = time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), make(chan os.Signal, 1))
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
	defer stop()

	deadline := time.After(4 * time.Second)
	for {
		mu.Lock()
		n := fullSnapshots
		mu.Unlock()
		if n >= 3 {
			break
		}
		select {
		case <-notify:
		case <-deadline:
			stop()
			mu.Lock()
			defer mu.Unlock()
			t.Fatalf("timed out waiting for 3 full snapshots: fullSnapshots=%d fullCollects=%d", fullSnapshots, fullCollects.Load())
		}
	}
	stop()

	mu.Lock()
	gotFullSnapshots, gotInlineFull, gotRefFull := fullSnapshots, inlineFull, refFull
	mu.Unlock()
	if gotFullSnapshots < 3 {
		t.Fatalf("full snapshots = %d, want >= 3", gotFullSnapshots)
	}
	if got := fullCollects.Load(); got < int32(gotFullSnapshots) || got < 3 {
		t.Fatalf("full-mode collectFactsFn calls = %d, want >= full snapshot count %d (collection must never be skipped)", got, gotFullSnapshots)
	}
	if gotInlineFull < 1 || gotRefFull < 1 {
		t.Fatalf("full snapshot inline=%d refs=%d, want at least one of each", gotInlineFull, gotRefFull)
	}
	if allCollects.Load() < fullCollects.Load() {
		t.Fatalf("all collections = %d, want >= full collections %d", allCollects.Load(), fullCollects.Load())
	}
}

func TestInventoryRefsUnsupportedErrorDetection(t *testing.T) {
	t.Parallel()
	for _, code := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		err := fmt.Errorf("wrapped: %w", &apiStatusError{StatusCode: code})
		if !isInventoryRefsUnsupportedError(err) {
			t.Fatalf("isInventoryRefsUnsupportedError(%d) = false, want true", code)
		}
	}
	for _, code := range []int{http.StatusConflict, http.StatusInternalServerError, http.StatusBadRequest} {
		err := &apiStatusError{StatusCode: code, Code: models.ErrorCodeInventoryRefMissing}
		if isInventoryRefsUnsupportedError(err) {
			t.Fatalf("isInventoryRefsUnsupportedError(%d) = true, want false", code)
		}
	}
}

func TestInventoryRefsLegacyHubDowngradeFallsBackInline(t *testing.T) {
	t.Parallel()
	entries := []struct {
		name   string
		submit func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error)
	}{
		{
			name: "client.SubmitSnapshot",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return client.SubmitSnapshot(context.Background(), SnapshotRequest{
					CollectedAt:  time.Now().UTC(),
					Facts:        facts,
					SnapshotMode: facts.SnapshotMode,
				})
			},
		},
		{
			name: "submitSnapshotWithRetryAbortOpts",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false)
			},
		},
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			facts := inventoryTestFacts(4, 2)
			state := &inventoryRefsState{}
			var mu sync.Mutex
			var recorded []recordedSnapshot
			inlineCount := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case snapshotRefsPath:
					req, wireBytes, ok := decodeSnapshotBody(t, r)
					if !ok {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
					mu.Unlock()
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"error":"not found"}`))
				case snapshotPath:
					req, wireBytes, ok := decodeSnapshotBody(t, r)
					if !ok {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
					n := inlineCount
					inlineCount++
					mu.Unlock()
					if n == 0 {
						refs, confirmed := state.apply(req)
						if !confirmed {
							w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
							w.WriteHeader(http.StatusConflict)
							_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
							return
						}
						writeInventorySnapshotResponse(w, refs)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-legacy", HostID: "host-1"})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "agent-tok", false)
			for i := 0; i < 3; i++ {
				if _, err := entry.submit(client, facts); err != nil {
					t.Fatalf("submit #%d error = %v", i+1, err)
				}
			}
			mu.Lock()
			got := append([]recordedSnapshot(nil), recorded...)
			mu.Unlock()
			if len(got) != 4 {
				t.Fatalf("snapshot requests = %d, want 4 (inline, refs 404, fallback inline, direct inline)", len(got))
			}
			wantPaths := []string{snapshotPath, snapshotRefsPath, snapshotPath, snapshotPath}
			for i, wantPath := range wantPaths {
				if got[i].path != wantPath {
					t.Fatalf("request %d path = %q, want %q", i+1, got[i].path, wantPath)
				}
			}
			if got[1].req.InventoryRefs.IsEmpty() {
				t.Fatal("second request inventory_refs empty, want refs attempt")
			}
			for _, idx := range []int{2, 3} {
				if !got[idx].req.InventoryRefs.IsEmpty() {
					t.Fatalf("request %d inventory_refs = %+v, want empty", idx+1, got[idx].req.InventoryRefs)
				}
				if len(got[idx].req.Facts.Packages) != len(facts.Packages) || len(got[idx].req.Facts.ContainerPackages) != len(facts.ContainerPackages) {
					t.Fatalf("request %d inline counts = (%d, %d), want (%d, %d)",
						idx+1, len(got[idx].req.Facts.Packages), len(got[idx].req.Facts.ContainerPackages), len(facts.Packages), len(facts.ContainerPackages))
				}
			}
			client.mu.Lock()
			supported := client.supportsInventoryRefs
			pkg := client.confirmedPackagesSHA256
			cpkg := client.confirmedContainerPackagesSHA256
			lastPkg := client.lastInlinePackagesAt
			lastCPkg := client.lastInlineContainerPackagesAt
			client.mu.Unlock()
			if supported || pkg != "" || cpkg != "" || !lastPkg.IsZero() || !lastCPkg.IsZero() {
				t.Fatalf("client state after legacy downgrade: supported=%v pkg=%q cpkg=%q lastPkg=%v lastCPkg=%v", supported, pkg, cpkg, lastPkg, lastCPkg)
			}
		})
	}
}

func TestInventoryRefsEpochAdvanceCancelsStaleFallback(t *testing.T) {
	t.Parallel()
	facts := inventoryTestFacts(4, 2)
	state := &inventoryRefsState{}
	abortCh := make(chan struct{})
	var abortOnce sync.Once
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _, ok := decodeSnapshotBody(t, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == snapshotRefsPath {
			abortOnce.Do(func() { close(abortCh) })
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
			return
		}
		refs, confirmed := state.apply(req)
		if !confirmed {
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
			return
		}
		writeInventorySnapshotResponse(w, refs)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "agent-tok", false)
	if _, err := submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false); err != nil {
		t.Fatalf("initial submit error = %v", err)
	}
	_, err := submitSnapshotWithRetryAbortOpts(context.Background(), abortCh, config.AgentConfig{}, client, facts, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stale fallback error = %v, want context.Canceled", err)
	}
	mu.Lock()
	got := append([]string(nil), paths...)
	mu.Unlock()
	if len(got) != 2 || got[0] != snapshotPath || got[1] != snapshotRefsPath {
		t.Fatalf("request paths = %v, want [%s %s] with no fallback", got, snapshotPath, snapshotRefsPath)
	}
}

func TestInventoryRefsFallbackDoesNotRetry(t *testing.T) {
	t.Parallel()
	entries := []struct {
		name   string
		submit func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error)
	}{
		{
			name: "client.SubmitSnapshot",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return client.SubmitSnapshot(context.Background(), SnapshotRequest{
					CollectedAt:  time.Now().UTC(),
					Facts:        facts,
					SnapshotMode: facts.SnapshotMode,
				})
			},
		},
		{
			name: "submitSnapshotWithRetryAbortOpts",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false)
			},
		},
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			facts := inventoryTestFacts(4, 2)
			state := &inventoryRefsState{}
			var mu sync.Mutex
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, _, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				paths = append(paths, r.URL.Path)
				n := len(paths)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch n {
				case 1:
					refs, confirmed := state.apply(req)
					if !confirmed {
						w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
						return
					}
					writeInventorySnapshotResponse(w, refs)
				case 2:
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"unavailable"}`))
				}
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "agent-tok", false)
			if _, err := entry.submit(client, facts); err != nil {
				t.Fatalf("initial submit error = %v", err)
			}
			_, err := entry.submit(client, facts)
			if err == nil {
				t.Fatal("second submit error = nil, want 503")
			}
			var statusErr *apiStatusError
			if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("second submit error = %v, want 503 status error", err)
			}
			mu.Lock()
			got := append([]string(nil), paths...)
			mu.Unlock()
			wantPaths := []string{snapshotPath, snapshotRefsPath, snapshotPath}
			if len(got) != len(wantPaths) {
				t.Fatalf("request paths = %v, want %v (single inline fallback before 503)", got, wantPaths)
			}
			for i, wantPath := range wantPaths {
				if got[i] != wantPath {
					t.Fatalf("request %d path = %q, want %q", i+1, got[i], wantPath)
				}
			}
		})
	}
}

func TestInventoryRefsBoundingDoesNotMutateCallerReports(t *testing.T) {
	t.Parallel()
	entries := []struct {
		name   string
		submit func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error)
	}{
		{
			name: "client.SubmitSnapshot",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return client.SubmitSnapshot(context.Background(), SnapshotRequest{
					CollectedAt:  time.Now().UTC(),
					Facts:        facts,
					SnapshotMode: facts.SnapshotMode,
				})
			},
		},
		{
			name: "submitSnapshotWithRetryAbortOpts",
			submit: func(client *Client, facts models.SnapshotFacts) (SnapshotResponse, error) {
				return submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false)
			},
		},
	}
	big := strings.Repeat("payload-", 512)
	buildOversizedPackages := func() []models.PackageInfo {
		packages := make([]models.PackageInfo, 0, 1500)
		for range 1500 {
			packages = append(packages, models.PackageInfo{Name: big, Version: big, Ecosystem: "deb", Manager: "dpkg"})
		}
		return packages
	}

	for _, entry := range entries {
		t.Run(entry.name+"/inline", func(t *testing.T) {
			t.Parallel()
			facts := models.SnapshotFacts{
				Host:         models.HostMetadata{Hostname: "web-01", OS: "linux"},
				Packages:     buildOversizedPackages(),
				SnapshotMode: models.SnapshotModeFull,
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion},
				},
			}
			originalReports := cloneCollectorReports(facts.CollectorReports)
			captured := make(chan recordedSnapshot, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, wireBytes, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				captured <- recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "agent-tok", false)
			if _, err := entry.submit(client, facts); err != nil {
				t.Fatalf("submit error = %v", err)
			}
			sent := <-captured
			if !sent.req.Facts.CollectorReports["packages"].Truncated {
				t.Fatal("sent request packages report not marked truncated")
			}
			if !reflect.DeepEqual(facts.CollectorReports, originalReports) {
				t.Fatalf("caller collector reports mutated: got %+v, want %+v", facts.CollectorReports, originalReports)
			}
			if _, exists := facts.CollectorReports["packages"]; exists {
				t.Fatalf("caller collector reports gained packages entry: %+v", facts.CollectorReports)
			}
		})

		t.Run(entry.name+"/fallback", func(t *testing.T) {
			t.Parallel()
			initial := inventoryTestFacts(4, 2)
			changed := inventoryTestFacts(0, 2)
			changed.Packages = buildOversizedPackages()
			changed.CollectorReports = cloneCollectorReports(initial.CollectorReports)
			originalReports := cloneCollectorReports(changed.CollectorReports)

			state := &inventoryRefsState{}
			var mu sync.Mutex
			var recorded []recordedSnapshot
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, wireBytes, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
				n := len(recorded)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch n {
				case 1:
					refs, confirmed := state.apply(req)
					if !confirmed {
						w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
						return
					}
					writeInventorySnapshotResponse(w, refs)
				case 2:
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				case 3:
					refs, confirmed := state.apply(req)
					if !confirmed {
						w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
						return
					}
					writeInventorySnapshotResponse(w, refs)
				default:
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "agent-tok", false)
			if _, err := entry.submit(client, initial); err != nil {
				t.Fatalf("initial submit error = %v", err)
			}
			if _, err := entry.submit(client, changed); err != nil {
				t.Fatalf("changed submit error = %v", err)
			}
			mu.Lock()
			got := append([]recordedSnapshot(nil), recorded...)
			mu.Unlock()
			if len(got) != 3 {
				t.Fatalf("snapshot requests = %d, want 3 (inline, refs 409, fallback inline)", len(got))
			}
			wantPaths := []string{snapshotPath, snapshotRefsPath, snapshotPath}
			for i, wantPath := range wantPaths {
				if got[i].path != wantPath {
					t.Fatalf("request %d path = %q, want %q", i+1, got[i].path, wantPath)
				}
			}
			if !got[1].req.Facts.CollectorReports["packages"].Truncated {
				t.Fatal("ref candidate request packages report not marked truncated")
			}
			if got[1].req.Facts.CollectorReports["container_packages"].Truncated {
				t.Fatal("ref candidate container_packages report unexpectedly truncated")
			}
			if !got[2].req.Facts.CollectorReports["packages"].Truncated {
				t.Fatal("fallback request packages report not marked truncated")
			}
			if !reflect.DeepEqual(changed.CollectorReports, originalReports) {
				t.Fatalf("caller collector reports mutated after fallback: got %+v, want %+v", changed.CollectorReports, originalReports)
			}
			if changed.CollectorReports["packages"].Truncated || changed.CollectorReports["container_packages"].Truncated {
				t.Fatalf("caller collector reports marked truncated: %+v", changed.CollectorReports)
			}
		})
	}
}

func TestInventoryRefsPerKindInlineRefreshCeiling(t *testing.T) {
	t.Run("trimmed packages digest is not confirmed or elided", func(t *testing.T) {
		origNow, origCeiling := agentNowFn, inventoryRefInlineCeiling
		t.Cleanup(func() {
			agentNowFn, inventoryRefInlineCeiling = origNow, origCeiling
		})
		base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
		now := base
		agentNowFn = func() time.Time { return now }
		inventoryRefInlineCeiling = time.Hour

		initial := inventoryTestFacts(4, 2)
		_, pkgDigest, err := models.CanonicalPackagesJSON(initial.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(initial.ContainerPackages)
		if err != nil {
			t.Fatalf("CanonicalContainerPackagesJSON: %v", err)
		}
		big := strings.Repeat("payload-", 512)
		changed := inventoryTestFacts(0, 2)
		changed.Packages = make([]models.PackageInfo, 0, 1500)
		for range 1500 {
			changed.Packages = append(changed.Packages, models.PackageInfo{Name: big, Version: big, Ecosystem: "deb", Manager: "dpkg"})
		}
		changed.CollectorReports = cloneCollectorReports(initial.CollectorReports)
		originalChangedReports := cloneCollectorReports(changed.CollectorReports)

		var mu sync.Mutex
		var recorded []recordedSnapshot
		refs := models.SnapshotInventoryRefs{PackagesSHA256: pkgDigest, ContainerPackagesSHA256: cpkgDigest}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			mu.Unlock()
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		submit := func(facts models.SnapshotFacts) {
			t.Helper()
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  now.UTC(),
				Facts:        facts,
				SnapshotMode: facts.SnapshotMode,
			}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
		}
		submit(initial)
		client.mu.Lock()
		lastPkg := client.lastInlinePackagesAt
		lastCPkg := client.lastInlineContainerPackagesAt
		client.mu.Unlock()
		if !lastPkg.Equal(base) || !lastCPkg.Equal(base) {
			t.Fatalf("initial inline timestamps = (%v, %v), want %v", lastPkg, lastCPkg, base)
		}

		now = base.Add(10 * time.Minute)
		submit(changed)
		client.mu.Lock()
		gotPkg := client.confirmedPackagesSHA256
		gotCPkg := client.confirmedContainerPackagesSHA256
		lastPkg = client.lastInlinePackagesAt
		lastCPkg = client.lastInlineContainerPackagesAt
		attemptPkg := client.lastInlinePackagesAttemptAt
		client.mu.Unlock()
		if gotPkg != "" {
			t.Fatalf("trimmed packages digest confirmed as %q, want cleared (trimmed digest %q)", gotPkg, pkgDigest)
		}
		if !lastPkg.IsZero() {
			t.Fatalf("trimmed upload advanced packages inline timestamp to %v, want zero", lastPkg)
		}
		if !attemptPkg.Equal(now) {
			t.Fatalf("packages inline attempt timestamp = %v, want %v", attemptPkg, now)
		}
		if gotCPkg != cpkgDigest || !lastCPkg.Equal(base) {
			t.Fatalf("container state after trimmed upload = (%q, %v), want (%q, %v)", gotCPkg, lastCPkg, cpkgDigest, base)
		}
		if client.needsInlineRefresh(now) || client.needsInlineRefresh(now.Add(5*time.Minute)) {
			t.Fatal("needsInlineRefresh true before ceiling after trimmed upload")
		}
		if !client.needsInlineRefresh(base.Add(inventoryRefInlineCeiling)) {
			t.Fatal("needsInlineRefresh false at ceiling for confirmed container baseline")
		}

		submit(initial)
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 3 {
			t.Fatalf("snapshot requests = %d, want 3", len(got))
		}
		if got[1].path != snapshotRefsPath || got[1].req.InventoryRefs == nil ||
			got[1].req.InventoryRefs.PackagesSHA256 != "" || got[1].req.InventoryRefs.ContainerPackagesSHA256 != cpkgDigest {
			t.Fatalf("trimmed request path=%q refs=%+v, want container ref only", got[1].path, got[1].req.InventoryRefs)
		}
		if !got[1].req.Facts.CollectorReports["packages"].Truncated {
			t.Fatal("trimmed request packages report not marked truncated")
		}
		if got[2].path != snapshotRefsPath || got[2].req.InventoryRefs == nil ||
			got[2].req.InventoryRefs.PackagesSHA256 != "" || got[2].req.InventoryRefs.ContainerPackagesSHA256 != cpkgDigest {
			t.Fatalf("post-trim request path=%q refs=%+v, want packages inline and container ref", got[2].path, got[2].req.InventoryRefs)
		}
		if len(got[2].req.Facts.Packages) != len(initial.Packages) {
			t.Fatalf("post-trim request inline packages = %d, want %d (trimmed digest must not be elided)", len(got[2].req.Facts.Packages), len(initial.Packages))
		}
		if got[2].req.Facts.CollectorReports["packages"].Truncated {
			t.Fatal("post-trim request packages report unexpectedly truncated")
		}
		if !reflect.DeepEqual(changed.CollectorReports, originalChangedReports) {
			t.Fatalf("caller collector reports mutated: got %+v, want %+v", changed.CollectorReports, originalChangedReports)
		}
	})

	t.Run("long inventory interval still schedules inline refresh after ceiling", func(t *testing.T) {
		origCeiling := inventoryRefInlineCeiling
		origCollect, origID, origPkg := collectFactsFn, scheduleIdentityFn, packageDBFingerprintFn
		t.Cleanup(func() {
			inventoryRefInlineCeiling = origCeiling
			collectFactsFn, scheduleIdentityFn, packageDBFingerprintFn = origCollect, origID, origPkg
		})
		inventoryRefInlineCeiling = 200 * time.Millisecond
		scheduleIdentityFn = func(config.AgentConfig) string { return "" }
		packageDBFingerprintFn = func([]string) string { return "stable-package-db-fingerprint" }
		baseFacts := inventoryTestFacts(4, 2)
		collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
			facts := baseFacts
			facts.SnapshotMode = mode
			return facts
		}

		state := &inventoryRefsState{}
		var mu sync.Mutex
		inlineFull, refUploads := 0, 0
		notify := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/ingest/heartbeat":
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
			case snapshotPath, snapshotRefsPath:
				req, _, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				refs, confirmed := state.apply(req)
				if !confirmed {
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
					return
				}
				writeInventorySnapshotResponse(w, refs)
				mu.Lock()
				if !req.InventoryRefs.IsEmpty() {
					refUploads++
				} else if req.SnapshotMode == models.SnapshotModeFull {
					inlineFull++
					select {
					case notify <- struct{}{}:
					default:
					}
				}
				mu.Unlock()
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = srv.URL
		cfg.AgentToken = "agent-tok"
		cfg.Interval = 20 * time.Millisecond
		cfg.InventoryInterval = 24 * time.Hour
		cfg.Heartbeat = time.Hour
		cfg.LogsEnabled = false
		cfg.EBPFEnabled = false

		done := make(chan int, 1)
		go func() {
			done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), make(chan os.Signal, 1))
		}()
		var stopOnce sync.Once
		stop := func() {
			stopOnce.Do(func() {
				cancel()
				<-done
			})
		}
		defer stop()

		deadline := time.After(5 * time.Second)
		for {
			mu.Lock()
			n := inlineFull
			mu.Unlock()
			if n >= 2 {
				break
			}
			select {
			case <-notify:
			case <-deadline:
				stop()
				mu.Lock()
				defer mu.Unlock()
				t.Fatalf("timed out waiting for 2 scheduled inline full refreshes: inlineFull=%d refUploads=%d", inlineFull, refUploads)
			}
		}
		stop()
		mu.Lock()
		gotInlineFull, gotRefUploads := inlineFull, refUploads
		mu.Unlock()
		if gotInlineFull < 2 {
			t.Fatalf("scheduled inline full refreshes = %d, want >= 2", gotInlineFull)
		}
		if gotRefUploads < 1 {
			t.Fatalf("ref uploads between full refreshes = %d, want >= 1", gotRefUploads)
		}
	})

	t.Run("expired packages ceiling refreshes only packages inline while container ref stays active", func(t *testing.T) {
		origNow, origCeiling := agentNowFn, inventoryRefInlineCeiling
		origCollect, origID, origPkg := collectFactsFn, scheduleIdentityFn, packageDBFingerprintFn
		t.Cleanup(func() {
			agentNowFn, inventoryRefInlineCeiling = origNow, origCeiling
			collectFactsFn, scheduleIdentityFn, packageDBFingerprintFn = origCollect, origID, origPkg
		})

		base := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
		var clockMu sync.Mutex
		now := base
		pkgFP := "stable-package-db-fingerprint"
		useUpdatedContainers := false
		agentNowFn = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		setPhase := func(ts time.Time, fp string, updated bool) {
			clockMu.Lock()
			now = ts
			if fp != "" {
				pkgFP = fp
			}
			useUpdatedContainers = updated
			clockMu.Unlock()
		}
		inventoryRefInlineCeiling = time.Hour
		scheduleIdentityFn = func(config.AgentConfig) string { return "" }
		packageDBFingerprintFn = func([]string) string {
			clockMu.Lock()
			defer clockMu.Unlock()
			return pkgFP
		}

		baseFacts := inventoryTestFacts(4, 2)
		updatedContainerFacts := inventoryTestFacts(4, 3)
		_, pkgDigest, err := models.CanonicalPackagesJSON(baseFacts.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		_, updatedCpkgDigest, err := models.CanonicalContainerPackagesJSON(updatedContainerFacts.ContainerPackages)
		if err != nil {
			t.Fatalf("CanonicalContainerPackagesJSON: %v", err)
		}

		collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
			clockMu.Lock()
			updated := useUpdatedContainers
			clockMu.Unlock()
			facts := baseFacts
			if updated {
				facts = updatedContainerFacts
			}
			facts.SnapshotMode = mode
			if mode == models.SnapshotModeFast {
				facts.Packages = nil
				facts.ContainerPackages = nil
			}
			return facts
		}

		state := &inventoryRefsState{}
		type capturedReq struct {
			path string
			req  SnapshotRequest
		}
		var mu sync.Mutex
		var captured []capturedReq
		gotUpload := make(chan int, 16)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/ingest/heartbeat":
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
			case snapshotPath, snapshotRefsPath:
				req, _, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				refs, confirmed := state.apply(req)
				if !confirmed {
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
					return
				}
				if req.SnapshotMode == models.SnapshotModeFull {
					mu.Lock()
					captured = append(captured, capturedReq{path: r.URL.Path, req: req})
					n := len(captured)
					mu.Unlock()
					select {
					case gotUpload <- n:
					default:
					}
				}
				writeInventorySnapshotResponse(w, refs)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = srv.URL
		cfg.AgentToken = "agent-tok"
		cfg.Interval = 25 * time.Millisecond
		cfg.InventoryInterval = 24 * time.Hour
		cfg.Heartbeat = time.Hour
		cfg.LogsEnabled = false
		cfg.EBPFEnabled = false

		reload := make(chan os.Signal, 1)
		done := make(chan int, 1)
		client := NewClient(srv.URL, "agent-tok", false)
		go func() {
			done <- runDaemonWithTrigger(ctx, cfg, client, ebpf.NewSensor(ebpf.SensorOptions{}), reload)
		}()
		var stopOnce sync.Once
		stop := func() {
			stopOnce.Do(func() {
				cancel()
				<-done
			})
		}
		defer stop()

		waitForCount := func(target int) {
			t.Helper()
			deadline := time.After(5 * time.Second)
			for {
				mu.Lock()
				n := len(captured)
				mu.Unlock()
				if n >= target {
					return
				}
				select {
				case <-gotUpload:
				case <-deadline:
					stop()
					mu.Lock()
					defer mu.Unlock()
					t.Fatalf("timed out waiting for full upload #%d (got %d)", target, len(captured))
				}
			}
		}
		waitForClient := func(desc string, cond func() bool) {
			t.Helper()
			deadline := time.After(5 * time.Second)
			for {
				client.mu.Lock()
				ok := cond()
				client.mu.Unlock()
				if ok {
					return
				}
				select {
				case <-deadline:
					stop()
					t.Fatalf("timed out waiting for %s", desc)
				case <-time.After(5 * time.Millisecond):
				}
			}
		}

		// Upload #1 (initial inline at base); once confirmed, advance +30m and trigger container change.
		waitForCount(1)
		waitForClient("initial confirmation", func() bool {
			return client.confirmedPackagesSHA256 == pkgDigest && !client.lastInlinePackagesAt.IsZero()
		})
		setPhase(base.Add(30*time.Minute), "container-changed-fingerprint", true)
		// Wait for upload #2 (pkg ref + inline container at +30m), then advance to +61m (packages expired, container fresh).
		waitForCount(2)
		waitForClient("updated container confirmation", func() bool {
			return client.confirmedContainerPackagesSHA256 == updatedCpkgDigest && client.lastInlineContainerPackagesAt.Equal(base.Add(30*time.Minute))
		})
		setPhase(base.Add(61*time.Minute), "", true)
		waitForCount(3)
		waitForClient("refreshed packages confirmation", func() bool {
			return client.lastInlinePackagesAt.Equal(base.Add(61 * time.Minute))
		})
		// Trigger SIGHUP to prove explicit forceFull still sends both inventories inline.
		reload <- os.Interrupt
		waitForCount(4)
		stop()

		mu.Lock()
		defer mu.Unlock()
		u2 := captured[1]
		if u2.path != snapshotRefsPath || u2.req.InventoryRefs == nil ||
			u2.req.InventoryRefs.PackagesSHA256 != pkgDigest || u2.req.InventoryRefs.ContainerPackagesSHA256 != "" ||
			len(u2.req.Facts.Packages) != 0 || len(u2.req.Facts.ContainerPackages) != len(updatedContainerFacts.ContainerPackages) {
			t.Fatalf("upload #2 path=%q refs=%+v inline=(%d,%d), want pkg ref + inline container",
				u2.path, u2.req.InventoryRefs, len(u2.req.Facts.Packages), len(u2.req.Facts.ContainerPackages))
		}
		u3 := captured[2]
		if u3.path != snapshotRefsPath || u3.req.InventoryRefs == nil ||
			u3.req.InventoryRefs.PackagesSHA256 != "" || u3.req.InventoryRefs.ContainerPackagesSHA256 != updatedCpkgDigest ||
			len(u3.req.Facts.Packages) != len(updatedContainerFacts.Packages) || len(u3.req.Facts.ContainerPackages) != 0 {
			t.Fatalf("upload #3 (packages ceiling expired, container fresh) path=%q refs=%+v inline=(%d,%d), want inline pkg + container ref",
				u3.path, u3.req.InventoryRefs, len(u3.req.Facts.Packages), len(u3.req.Facts.ContainerPackages))
		}
		u4 := captured[3]
		if u4.path != snapshotPath || u4.req.InventoryRefs != nil ||
			len(u4.req.Facts.Packages) != len(updatedContainerFacts.Packages) || len(u4.req.Facts.ContainerPackages) != len(updatedContainerFacts.ContainerPackages) {
			t.Fatalf("upload #4 (SIGHUP forceFull) path=%q refs=%+v inline=(%d,%d), want both inline on /snapshot",
				u4.path, u4.req.InventoryRefs, len(u4.req.Facts.Packages), len(u4.req.Facts.ContainerPackages))
		}
	})
}

func TestInventoryRefsTruncatedInventoryDoesNotSpinFullScans(t *testing.T) {
	t.Run("trimmed packages", func(t *testing.T) {
		origNow, origCeiling := agentNowFn, inventoryRefInlineCeiling
		t.Cleanup(func() {
			agentNowFn, inventoryRefInlineCeiling = origNow, origCeiling
		})
		base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
		now := base
		agentNowFn = func() time.Time { return now }
		inventoryRefInlineCeiling = time.Hour

		initial := inventoryTestFacts(4, 0)
		_, pkgDigest, err := models.CanonicalPackagesJSON(initial.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		big := strings.Repeat("payload-", 512)
		changed := inventoryTestFacts(0, 0)
		changed.Packages = make([]models.PackageInfo, 0, 1500)
		for range 1500 {
			changed.Packages = append(changed.Packages, models.PackageInfo{Name: big, Version: big, Ecosystem: "deb", Manager: "dpkg"})
		}
		changed.CollectorReports = cloneCollectorReports(initial.CollectorReports)

		var mu sync.Mutex
		var recorded []recordedSnapshot
		refs := models.SnapshotInventoryRefs{PackagesSHA256: pkgDigest}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			mu.Unlock()
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		submit := func(facts models.SnapshotFacts) {
			t.Helper()
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  now.UTC(),
				Facts:        facts,
				SnapshotMode: facts.SnapshotMode,
			}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
		}
		submit(initial)
		now = base.Add(5 * time.Minute)
		submit(changed)

		client.mu.Lock()
		confirmedPkg := client.confirmedPackagesSHA256
		lastPkg := client.lastInlinePackagesAt
		client.mu.Unlock()
		if confirmedPkg != "" || !lastPkg.IsZero() {
			t.Fatalf("after trimmed upload confirmed=%q lastInline=%v, want cleared", confirmedPkg, lastPkg)
		}
		for _, at := range []time.Time{now, now.Add(5 * time.Minute), base.Add(inventoryRefInlineCeiling), base.Add(2 * inventoryRefInlineCeiling)} {
			if client.needsInlineRefresh(at) {
				t.Fatalf("needsInlineRefresh(%v) = true after trimmed upload, want false", at)
			}
		}

		submit(initial)
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 3 {
			t.Fatalf("snapshot requests = %d, want 3", len(got))
		}
		if !got[1].req.Facts.CollectorReports["packages"].Truncated {
			t.Fatal("trimmed request packages report not marked truncated")
		}
		if got[2].path != snapshotPath || !got[2].req.InventoryRefs.IsEmpty() {
			t.Fatalf("post-trim request path=%q refs=%+v, want inline without refs", got[2].path, got[2].req.InventoryRefs)
		}
		if len(got[2].req.Facts.Packages) != len(initial.Packages) {
			t.Fatalf("post-trim request inline packages = %d, want %d (trimmed digest must not be elided)", len(got[2].req.Facts.Packages), len(initial.Packages))
		}
	})

	t.Run("unavailable packages collector", func(t *testing.T) {
		origNow, origCeiling := agentNowFn, inventoryRefInlineCeiling
		t.Cleanup(func() {
			agentNowFn, inventoryRefInlineCeiling = origNow, origCeiling
		})
		base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
		now := base
		agentNowFn = func() time.Time { return now }
		inventoryRefInlineCeiling = time.Hour

		initial := inventoryTestFacts(4, 2)
		_, pkgDigest, err := models.CanonicalPackagesJSON(initial.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(initial.ContainerPackages)
		if err != nil {
			t.Fatalf("CanonicalContainerPackagesJSON: %v", err)
		}
		unavailable := inventoryTestFacts(0, 2)
		unavailable.CollectorReports = cloneCollectorReports(initial.CollectorReports)
		rep := unavailable.CollectorReports["packages"]
		rep.Status = models.CollectorStatusPartial
		rep.Error = "collector unavailable"
		rep.Truncated = false
		unavailable.CollectorReports["packages"] = rep

		var mu sync.Mutex
		var recorded []recordedSnapshot
		refs := models.SnapshotInventoryRefs{PackagesSHA256: pkgDigest, ContainerPackagesSHA256: cpkgDigest}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			mu.Unlock()
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		submit := func(facts models.SnapshotFacts) {
			t.Helper()
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  now.UTC(),
				Facts:        facts,
				SnapshotMode: facts.SnapshotMode,
			}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
		}
		submit(initial)
		now = base.Add(5 * time.Minute)
		submit(unavailable)

		client.mu.Lock()
		confirmedPkg := client.confirmedPackagesSHA256
		lastPkg := client.lastInlinePackagesAt
		confirmedCPkg := client.confirmedContainerPackagesSHA256
		client.mu.Unlock()
		if confirmedPkg != "" || !lastPkg.IsZero() {
			t.Fatalf("after unavailable packages confirmed=%q lastInline=%v, want cleared", confirmedPkg, lastPkg)
		}
		if confirmedCPkg != cpkgDigest {
			t.Fatalf("container digest after unavailable packages = %q, want %q", confirmedCPkg, cpkgDigest)
		}
		if client.needsInlineRefresh(now) || client.needsInlineRefresh(now.Add(5*time.Minute)) {
			t.Fatal("needsInlineRefresh true before ceiling after unavailable packages")
		}

		submit(initial)
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 3 {
			t.Fatalf("snapshot requests = %d, want 3", len(got))
		}
		if got[2].path != snapshotRefsPath || got[2].req.InventoryRefs == nil ||
			got[2].req.InventoryRefs.PackagesSHA256 != "" || got[2].req.InventoryRefs.ContainerPackagesSHA256 != cpkgDigest {
			t.Fatalf("post-unavailable request path=%q refs=%+v, want packages inline and container ref", got[2].path, got[2].req.InventoryRefs)
		}
		if len(got[2].req.Facts.Packages) != len(initial.Packages) {
			t.Fatalf("post-unavailable inline packages = %d, want %d", len(got[2].req.Facts.Packages), len(initial.Packages))
		}
	})
}

func TestInventoryRefsEmptyResponseClearsConfirmedDigests(t *testing.T) {
	t.Parallel()
	entries := []struct {
		name         string
		responseBody string
	}{
		{name: "null inventory_refs", responseBody: `{"snapshot_id":"snap-2","host_id":"host-1"}`},
		{name: "empty digest fields", responseBody: `{"snapshot_id":"snap-2","host_id":"host-1","inventory_refs":{"packages_sha256":""}}`},
	}
	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			initial := inventoryTestFacts(4, 2)
			changed := inventoryTestFacts(6, 3)
			state := &inventoryRefsState{}
			var mu sync.Mutex
			var recorded []recordedSnapshot
			count := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, wireBytes, ok := decodeSnapshotBody(t, r)
				if !ok {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
				count++
				n := count
				mu.Unlock()
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.Header().Set("Content-Type", "application/json")
				if n == 2 {
					_, _ = w.Write([]byte(entry.responseBody))
					return
				}
				refs, confirmed := state.apply(req)
				if !confirmed {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(SnapshotResponse{
					SnapshotID:    fmt.Sprintf("snap-%d", n),
					HostID:        "host-1",
					InventoryRefs: &refs,
				})
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "agent-tok", false)
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  time.Now().UTC(),
				Facts:        initial,
				SnapshotMode: initial.SnapshotMode,
			}); err != nil {
				t.Fatalf("first SubmitSnapshot() error = %v", err)
			}
			client.mu.Lock()
			initialPkg, initialCPkg := client.confirmedPackagesSHA256, client.confirmedContainerPackagesSHA256
			client.mu.Unlock()
			if initialPkg == "" || initialCPkg == "" {
				t.Fatalf("initial submit confirmed (%q, %q), want both digests", initialPkg, initialCPkg)
			}

			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  time.Now().UTC(),
				Facts:        changed,
				SnapshotMode: changed.SnapshotMode,
			}); err != nil {
				t.Fatalf("second SubmitSnapshot() error = %v", err)
			}
			client.mu.Lock()
			pkg := client.confirmedPackagesSHA256
			cpkg := client.confirmedContainerPackagesSHA256
			lastPkg := client.lastInlinePackagesAt
			lastCPkg := client.lastInlineContainerPackagesAt
			client.mu.Unlock()
			if pkg != "" || cpkg != "" || !lastPkg.IsZero() || !lastCPkg.IsZero() {
				t.Fatalf("confirmed state after empty response = pkg=%q cpkg=%q lastPkg=%v lastCPkg=%v, want cleared", pkg, cpkg, lastPkg, lastCPkg)
			}
			if client.needsInlineRefresh(time.Now().Add(2 * inventoryRefInlineCeiling)) {
				t.Fatal("needsInlineRefresh true after empty response")
			}

			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  time.Now().UTC(),
				Facts:        initial,
				SnapshotMode: initial.SnapshotMode,
			}); err != nil {
				t.Fatalf("third SubmitSnapshot() error = %v", err)
			}
			mu.Lock()
			got := append([]recordedSnapshot(nil), recorded...)
			mu.Unlock()
			if len(got) != 3 {
				t.Fatalf("snapshot requests = %d, want 3", len(got))
			}
			if got[1].req.InventoryRefs != nil {
				t.Fatalf("second request unexpectedly used refs: %+v", got[1].req.InventoryRefs)
			}
			if got[2].path != snapshotPath || !got[2].req.InventoryRefs.IsEmpty() || len(got[2].req.Facts.Packages) != len(initial.Packages) {
				t.Fatalf("post-empty request path=%q refs=%+v packages=%d, want inline full", got[2].path, got[2].req.InventoryRefs, len(got[2].req.Facts.Packages))
			}
		})
	}
}

func TestInventoryRefsFastResponseStaleConfirmations(t *testing.T) {
	t.Parallel()
	t.Run("null inventory_refs clears both confirmations", func(t *testing.T) {
		t.Parallel()
		initial := inventoryTestFacts(4, 2)
		fast := inventoryTestFacts(0, 0)
		fast.SnapshotMode = models.SnapshotModeFast
		state := &inventoryRefsState{}
		var mu sync.Mutex
		var recorded []recordedSnapshot
		count := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			count++
			n := count
			mu.Unlock()
			if n == 2 {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-2", HostID: "host-1"})
				return
			}
			refs, confirmed := state.apply(req)
			if !confirmed {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				return
			}
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		submit := func(facts models.SnapshotFacts) {
			t.Helper()
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  time.Now().UTC(),
				Facts:        facts,
				SnapshotMode: facts.SnapshotMode,
			}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
		}
		submit(initial)
		client.mu.Lock()
		pkg, cpkg := client.confirmedPackagesSHA256, client.confirmedContainerPackagesSHA256
		client.mu.Unlock()
		if pkg == "" || cpkg == "" {
			t.Fatalf("initial submit confirmed (%q, %q), want both digests", pkg, cpkg)
		}

		submit(fast)
		client.mu.Lock()
		pkg = client.confirmedPackagesSHA256
		cpkg = client.confirmedContainerPackagesSHA256
		lastPkg := client.lastInlinePackagesAt
		lastCPkg := client.lastInlineContainerPackagesAt
		client.mu.Unlock()
		if pkg != "" || cpkg != "" || !lastPkg.IsZero() || !lastCPkg.IsZero() {
			t.Fatalf("confirmed state after fast null response = pkg=%q cpkg=%q lastPkg=%v lastCPkg=%v, want cleared", pkg, cpkg, lastPkg, lastCPkg)
		}

		submit(initial)
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 3 {
			t.Fatalf("snapshot requests = %d, want 3", len(got))
		}
		if got[1].req.SnapshotMode != models.SnapshotModeFast {
			t.Fatalf("second request mode = %q, want fast", got[1].req.SnapshotMode)
		}
		if got[2].path != snapshotPath || !got[2].req.InventoryRefs.IsEmpty() ||
			len(got[2].req.Facts.Packages) != len(initial.Packages) ||
			len(got[2].req.Facts.ContainerPackages) != len(initial.ContainerPackages) {
			t.Fatalf("post-fast request path=%q refs=%+v inline=(%d, %d), want full inline",
				got[2].path, got[2].req.InventoryRefs, len(got[2].req.Facts.Packages), len(got[2].req.Facts.ContainerPackages))
		}
	})

	t.Run("changed packages digest clears only stale packages confirmation", func(t *testing.T) {
		t.Parallel()
		initial := inventoryTestFacts(4, 2)
		fast := inventoryTestFacts(0, 0)
		fast.SnapshotMode = models.SnapshotModeFast
		_, pkgDigest, err := models.CanonicalPackagesJSON(initial.Packages)
		if err != nil {
			t.Fatalf("CanonicalPackagesJSON: %v", err)
		}
		_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(initial.ContainerPackages)
		if err != nil {
			t.Fatalf("CanonicalContainerPackagesJSON: %v", err)
		}
		otherPkgDigest := strings.Repeat("0", 64)
		if otherPkgDigest == pkgDigest {
			t.Fatal("test fixture digest collision")
		}
		state := &inventoryRefsState{}
		var mu sync.Mutex
		var recorded []recordedSnapshot
		count := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, wireBytes, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			recorded = append(recorded, recordedSnapshot{path: r.URL.Path, req: req, wireBytes: wireBytes})
			count++
			n := count
			mu.Unlock()
			if n == 2 {
				writeInventorySnapshotResponse(w, models.SnapshotInventoryRefs{
					PackagesSHA256:          otherPkgDigest,
					ContainerPackagesSHA256: cpkgDigest,
				})
				return
			}
			refs, confirmed := state.apply(req)
			if !confirmed {
				w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
				return
			}
			writeInventorySnapshotResponse(w, refs)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "agent-tok", false)
		submit := func(facts models.SnapshotFacts) {
			t.Helper()
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
				CollectedAt:  time.Now().UTC(),
				Facts:        facts,
				SnapshotMode: facts.SnapshotMode,
			}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
		}
		submit(initial)
		client.mu.Lock()
		gotPkg, gotCPkg := client.confirmedPackagesSHA256, client.confirmedContainerPackagesSHA256
		client.mu.Unlock()
		if gotPkg != pkgDigest || gotCPkg != cpkgDigest {
			t.Fatalf("initial confirmed = (%q, %q), want (%q, %q)", gotPkg, gotCPkg, pkgDigest, cpkgDigest)
		}

		submit(fast)
		client.mu.Lock()
		gotPkg = client.confirmedPackagesSHA256
		gotCPkg = client.confirmedContainerPackagesSHA256
		lastPkg := client.lastInlinePackagesAt
		lastCPkg := client.lastInlineContainerPackagesAt
		client.mu.Unlock()
		if gotPkg != "" || !lastPkg.IsZero() {
			t.Fatalf("stale packages confirmation retained: pkg=%q lastPkg=%v", gotPkg, lastPkg)
		}
		if gotCPkg != cpkgDigest || lastCPkg.IsZero() {
			t.Fatalf("matching container confirmation = (%q, %v), want (%q, non-zero)", gotCPkg, lastCPkg, cpkgDigest)
		}

		submit(initial)
		mu.Lock()
		got := append([]recordedSnapshot(nil), recorded...)
		mu.Unlock()
		if len(got) != 3 {
			t.Fatalf("snapshot requests = %d, want 3", len(got))
		}
		if got[1].req.SnapshotMode != models.SnapshotModeFast {
			t.Fatalf("second request mode = %q, want fast", got[1].req.SnapshotMode)
		}
		third := got[2]
		if third.req.InventoryRefs == nil || third.req.InventoryRefs.PackagesSHA256 != "" || third.req.InventoryRefs.ContainerPackagesSHA256 != cpkgDigest {
			t.Fatalf("post-fast request inventory_refs = %+v, want only container_packages_sha256=%q", third.req.InventoryRefs, cpkgDigest)
		}
		if len(third.req.Facts.Packages) != len(initial.Packages) || len(third.req.Facts.ContainerPackages) != 0 {
			t.Fatalf("post-fast request inline counts = (%d, %d), want (%d, 0)",
				len(third.req.Facts.Packages), len(third.req.Facts.ContainerPackages), len(initial.Packages))
		}
	})
}

func TestInventoryRefsAbortCancelsMidFlightFallback(t *testing.T) {
	origCeiling := inventoryRefInlineCeiling
	t.Cleanup(func() { inventoryRefInlineCeiling = origCeiling })
	inventoryRefInlineCeiling = 24 * time.Hour

	facts := inventoryTestFacts(4, 2)
	state := &inventoryRefsState{}
	abort := make(chan struct{})
	fallbackStarted := make(chan struct{})
	var startedOnce sync.Once
	var mu sync.Mutex
	var refRequests, fallbackRequests, snapshotRequests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case snapshotRefsPath:
			req, _, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = req
			mu.Lock()
			refRequests++
			mu.Unlock()
			w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
		case snapshotPath:
			req, _, ok := decodeSnapshotBody(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			snapshotRequests++
			block := refRequests > 0
			mu.Unlock()
			if !block {
				refs, confirmed := state.apply(req)
				if !confirmed {
					w.Header().Set(models.CapabilityHeader, models.CapabilityInventoryRefsV1)
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"code":"inventory_ref_missing"}`))
					return
				}
				writeInventorySnapshotResponse(w, refs)
				return
			}
			mu.Lock()
			fallbackRequests++
			mu.Unlock()
			startedOnce.Do(func() { close(fallbackStarted) })
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "agent-tok", false)
	if _, err := submitSnapshotWithRetryAbortOpts(context.Background(), nil, config.AgentConfig{}, client, facts, false); err != nil {
		t.Fatalf("initial submit error = %v", err)
	}

	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		_, err := submitSnapshotWithRetryAbortOpts(context.Background(), abort, config.AgentConfig{}, client, facts, false)
		errCh <- err
	}()
	select {
	case <-fallbackStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for inline fallback to start")
	}
	close(abort)
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("aborted fallback error = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("aborted fallback took %v, want prompt cancellation", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("submit did not return promptly after abort")
	}
	mu.Lock()
	gotRefs, gotFallback, gotSnapshots := refRequests, fallbackRequests, snapshotRequests
	mu.Unlock()
	if gotRefs != 1 || gotFallback != 1 || gotSnapshots != 2 {
		t.Fatalf("requests refs=%d fallback=%d snapshots=%d, want refs=1 fallback=1 snapshots=2 (initial + canceled fallback)", gotRefs, gotFallback, gotSnapshots)
	}
}
