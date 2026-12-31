package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestSubmitSnapshotGzipAndLongTimeout(t *testing.T) {
	origDefault, origSnapshot := defaultRequestTimeout, snapshotSubmitTimeout
	defaultRequestTimeout = 20 * time.Millisecond
	snapshotSubmitTimeout = 2 * time.Second
	t.Cleanup(func() {
		defaultRequestTimeout = origDefault
		snapshotSubmitTimeout = origSnapshot
	})

	type captured struct {
		contentType     string
		contentEncoding string
		body            []byte
	}
	capturedCh := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Outlast defaultRequestTimeout so only the snapshot timeout can succeed.
		time.Sleep(100 * time.Millisecond)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		capturedCh <- captured{
			contentType:     r.Header.Get("Content-Type"),
			contentEncoding: r.Header.Get("Content-Encoding"),
			body:            raw,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "secret-token", false)
	req := SnapshotRequest{
		CollectedAt: time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC),
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.0.13", Ecosystem: "deb", Manager: "dpkg"},
			},
		},
		Tags: map[string]string{"env": "prod"},
	}

	got, err := client.SubmitSnapshot(context.Background(), req)
	if err != nil {
		t.Fatalf("SubmitSnapshot() error = %v", err)
	}
	if got.SnapshotID != "snap-1" || got.HostID != "host-1" {
		t.Fatalf("SubmitSnapshot() = %+v, want snap-1/host-1", got)
	}

	sent := <-capturedCh
	if sent.contentEncoding != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", sent.contentEncoding)
	}
	if sent.contentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", sent.contentType)
	}

	zr, err := gzip.NewReader(bytes.NewReader(sent.body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	var decoded SnapshotRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode gzip body: %v", err)
	}
	if !decoded.CollectedAt.Equal(req.CollectedAt) {
		t.Errorf("CollectedAt = %v, want %v", decoded.CollectedAt, req.CollectedAt)
	}
	if !reflect.DeepEqual(decoded.Facts, req.Facts) {
		t.Errorf("Facts = %+v, want %+v", decoded.Facts, req.Facts)
	}
	if !reflect.DeepEqual(decoded.Tags, req.Tags) {
		t.Errorf("Tags = %+v, want %+v", decoded.Tags, req.Tags)
	}
}

func TestSubmitSnapshotAsyncAccepted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		resp   SnapshotResponse
	}{
		{
			name:   "202 accepted",
			status: http.StatusAccepted,
			resp:   SnapshotResponse{SnapshotID: "snap-2", HostID: "host-1", Status: "accepted", AnalysisStatus: "pending"},
		},
		{
			name:   "200 sync",
			status: http.StatusOK,
			resp:   SnapshotResponse{SnapshotID: "snap-3", HostID: "host-1", PostureScore: 88},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			type requestInfo struct {
				path  string
				async string
			}
			requests := make(chan requestInfo, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- requestInfo{path: r.URL.Path, async: r.URL.Query().Get("async")}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(tc.resp)
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "secret-token", false)
			got, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{CollectedAt: time.Now().UTC()})
			if err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
			if !reflect.DeepEqual(got, tc.resp) {
				t.Errorf("SubmitSnapshot() = %+v, want %+v", got, tc.resp)
			}
			sent := <-requests
			if sent.path != snapshotPath {
				t.Errorf("path = %q, want %q", sent.path, snapshotPath)
			}
			if sent.async != "1" {
				t.Errorf("async query = %q, want 1", sent.async)
			}
		})
	}
}

func TestSubmitSnapshotBoundsOversizedEnvelopeHonestly(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("payload-", 512)
	cases := []struct {
		name      string
		reportKey string
		build     func(*models.SnapshotFacts) int
	}{
		{
			name:      "packages",
			reportKey: "packages",
			build: func(f *models.SnapshotFacts) int {
				for range 1500 {
					f.Packages = append(f.Packages, models.PackageInfo{Name: big, Version: big, Ecosystem: "deb", Manager: "dpkg"})
				}
				return len(f.Packages)
			},
		},
		{
			name:      "container packages",
			reportKey: "container_packages",
			build: func(f *models.SnapshotFacts) int {
				for range 1500 {
					f.ContainerPackages = append(f.ContainerPackages, models.ContainerPackageInfo{ContainerID: "c", Name: big, Version: big, Ecosystem: "deb", Manager: "dpkg"})
				}
				return len(f.ContainerPackages)
			},
		},
		{
			name:      "loaded libraries",
			reportKey: "loaded_libraries",
			build: func(f *models.SnapshotFacts) int {
				for i := range 1500 {
					f.LoadedLibraries = append(f.LoadedLibraries, models.LoadedLibrary{PID: i + 1, Device: "08:01", Inode: uint64(i + 1), Version: big, Provenance: "elf_build_id+dpkg_owner"})
				}
				return len(f.LoadedLibraries)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			type captured struct {
				body []byte
			}
			ch := make(chan captured, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				ch <- captured{body: raw}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
			}))
			defer srv.Close()

			facts := &models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
				CollectorReports: map[string]models.CollectorReport{
					tc.reportKey: {Status: models.CollectorStatusComplete, Authoritative: true},
				},
			}
			originalLen := tc.build(facts)
			client := NewClient(srv.URL, "secret-token", false)
			if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{CollectedAt: time.Now().UTC(), Facts: *facts}); err != nil {
				t.Fatalf("SubmitSnapshot() error = %v", err)
			}
			sent := <-ch
			zr, err := gzip.NewReader(bytes.NewReader(sent.body))
			if err != nil {
				t.Fatalf("gzip.NewReader: %v", err)
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Fatalf("read gzip body: %v", err)
			}
			if len(raw) > maxSnapshotUncompressedBytes {
				t.Fatalf("uncompressed envelope = %d bytes, want <= %d", len(raw), maxSnapshotUncompressedBytes)
			}
			var decoded SnapshotRequest
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			rep, ok := decoded.Facts.CollectorReports[tc.reportKey]
			if !ok || !rep.Truncated || rep.Authoritative || rep.Status != models.CollectorStatusPartial {
				t.Fatalf("collector report = %+v, want truncated non-authoritative partial", rep)
			}
			var gotLen int
			switch tc.reportKey {
			case "packages":
				gotLen = len(decoded.Facts.Packages)
			case "container_packages":
				gotLen = len(decoded.Facts.ContainerPackages)
			case "loaded_libraries":
				gotLen = len(decoded.Facts.LoadedLibraries)
			}
			if gotLen >= originalLen {
				t.Fatalf("trimmed slice len = %d, want < %d", gotLen, originalLen)
			}
		})
	}
}

func TestTrimSnapshotToEnvelopeTrimsCryptoAssetsFirst(t *testing.T) {
	t.Parallel()
	req := SnapshotRequest{
		Facts: models.SnapshotFacts{
			CryptoAssets: &models.CryptoAssetEvidence{
				TrustAnchorTotal: 1,
				TrustAnchors: []models.CATrustAnchor{{
					SourcePath: "/etc/ssl/certs/ca-certificates.crt",
					Subject:    "CN=Test CA",
					Issuer:     "CN=Test CA",
					SHA256:     strings.Repeat("a", 64),
				}},
			},
			LoadedLibraries: []models.LoadedLibrary{{PID: 1, Device: "08:01", Inode: 2}},
			CollectorReports: map[string]models.CollectorReport{
				"crypto_assets":    {Status: models.CollectorStatusComplete, Authoritative: true},
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		},
	}
	if !trimSnapshotToEnvelope(&req) {
		t.Fatal("trimSnapshotToEnvelope returned false")
	}
	if req.Facts.CryptoAssets != nil {
		t.Fatalf("CryptoAssets = %+v, want nil", req.Facts.CryptoAssets)
	}
	if len(req.Facts.LoadedLibraries) != 1 {
		t.Fatalf("LoadedLibraries = %+v, want retained until next trim", req.Facts.LoadedLibraries)
	}
	report := req.Facts.CollectorReports["crypto_assets"]
	if !report.Truncated || report.Authoritative || report.Status != models.CollectorStatusPartial {
		t.Fatalf("crypto_assets report = %+v, want truncated non-authoritative partial", report)
	}
	if req.Facts.CollectorReports["loaded_libraries"].Truncated {
		t.Fatal("loaded_libraries report marked truncated before its own trim step")
	}
}

func requireTruncatedCollectorObservation(t *testing.T, name string, rep models.CollectorReport) {
	t.Helper()
	if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !rep.Truncated {
		t.Fatalf("%s report = %+v, want partial non-authoritative truncated", name, rep)
	}
	if rep.Observation == nil {
		t.Fatalf("%s report missing observation", name)
	}
	if rep.Observation.State != models.ObservationStateUnknown || rep.Observation.Reason != models.ObservationReasonTruncated {
		t.Fatalf("%s observation = %+v, want unknown/truncated", name, rep.Observation)
	}
	if rep.Observation.SchemaVersion != models.CurrentObservationSchemaVersion {
		t.Fatalf("%s observation schema = %d, want %d", name, rep.Observation.SchemaVersion, models.CurrentObservationSchemaVersion)
	}
	if rep.Observation.ObservedAt == nil || rep.Observation.ObservedAt.IsZero() {
		t.Fatalf("%s observation observed_at = %v, want non-zero", name, rep.Observation.ObservedAt)
	}
	if err := models.ValidateObservation(*rep.Observation); err != nil {
		t.Fatalf("%s observation invalid: %v", name, err)
	}
}

func encodeSnapshotRequestBytes(t *testing.T, req SnapshotRequest) int {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(req); err != nil {
		t.Fatalf("encode snapshot request: %v", err)
	}
	return buf.Len()
}

func TestBoundSnapshotRequestTrimsWithTruncatedObservation(t *testing.T) {
	t.Run("packages only non-empty", func(t *testing.T) {
		big := strings.Repeat("p", 350<<10)
		req := SnapshotRequest{Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}}
		for i := 0; i < 16; i++ {
			req.Facts.Packages = append(req.Facts.Packages, models.PackageInfo{Name: big, Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"})
		}
		original := len(req.Facts.Packages)
		if err := boundSnapshotRequest(&req); err != nil {
			t.Fatalf("boundSnapshotRequest: %v", err)
		}
		if got := encodeSnapshotRequestBytes(t, req); got > maxSnapshotUncompressedBytes {
			t.Fatalf("bounded request = %d bytes, want <= %d", got, maxSnapshotUncompressedBytes)
		}
		if len(req.Facts.Packages) == 0 || len(req.Facts.Packages) >= original {
			t.Fatalf("packages len = %d, want partial non-empty subset of %d", len(req.Facts.Packages), original)
		}
		requireTruncatedCollectorObservation(t, "packages", req.Facts.CollectorReports["packages"])
	})

	t.Run("processes only non-empty", func(t *testing.T) {
		args := strings.Repeat("a", 1500)
		req := SnapshotRequest{Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
			CollectorReports: map[string]models.CollectorReport{
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}}
		for i := 0; i < 3000; i++ {
			req.Facts.Processes = append(req.Facts.Processes, models.ProcessInfo{PID: i + 1, PPID: 1, User: "root", Comm: "app", Args: args})
		}
		original := len(req.Facts.Processes)
		if err := boundSnapshotRequest(&req); err != nil {
			t.Fatalf("boundSnapshotRequest: %v", err)
		}
		if got := encodeSnapshotRequestBytes(t, req); got > maxSnapshotUncompressedBytes {
			t.Fatalf("bounded request = %d bytes, want <= %d", got, maxSnapshotUncompressedBytes)
		}
		if len(req.Facts.Processes) == 0 || len(req.Facts.Processes) >= original {
			t.Fatalf("processes len = %d, want partial non-empty subset of %d", len(req.Facts.Processes), original)
		}
		requireTruncatedCollectorObservation(t, "processes", req.Facts.CollectorReports["processes"])
	})

	t.Run("packages and processes together", func(t *testing.T) {
		big := strings.Repeat("p", 350<<10)
		args := strings.Repeat("a", 1500)
		req := SnapshotRequest{Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}}
		for i := 0; i < 8; i++ {
			req.Facts.Packages = append(req.Facts.Packages, models.PackageInfo{Name: big, Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"})
		}
		for i := 0; i < 3000; i++ {
			req.Facts.Processes = append(req.Facts.Processes, models.ProcessInfo{PID: i + 1, PPID: 1, User: "root", Comm: "app", Args: args})
		}
		if err := boundSnapshotRequest(&req); err != nil {
			t.Fatalf("boundSnapshotRequest: %v", err)
		}
		if got := encodeSnapshotRequestBytes(t, req); got > maxSnapshotUncompressedBytes {
			t.Fatalf("bounded request = %d bytes, want <= %d", got, maxSnapshotUncompressedBytes)
		}
		requireTruncatedCollectorObservation(t, "packages", req.Facts.CollectorReports["packages"])
		requireTruncatedCollectorObservation(t, "processes", req.Facts.CollectorReports["processes"])
	})
}

func TestSubmitSnapshotTrimsWithInventoryRefsAndInlineFallback(t *testing.T) {
	big := strings.Repeat("p", 350<<10)
	args := strings.Repeat("a", 1500)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web-01", OS: "linux"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	for i := 0; i < 4; i++ {
		facts.Packages = append(facts.Packages, models.PackageInfo{Name: big, Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"})
	}
	for i := 0; i < 4000; i++ {
		facts.Processes = append(facts.Processes, models.ProcessInfo{PID: i + 1, PPID: 1, User: "root", Comm: "app", Args: args})
	}
	_, pkgDigest, err := models.CanonicalPackagesJSON(facts.Packages)
	if err != nil {
		t.Fatalf("canonical packages digest: %v", err)
	}

	type captured struct {
		path         string
		req          SnapshotRequest
		uncompressed int
	}
	requests := make(chan captured, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("gzip.NewReader: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, readErr := io.ReadAll(zr)
		_ = zr.Close()
		if readErr != nil {
			t.Errorf("read body: %v", readErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var decoded SnapshotRequest
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- captured{path: r.URL.Path, req: decoded, uncompressed: len(raw)}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == snapshotRefsPath {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"inventory_ref_missing","error":"missing inventory ref"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "secret-token", false)
	client.supportsInventoryRefs = true
	client.confirmedPackagesSHA256 = pkgDigest
	client.lastInlinePackagesAt = time.Now().UTC()

	resp, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{
		CollectedAt:  time.Now().UTC(),
		Facts:        facts,
		SnapshotMode: models.SnapshotModeFast,
	})
	if err != nil {
		t.Fatalf("SubmitSnapshot: %v", err)
	}
	if resp.SnapshotID != "snap-1" {
		t.Fatalf("SnapshotID = %q, want snap-1", resp.SnapshotID)
	}

	first := <-requests
	if first.path != snapshotRefsPath {
		t.Fatalf("first request path = %q, want %q", first.path, snapshotRefsPath)
	}
	if first.req.InventoryRefs == nil || first.req.InventoryRefs.PackagesSHA256 != pkgDigest {
		t.Fatalf("first request inventory_refs = %+v, want packages digest %q", first.req.InventoryRefs, pkgDigest)
	}
	if len(first.req.Facts.Packages) != 0 {
		t.Fatalf("refs request carried %d packages", len(first.req.Facts.Packages))
	}
	if first.uncompressed > maxSnapshotUncompressedBytes {
		t.Fatalf("refs request = %d bytes, want <= %d", first.uncompressed, maxSnapshotUncompressedBytes)
	}
	requireTruncatedCollectorObservation(t, "processes", first.req.Facts.CollectorReports["processes"])
	if first.req.Facts.CollectorReports["packages"].Truncated {
		t.Fatal("refs request packages report marked truncated while package inventory was moved to refs")
	}

	second := <-requests
	if second.path != snapshotPath {
		t.Fatalf("fallback request path = %q, want %q", second.path, snapshotPath)
	}
	if !second.req.InventoryRefs.IsEmpty() {
		t.Fatalf("fallback request inventory_refs = %+v, want empty", second.req.InventoryRefs)
	}
	if second.uncompressed > maxSnapshotUncompressedBytes {
		t.Fatalf("inline fallback request = %d bytes, want <= %d", second.uncompressed, maxSnapshotUncompressedBytes)
	}
	requireTruncatedCollectorObservation(t, "packages", second.req.Facts.CollectorReports["packages"])
	requireTruncatedCollectorObservation(t, "processes", second.req.Facts.CollectorReports["processes"])

	if len(facts.Packages) != 4 || len(facts.Processes) != 4000 || facts.CollectorReports["packages"].Truncated || facts.CollectorReports["processes"].Truncated {
		t.Fatalf("SubmitSnapshot mutated caller facts: packages=%d processes=%d reports=%+v", len(facts.Packages), len(facts.Processes), facts.CollectorReports)
	}
}

func TestHeartbeatRespectsDefaultTimeout(t *testing.T) {
	orig := defaultRequestTimeout
	defaultRequestTimeout = 20 * time.Millisecond
	t.Cleanup(func() { defaultRequestTimeout = orig })

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(release)

	client := NewClient(srv.URL, "secret-token", false)
	_, err := client.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "0.11.3"})
	if err == nil {
		t.Fatal("Heartbeat() error = nil, want timeout")
	}
	if !os.IsTimeout(err) {
		t.Fatalf("Heartbeat() error = %v, want timeout", err)
	}
}

func TestClientHeartbeatEvidenceEpoch(t *testing.T) {
	t.Parallel()
	want := HeartbeatResponse{OK: true, HostID: "node-1", Status: "online", EvidenceEpoch: "epoch-2026-12-22"}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "secret-token", false)
	got, err := client.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "0.20.0"})
	if err != nil {
		t.Fatalf("Heartbeat() error = %v", err)
	}
	if got.EvidenceEpoch != want.EvidenceEpoch {
		t.Fatalf("EvidenceEpoch = %q, want %q", got.EvidenceEpoch, want.EvidenceEpoch)
	}
	<-requests
}

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string {
		return now.Add(d).UTC().Format(http.TimeFormat)
	}
	cases := []struct {
		name   string
		header string
		want   time.Duration
		ok     bool
	}{
		{name: "seconds", header: "5", want: 5 * time.Second, ok: true},
		{name: "trimmed seconds", header: " 12 ", want: 12 * time.Second, ok: true},
		{name: "zero clamped to min", header: "0", want: minRetryAfter, ok: true},
		{name: "seconds clamped to max", header: "300", want: maxRetryAfter, ok: true},
		{name: "overflow clamped to max", header: strings.Repeat("9", 30), want: maxRetryAfter, ok: true},
		{name: "negative rejected", header: "-5", want: 0, ok: false},
		{name: "non-digit rejected", header: "5x", want: 0, ok: false},
		{name: "empty rejected", header: "   ", want: 0, ok: false},
		{name: "garbage rejected", header: "soon", want: 0, ok: false},
		{name: "future HTTP date", header: date(10 * time.Second), want: 10 * time.Second, ok: true},
		{name: "past HTTP date clamped to min", header: date(-30 * time.Second), want: minRetryAfter, ok: true},
		{name: "far future HTTP date clamped to max", header: date(2 * time.Hour), want: maxRetryAfter, ok: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseRetryAfter(tc.header, now)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("parseRetryAfter(%q) = (%s, %v), want (%s, %v)", tc.header, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestClientRetryAfterStatusErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		method string
		status int
		header string
		want   time.Duration
	}{
		{name: "snapshot 429", method: "snapshot", status: http.StatusTooManyRequests, header: "5", want: 5 * time.Second},
		{name: "heartbeat 503", method: "heartbeat", status: http.StatusServiceUnavailable, header: "12", want: 12 * time.Second},
		{name: "heartbeat 429 clamped", method: "heartbeat", status: http.StatusTooManyRequests, header: "300", want: maxRetryAfter},
		{name: "snapshot 503 invalid ignored", method: "snapshot", status: http.StatusServiceUnavailable, header: "not-a-delay", want: 0},
		{name: "snapshot 400 ignored", method: "snapshot", status: http.StatusBadRequest, header: "5", want: 0},
		{name: "pair poll 503", method: "pairpoll", status: http.StatusServiceUnavailable, header: "7", want: 7 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", tc.header)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"limited"}`))
			}))
			defer srv.Close()
			client := NewClient(srv.URL, "secret-token", false)
			var err error
			switch tc.method {
			case "snapshot":
				_, err = client.SubmitSnapshot(context.Background(), SnapshotRequest{})
			case "heartbeat":
				_, err = client.Heartbeat(context.Background(), HeartbeatRequest{})
			case "pairpoll":
				_, _, err = client.PairPoll(context.Background(), PairPollRequest{PairingID: "pair-1", PollSecret: "secret"})
			}
			var statusErr *apiStatusError
			if !errors.As(err, &statusErr) {
				t.Fatalf("error = %v, want *apiStatusError", err)
			}
			if statusErr.StatusCode != tc.status {
				t.Fatalf("StatusCode = %d, want %d", statusErr.StatusCode, tc.status)
			}
			if statusErr.RetryAfter != tc.want {
				t.Fatalf("RetryAfter = %s, want %s", statusErr.RetryAfter, tc.want)
			}
		})
	}
}
