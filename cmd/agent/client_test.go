package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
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
