package logstore

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestClickHouseRejectsRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		for _, customClient := range []bool{false, true} {
			t.Run(fmt.Sprintf("status=%d/custom=%v", status, customClient), func(t *testing.T) {
				var mu sync.Mutex
				targetHits := 0
				leakedKey := ""
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					targetHits++
					if key := r.Header.Get("X-ClickHouse-Key"); key != "" {
						leakedKey = key
					}
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				}))
				defer target.Close()

				redirectorHits := 0
				redirectorKey := ""
				redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					redirectorHits++
					redirectorKey = r.Header.Get("X-ClickHouse-Key")
					mu.Unlock()
					http.Redirect(w, r, target.URL+"/redirected", status)
				}))
				defer redirector.Close()

				cfg := ClickHouseConfig{
					URL:      redirector.URL,
					User:     "alice",
					Password: "supersecret",
				}
				if customClient {
					cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
				}
				store, err := NewClickHouseStore(cfg)
				if err != nil {
					t.Fatalf("NewClickHouseStore: %v", err)
				}
				if err := store.EnsureSchema(context.Background()); err == nil {
					t.Fatal("EnsureSchema followed clickhouse redirect, want error")
				}

				mu.Lock()
				defer mu.Unlock()
				if redirectorHits != 1 {
					t.Errorf("redirector hits = %d, want 1", redirectorHits)
				}
				if redirectorKey != "supersecret" {
					t.Errorf("redirector saw X-ClickHouse-Key = %q, want original request credentials", redirectorKey)
				}
				if targetHits != 0 {
					t.Errorf("redirect target was contacted %d times, want 0", targetHits)
				}
				if leakedKey != "" {
					t.Errorf("redirect target received X-ClickHouse-Key = %q", leakedKey)
				}
			})
		}
	}
}

func TestS3ParquetStoreRejectsRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		for _, customClient := range []bool{false, true} {
			t.Run(fmt.Sprintf("status=%d/custom=%v", status, customClient), func(t *testing.T) {
				var mu sync.Mutex
				targetHits := 0
				leakedAuth := ""
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					targetHits++
					if auth := r.Header.Get("Authorization"); auth != "" {
						leakedAuth = auth
					}
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				}))
				defer target.Close()

				redirectorHits := 0
				redirectorAuth := ""
				redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					redirectorHits++
					redirectorAuth = r.Header.Get("Authorization")
					mu.Unlock()
					http.Redirect(w, r, target.URL+"/redirected", status)
				}))
				defer redirector.Close()

				cfg := S3Config{
					ReconcileInterval: -1,
					Endpoint:          redirector.URL,
					Region:            "us-east-1",
					Bucket:            "vuln-logs",
					AccessKey:         "AKIDTEST",
					SecretKey:         "SECRETTEST",
				}
				if customClient {
					cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
				}
				store, err := NewS3ParquetStore(t.TempDir(), cfg)
				if err != nil {
					t.Fatalf("NewS3ParquetStore: %v", err)
				}
				defer store.Close()

				_ = store.Append(context.Background(), "ws_redirect", []models.SecurityLogEvent{{
					ID:        "redirect-1",
					HostID:    "h1",
					Timestamp: time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC),
					Source:    "sshd",
					Message:   "redirect test",
				}})
				if pending, failed := store.UploadBacklog(); pending != 1 || failed != 1 {
					t.Errorf("UploadBacklog = (%d, %d), want (1, 1) after rejected redirect", pending, failed)
				}

				mu.Lock()
				defer mu.Unlock()
				if redirectorHits != 1 {
					t.Errorf("redirector hits = %d, want 1", redirectorHits)
				}
				if !strings.HasPrefix(redirectorAuth, "AWS4-HMAC-SHA256 ") {
					t.Errorf("redirector saw Authorization = %q, want signed S3 request", redirectorAuth)
				}
				if targetHits != 0 {
					t.Errorf("redirect target was contacted %d times, want 0", targetHits)
				}
				if leakedAuth != "" {
					t.Errorf("redirect target received Authorization = %q", leakedAuth)
				}
			})
		}
	}
}

func TestLogStoresOverridePermissiveCustomRedirectPolicy(t *testing.T) {
	var mu sync.Mutex
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targetHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirectorHits := 0
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redirectorHits++
		mu.Unlock()
		http.Redirect(w, r, target.URL+"/redirected", http.StatusFound)
	}))
	defer redirector.Close()

	customCalls := 0
	permissive := func(*http.Request, []*http.Request) error {
		mu.Lock()
		customCalls++
		mu.Unlock()
		return nil
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: permissive}

	chStore, err := NewClickHouseStore(ClickHouseConfig{URL: redirector.URL, HTTPClient: client})
	if err != nil {
		t.Fatalf("NewClickHouseStore: %v", err)
	}
	if err := chStore.EnsureSchema(context.Background()); err == nil {
		t.Fatal("EnsureSchema followed redirect with custom client, want error")
	}

	s3Store, err := NewS3ParquetStore(t.TempDir(), S3Config{
		ReconcileInterval: -1,
		Endpoint:          redirector.URL,
		Region:            "us-east-1",
		Bucket:            "vuln-logs",
		AccessKey:         "AKIDTEST",
		SecretKey:         "SECRETTEST",
		HTTPClient:        client,
	})
	if err != nil {
		t.Fatalf("NewS3ParquetStore: %v", err)
	}
	defer s3Store.Close()
	_ = s3Store.Append(context.Background(), "ws_redirect", []models.SecurityLogEvent{{
		ID:        "redirect-custom-1",
		HostID:    "h1",
		Timestamp: time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC),
		Source:    "sshd",
		Message:   "redirect test",
	}})
	if pending, failed := s3Store.UploadBacklog(); pending != 1 || failed != 1 {
		t.Errorf("UploadBacklog = (%d, %d), want (1, 1) after rejected redirect", pending, failed)
	}

	if client.CheckRedirect == nil {
		t.Fatal("caller CheckRedirect was cleared")
	}
	mu.Lock()
	gotTargetHits := targetHits
	gotRedirectorHits := redirectorHits
	gotCustomCalls := customCalls
	mu.Unlock()
	if gotTargetHits != 0 {
		t.Errorf("redirect target was contacted %d times, want 0", gotTargetHits)
	}
	if gotRedirectorHits != 2 {
		t.Errorf("redirector hits = %d, want 2", gotRedirectorHits)
	}
	if gotCustomCalls != 0 {
		t.Errorf("caller CheckRedirect called %d times during store requests, want 0", gotCustomCalls)
	}
	req, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if err := client.CheckRedirect(req, nil); err != nil {
		t.Fatalf("caller CheckRedirect error: %v", err)
	}
	mu.Lock()
	gotCustomCalls = customCalls
	mu.Unlock()
	if gotCustomCalls != 1 {
		t.Errorf("caller CheckRedirect calls = %d, want 1", gotCustomCalls)
	}
}

func TestLogStoreHTTPClientsAllowLoopbackResponses(t *testing.T) {
	for _, customClient := range []bool{false, true} {
		t.Run(fmt.Sprintf("custom=%v", customClient), func(t *testing.T) {
			var mu sync.Mutex
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits++
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			chCfg := ClickHouseConfig{URL: srv.URL}
			if customClient {
				chCfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
			}
			chStore, err := NewClickHouseStore(chCfg)
			if err != nil {
				t.Fatalf("NewClickHouseStore: %v", err)
			}
			if err := chStore.EnsureSchema(context.Background()); err != nil {
				t.Fatalf("EnsureSchema on loopback: %v", err)
			}

			s3Cfg := S3Config{
				ReconcileInterval: -1,
				Endpoint:          srv.URL,
				Region:            "us-east-1",
				Bucket:            "vuln-logs",
				AccessKey:         "AKIDTEST",
				SecretKey:         "SECRETTEST",
			}
			if customClient {
				s3Cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
			}
			s3Store, err := NewS3ParquetStore(t.TempDir(), s3Cfg)
			if err != nil {
				t.Fatalf("NewS3ParquetStore: %v", err)
			}
			defer s3Store.Close()
			if err := s3Store.Append(context.Background(), "ws_ok", []models.SecurityLogEvent{{
				ID:        "ok-1",
				HostID:    "h1",
				Timestamp: time.Date(2025, 2, 1, 10, 0, 0, 0, time.UTC),
				Source:    "sshd",
				Message:   "ok",
			}}); err != nil {
				t.Fatalf("Append to loopback: %v", err)
			}

			mu.Lock()
			gotHits := hits
			mu.Unlock()
			if gotHits != 2 {
				t.Errorf("loopback server hits = %d, want 2", gotHits)
			}
		})
	}
}
