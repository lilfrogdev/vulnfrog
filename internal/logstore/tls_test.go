package logstore

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newLogStoreTLS12OnlyServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func logStoreHTTPTransport(t *testing.T, client *http.Client) *http.Transport {
	t.Helper()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	return transport
}

func requireLogStoreDefaultProxy(t *testing.T, transport *http.Transport) {
	t.Helper()
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("http.DefaultTransport is not *http.Transport")
	}
	if transport.Proxy == nil || defaultTransport.Proxy == nil {
		t.Fatal("Proxy is nil, want http.DefaultTransport proxy function")
	}
	if reflect.ValueOf(transport.Proxy).Pointer() != reflect.ValueOf(defaultTransport.Proxy).Pointer() {
		t.Fatal("Proxy was not preserved from http.DefaultTransport")
	}
}

func TestClickHouseStoreTLSMinVersion(t *testing.T) {
	defaultStore, err := NewClickHouseStore(ClickHouseConfig{URL: "https://clickhouse.example.com:8443"})
	if err != nil {
		t.Fatalf("NewClickHouseStore default: %v", err)
	}
	defaultTransport := logStoreHTTPTransport(t, defaultStore.client)
	if defaultTransport.TLSClientConfig == nil || defaultTransport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", defaultTransport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, defaultTransport)
	if defaultTransport.MaxIdleConns != 32 || defaultTransport.MaxIdleConnsPerHost != 16 || defaultTransport.IdleConnTimeout != 90*time.Second {
		t.Fatalf("transport pooling = %d/%d/%v, want 32/16/90s", defaultTransport.MaxIdleConns, defaultTransport.MaxIdleConnsPerHost, defaultTransport.IdleConnTimeout)
	}

	store, err := NewClickHouseStore(ClickHouseConfig{URL: "https://clickhouse.example.com:8443", TLSMinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("NewClickHouseStore TLS 1.3: %v", err)
	}
	transport := logStoreHTTPTransport(t, store.client)
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, transport)
	if transport.MaxIdleConns != 32 || transport.MaxIdleConnsPerHost != 16 || transport.IdleConnTimeout != 90*time.Second {
		t.Fatalf("transport pooling = %d/%d/%v, want 32/16/90s", transport.MaxIdleConns, transport.MaxIdleConnsPerHost, transport.IdleConnTimeout)
	}

	srv := newLogStoreTLS12OnlyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rejecting, err := NewClickHouseStore(ClickHouseConfig{URL: srv.URL, TLSMinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("NewClickHouseStore rejecting: %v", err)
	}
	if err := rejecting.EnsureSchema(context.Background()); err == nil {
		t.Fatal("expected TLS 1.2-only ClickHouse endpoint to be rejected")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("EnsureSchema error = %v, want TLS protocol version rejection", err)
	}
}

func TestS3ParquetStoreTLSMinVersion(t *testing.T) {
	cfg := S3Config{ReconcileInterval: -1, Bucket: "logs", AccessKey: "access", SecretKey: "secretkey1234567"}
	defaultStore, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewS3ParquetStore default: %v", err)
	}
	t.Cleanup(func() { _ = defaultStore.Close() })
	defaultTransport := logStoreHTTPTransport(t, defaultStore.client)
	if defaultTransport.TLSClientConfig == nil || defaultTransport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", defaultTransport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, defaultTransport)

	cfg.TLSMinVersion = tls.VersionTLS13
	store, err := NewS3ParquetStore(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewS3ParquetStore TLS 1.3: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	transport := logStoreHTTPTransport(t, store.client)
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, transport)

	srv := newLogStoreTLS12OnlyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rejecting, err := NewS3ParquetStore(t.TempDir(), S3Config{
		ReconcileInterval: -1,
		Endpoint:          srv.URL,
		Region:            "us-east-1",
		Bucket:            "logs",
		AccessKey:         "access",
		SecretKey:         "secretkey1234567",
		TLSMinVersion:     tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("NewS3ParquetStore rejecting: %v", err)
	}
	t.Cleanup(func() { _ = rejecting.Close() })
	if err := rejecting.upload(context.Background(), "logs/key", []byte("data"), "hash"); err == nil {
		t.Fatal("expected TLS 1.2-only S3 endpoint to be rejected")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("upload error = %v, want TLS protocol version rejection", err)
	}
}

func TestOpenPassesTLSMinVersion(t *testing.T) {
	clickhouse, err := Open(Config{
		Driver:        DriverClickHouse,
		ClickHouseURL: "https://clickhouse.example.com:8443",
		TLSMinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("Open clickhouse: %v", err)
	}
	t.Cleanup(func() { _ = clickhouse.Close() })
	chStore, ok := clickhouse.(*ClickHouseStore)
	if !ok {
		t.Fatalf("Open clickhouse type = %T, want *ClickHouseStore", clickhouse)
	}
	chTransport := logStoreHTTPTransport(t, chStore.client)
	if chTransport.TLSClientConfig == nil || chTransport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("ClickHouse TLSClientConfig = %+v, want MinVersion TLS 1.3", chTransport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, chTransport)

	s3, err := Open(Config{
		Driver:        DriverS3Parquet,
		Dir:           t.TempDir(),
		S3Endpoint:    "https://s3.example.com",
		S3Region:      "us-east-1",
		S3Bucket:      "logs",
		S3AccessKey:   "access",
		S3SecretKey:   "secretkey1234567",
		TLSMinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("Open s3: %v", err)
	}
	t.Cleanup(func() { _ = s3.Close() })
	s3Store, ok := s3.(*S3ParquetStore)
	if !ok {
		t.Fatalf("Open s3 type = %T, want *S3ParquetStore", s3)
	}
	s3Transport := logStoreHTTPTransport(t, s3Store.client)
	if s3Transport.TLSClientConfig == nil || s3Transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("S3 TLSClientConfig = %+v, want MinVersion TLS 1.3", s3Transport.TLSClientConfig)
	}
	requireLogStoreDefaultProxy(t, s3Transport)
}

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}

func TestLogHTTPClientFallbackAndCustomClientTLSFloor(t *testing.T) {
	t.Run("non-Transport DefaultTransport still enforces TLSMinVersion and noRedirects", func(t *testing.T) {
		orig := http.DefaultTransport
		http.DefaultTransport = stubRoundTripper{}
		t.Cleanup(func() { http.DefaultTransport = orig })

		client := newLogHTTPClient(5*time.Second, tls.VersionTLS13)
		tr := logStoreHTTPTransport(t, client)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", tr.TLSClientConfig)
		}
		if tr.MaxIdleConns != 32 || tr.MaxIdleConnsPerHost != 16 || tr.IdleConnTimeout != 90*time.Second {
			t.Fatalf("transport pooling = %d/%d/%v, want 32/16/90s", tr.MaxIdleConns, tr.MaxIdleConnsPerHost, tr.IdleConnTimeout)
		}
		if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Fatal("expected noRedirects policy on fallback client")
		}
	})

	t.Run("custom client with nil transport gets TLS floor without mutating caller", func(t *testing.T) {
		caller := &http.Client{Timeout: 3 * time.Second}
		store, err := NewClickHouseStore(ClickHouseConfig{
			URL:           "https://clickhouse.example.com:8443",
			HTTPClient:    caller,
			TLSMinVersion: tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("NewClickHouseStore: %v", err)
		}
		if caller.Transport != nil || caller.CheckRedirect != nil {
			t.Fatal("caller http.Client was mutated")
		}
		tr := logStoreHTTPTransport(t, store.client)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", tr.TLSClientConfig)
		}
		if store.client.CheckRedirect == nil || store.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Fatal("expected noRedirects policy on cloned custom client")
		}
	})

	t.Run("custom client transport floors MinVersion while preserving RootCAs", func(t *testing.T) {
		srv := newLogStoreTLS12OnlyServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		baseClient := srv.Client()
		origTLS := baseClient.Transport.(*http.Transport).TLSClientConfig
		origMin := origTLS.MinVersion
		origRoots := origTLS.RootCAs

		store, err := NewS3ParquetStore(t.TempDir(), S3Config{
			ReconcileInterval: -1,
			Endpoint:          srv.URL,
			Region:            "us-east-1",
			Bucket:            "logs",
			AccessKey:         "access",
			SecretKey:         "secretkey1234567",
			HTTPClient:        baseClient,
			TLSMinVersion:     tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("NewS3ParquetStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		if origTLS.MinVersion != origMin {
			t.Fatalf("caller TLSClientConfig.MinVersion mutated to %#x", origTLS.MinVersion)
		}
		tr := logStoreHTTPTransport(t, store.client)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", tr.TLSClientConfig)
		}
		if tr.TLSClientConfig.RootCAs != origRoots {
			t.Fatal("custom RootCAs were dropped when flooring TLSMinVersion")
		}
		if err := store.upload(context.Background(), "logs/key", []byte("data"), "hash"); err == nil {
			t.Fatal("expected TLS 1.2-only S3 server to be rejected with custom client + TLS 1.3 floor")
		} else if !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("upload error = %v, want TLS protocol version rejection", err)
		}
	})
}
