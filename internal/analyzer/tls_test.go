package analyzer

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func newTLS12OnlyTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func requireDefaultTransportProxy(t *testing.T, transport *http.Transport) {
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

func TestOSVClientTLSMinVersion(t *testing.T) {
	defaultClient := NewOSVClient("https://api.osv.dev", nil)
	defaultTransport, ok := defaultClient.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport = %T, want *http.Transport", defaultClient.httpClient.Transport)
	}
	if defaultTransport.TLSClientConfig == nil || defaultTransport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", defaultTransport.TLSClientConfig)
	}
	requireDefaultTransportProxy(t, defaultTransport)

	client := NewOSVClientWithTLS("https://api.osv.dev", nil, tls.VersionTLS13)
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}
	requireDefaultTransportProxy(t, transport)

	srv := newTLS12OnlyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rejecting := NewOSVClientWithTLS(srv.URL, nil, tls.VersionTLS13)
	if _, err := rejecting.GetAdvisory(context.Background(), "CVE-2026-0001"); err == nil {
		t.Fatal("expected TLS 1.2-only OSV server to be rejected")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("GetAdvisory error = %v, want TLS protocol version rejection", err)
	}
}

func TestTriageEngineTLSMinVersion(t *testing.T) {
	defaultEngine := NewTriageEngine(TriageOptions{})
	defaultTransport, ok := defaultEngine.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport = %T, want *http.Transport", defaultEngine.httpClient.Transport)
	}
	if defaultTransport.TLSClientConfig == nil || defaultTransport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", defaultTransport.TLSClientConfig)
	}
	requireDefaultTransportProxy(t, defaultTransport)

	engine := NewTriageEngine(TriageOptions{TLSMinVersion: tls.VersionTLS13})
	transport, ok := engine.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", engine.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}
	requireDefaultTransportProxy(t, transport)

	srv := newTLS12OnlyTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rejecting := NewTriageEngine(TriageOptions{TLSMinVersion: tls.VersionTLS13, KEVURL: srv.URL})
	if _, err := rejecting.RefreshKEV(context.Background()); err == nil {
		t.Fatal("expected TLS 1.2-only KEV endpoint to be rejected")
	} else if !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("RefreshKEV error = %v, want TLS protocol version rejection", err)
	}
}
