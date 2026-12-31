package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func TestApplyTLSDefaults(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		mode           string
		listen         string
		listenExplicit bool
		wantListen     string
		wantSecure     bool
	}{
		{name: "acme default listen", mode: "acme", listen: ":8080", wantListen: ":443", wantSecure: true},
		{name: "manual default listen", mode: "manual", listen: ":8080", wantListen: ":443", wantSecure: true},
		{name: "acme explicit listen", mode: "acme", listen: ":8080", listenExplicit: true, wantListen: ":8080", wantSecure: true},
		{name: "acme custom listen", mode: "acme", listen: "127.0.0.1:8443", wantListen: "127.0.0.1:8443", wantSecure: true},
		{name: "off unchanged", mode: "off", listen: ":8080", wantListen: ":8080"},
		{name: "empty mode unchanged", mode: "", listen: ":8080", wantListen: ":8080"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.HubConfig{ListenAddr: tc.listen, TLS: config.TLSConfig{Mode: tc.mode}}
			applyTLSDefaults(&cfg, tc.listenExplicit)
			if cfg.ListenAddr != tc.wantListen {
				t.Fatalf("listen addr = %q, want %q", cfg.ListenAddr, tc.wantListen)
			}
			if cfg.CookieSecure != tc.wantSecure {
				t.Fatalf("cookie secure = %t, want %t", cfg.CookieSecure, tc.wantSecure)
			}
		})
	}
}

func TestHTTPSRedirectHandler(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		host    string
		listen  string
		domains []string
		uri     string
		want    string
	}{
		{name: "default port", host: "example.com", listen: ":443", domains: []string{"example.com"}, uri: "/a/b?x=1&y=2", want: "https://example.com/a/b?x=1&y=2"},
		{name: "ignores request port", host: "example.com:80", listen: ":443", domains: []string{"example.com"}, uri: "/path", want: "https://example.com/path"},
		{name: "custom port", host: "example.com", listen: "127.0.0.1:8443", domains: []string{"example.com"}, uri: "/path?q=1", want: "https://example.com:8443/path?q=1"},
		{name: "ipv6 custom port", host: "[2001:db8::1]:80", listen: ":8443", uri: "/", want: "https://[2001:db8::1]:8443/"},
		{name: "case-insensitive domain match", host: "Example.COM", listen: ":443", domains: []string{"  EXAMPLE.com  "}, uri: "/", want: "https://Example.COM/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "http://placeholder"+tc.uri, nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			httpsRedirectHandler(tc.listen, tc.domains).ServeHTTP(rec, req)
			if rec.Code != http.StatusPermanentRedirect {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusPermanentRedirect)
			}
			if got := rec.Header().Get("Location"); got != tc.want {
				t.Fatalf("location = %q, want %q", got, tc.want)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("cache-control = %q, want no-store", got)
			}
		})
	}

	invalid := []string{
		"",
		"   ",
		"bad host",
		"example.com\r\nX-Injected: yes",
		"user@example.com",
		"example.com/path",
		`example.com\path`,
		"example.com?query=1",
		"example.com:not-a-port",
	}
	for _, host := range invalid {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		httpsRedirectHandler(":443", nil).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("host %q status = %d, want %d", host, rec.Code, http.StatusBadRequest)
		}
	}

	// A syntactically valid but unlisted Host is an open-redirect attempt and must fail closed.
	req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
	req.Host = "attacker.example.net"
	rec := httptest.NewRecorder()
	httpsRedirectHandler(":443", []string{"example.com"}).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("attacker host status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestNewACMEAutocertManager(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	cfg := config.TLSConfig{
		Mode:    "acme",
		Domains: []string{"example.com", "www.example.com"},
		Email:   "ops@example.com",
	}
	manager, cacheDir, err := newACMEAutocertManager(cfg, dbPath)
	if err != nil {
		t.Fatalf("newACMEAutocertManager: %v", err)
	}
	if want := config.DefaultACMECacheDir(dbPath); cacheDir != want {
		t.Fatalf("cache dir = %q, want %q", cacheDir, want)
	}
	info, err := os.Stat(cacheDir)
	if err != nil {
		t.Fatalf("stat cache dir: %v", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("cache dir mode = %s, want dir 0700", info.Mode())
	}

	ctx := context.Background()
	for _, host := range []string{"example.com", "www.example.com"} {
		if err := manager.HostPolicy(ctx, host); err != nil {
			t.Errorf("HostPolicy(%q) = %v, want nil", host, err)
		}
	}
	for _, host := range []string{"evil.com", "sub.example.com", "192.0.2.1"} {
		if err := manager.HostPolicy(ctx, host); err == nil {
			t.Errorf("HostPolicy(%q) = nil, want rejection", host)
		}
	}

	tlsCfg := newServerTLSConfig("acme", manager)
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("min TLS version = %x, want TLS 1.2", tlsCfg.MinVersion)
	}
	if !reflect.DeepEqual(tlsCfg.CurvePreferences, netutil.PreferredCurves()) {
		t.Fatalf("curve preferences = %v, want %v", tlsCfg.CurvePreferences, netutil.PreferredCurves())
	}
	if tlsCfg.GetCertificate == nil {
		t.Fatal("GetCertificate is nil in acme mode")
	}
	if !slices.Contains(tlsCfg.NextProtos, acme.ALPNProto) {
		t.Fatalf("NextProtos = %v, want %q", tlsCfg.NextProtos, acme.ALPNProto)
	}
	for _, proto := range []string{"h2", "http/1.1"} {
		if !slices.Contains(tlsCfg.NextProtos, proto) {
			t.Fatalf("NextProtos = %v, want %q", tlsCfg.NextProtos, proto)
		}
	}

	customDir := filepath.Join(t.TempDir(), "custom-acme")
	custom, gotDir, err := newACMEAutocertManager(config.TLSConfig{
		Mode:         "acme",
		Domains:      []string{"example.com"},
		CacheDir:     "  " + customDir + "  ",
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
	}, dbPath)
	if err != nil {
		t.Fatalf("newACMEAutocertManager custom: %v", err)
	}
	if gotDir != customDir {
		t.Fatalf("custom cache dir = %q, want %q", gotDir, customDir)
	}
	if custom.Client == nil || custom.Client.DirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Fatalf("custom acme client = %+v, want directory URL", custom.Client)
	}
}

func TestServeWithTLSManual(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeTestCertificate(t)
	addr := freeTestAddr(t)
	cfg := config.HubConfig{
		ListenAddr: addr,
		TLS:        config.TLSConfig{Mode: "manual", CertFile: certFile, KeyFile: keyFile},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello tls"))
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waitCalled := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveWithTLS(ctx, cfg, handler, func() { close(waitCalled) })
	}()

	clientTLS := netutil.ClientTLSConfig()
	clientTLS.InsecureSkipVerify = true
	clientTLS.MinVersion = tls.VersionTLS13
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}
	defer client.CloseIdleConnections()

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		var err error
		resp, err = client.Get("https://" + addr + "/probe")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TLS server did not become reachable: %v", err)
		}
		select {
		case serveErr := <-done:
			t.Fatalf("server exited before serving: %v", serveErr)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read response: %v", readErr)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS = %+v, want TLS 1.3", resp.TLS)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("HSTS header = %q", got)
	}
	if string(body) != "hello tls" {
		t.Fatalf("body = %q, want %q", body, "hello tls")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveWithTLS returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveWithTLS did not shut down")
	}
	select {
	case <-waitCalled:
	default:
		t.Fatal("waitBg was not called during shutdown")
	}
}

func TestACMEHTTPBindFailureRollsBack(t *testing.T) {
	t.Parallel()
	// Hold the HTTP-01 address so ACME setup fails after the HTTPS listener is bound.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve http addr: %v", err)
	}
	defer httpLn.Close()

	httpsAddr := freeTestAddr(t)
	cfg := config.HubConfig{
		ListenAddr: httpsAddr,
		DBPath:     filepath.Join(t.TempDir(), "hub.db"),
		TLS: config.TLSConfig{
			Mode:           "acme",
			Domains:        []string{"example.com"},
			HTTPListenAddr: httpLn.Addr().String(),
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWithTLS(ctx, cfg, http.NotFoundHandler(), nil)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("serveWithTLS returned nil, want bind failure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveWithTLS did not fail fast on HTTP bind failure")
	}

	// The HTTPS listener must have been closed so the address can be rebound.
	ln, err := net.Listen("tcp", httpsAddr)
	if err != nil {
		t.Fatalf("HTTPS listener leaked after bind failure: %v", err)
	}
	_ = ln.Close()
}

func TestDoctorSurfacesTLSMode(t *testing.T) {
	hub := newTestHub(t)
	hub.health.TLSMode = "acme"
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"doctor"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "tls_mode: acme")

	code, out, _ = h.run(append([]string{"doctor", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"tls_mode": "acme"`)

	code, out, _ = h.run(append([]string{"doctor", "--bundle"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "- tls_mode: acme")
}

func TestNewServerTLSConfigTLS13Enforcement(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = newServerTLSConfig("manual", nil, tls.VersionTLS13)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	client12 := netutil.ClientTLSConfigWithMinVersion(tls.VersionTLS12)
	client12.MaxVersion = tls.VersionTLS12
	client12.RootCAs = roots
	client12.ServerName = "example.com"
	if conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), client12); err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2-only client connected to TLS 1.3 server")
	}

	client13 := netutil.ClientTLSConfigWithMinVersion(tls.VersionTLS13)
	client13.RootCAs = roots
	client13.ServerName = "example.com"
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), client13)
	if err != nil {
		t.Fatalf("TLS 1.3 client failed to connect to TLS 1.3 server: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s, want TLS 1.3", netutil.TLSVersionName(state.Version))
	}
}

func TestNewACMEAutocertManagerOutboundMinVersion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		directoryURL string
		outbound     string
		wantMin      uint16
	}{
		{name: "default directory default min", wantMin: tls.VersionTLS12},
		{name: "default directory tls13", outbound: "1.3", wantMin: tls.VersionTLS13},
		{name: "custom directory default min", directoryURL: "https://acme.example.com/directory", wantMin: tls.VersionTLS12},
		{name: "custom directory tls13", directoryURL: "https://acme.example.com/directory", outbound: "1.3", wantMin: tls.VersionTLS13},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			manager, _, err := newACMEAutocertManager(config.TLSConfig{
				Mode:               "acme",
				Domains:            []string{"example.com"},
				DirectoryURL:       tc.directoryURL,
				OutboundMinVersion: tc.outbound,
			}, filepath.Join(t.TempDir(), "hub.db"))
			if err != nil {
				t.Fatalf("newACMEAutocertManager: %v", err)
			}
			if manager.Client == nil || manager.Client.HTTPClient == nil {
				t.Fatal("ACME client HTTPClient is not configured")
			}
			if manager.Client.DirectoryURL != tc.directoryURL {
				t.Fatalf("directory URL = %q, want %q", manager.Client.DirectoryURL, tc.directoryURL)
			}
			transport, ok := manager.Client.HTTPClient.Transport.(*http.Transport)
			if !ok || transport.TLSClientConfig == nil {
				t.Fatalf("ACME transport = %T, want *http.Transport with TLS config", manager.Client.HTTPClient.Transport)
			}
			if transport.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("ACME outbound min TLS version = %#x, want %#x", transport.TLSClientConfig.MinVersion, tc.wantMin)
			}
		})
	}

	if _, _, err := newACMEAutocertManager(config.TLSConfig{
		Mode:               "acme",
		Domains:            []string{"example.com"},
		OutboundMinVersion: "1.1",
	}, filepath.Join(t.TempDir(), "hub.db")); err == nil {
		t.Fatal("newACMEAutocertManager accepted invalid outbound_min_version")
	}
}

func startVersionLockedTLSServer(t *testing.T, minVersion, maxVersion uint16) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok","version":"test","mode":"test"}`))
		case "/api/v1/auth/me":
			_, _ = w.Write([]byte(`{"principal":{"kind":"api_key","id":"key_1","workspace_id":"ws_default","role":"owner","permissions":["read"]}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsCfg := netutil.ServerTLSConfigWithMinVersion(minVersion)
	tlsCfg.MaxVersion = maxVersion
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func freeTestAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return addr
}

func writeTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vulnfrog-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}
