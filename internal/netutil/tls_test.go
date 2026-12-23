package netutil

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestPreferredCurves(t *testing.T) {
	classical := []tls.CurveID{tls.CurveP256, tls.CurveP384}

	t.Run("fips enforced", func(t *testing.T) {
		got := preferredCurves(true)
		want := append([]tls.CurveID{
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		}, classical...)

		if !slices.Equal(got, want) {
			t.Fatalf("preferredCurves(true) = %v, want %v", got, want)
		}
		for _, banned := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768} {
			if slices.Contains(got, banned) {
				t.Errorf("preferredCurves(true) must not contain %v", banned)
			}
		}
	})

	t.Run("default", func(t *testing.T) {
		got := preferredCurves(false)
		want := []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		}

		if !slices.Equal(got, want) {
			t.Fatalf("preferredCurves(false) = %v, want %v", got, want)
		}
	})
}

func TestTLSConfigs(t *testing.T) {
	for name, newConfig := range map[string]func() *tls.Config{
		"client": ClientTLSConfig,
		"server": ServerTLSConfig,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newConfig()
			if cfg == nil {
				t.Fatal("config is nil")
			}
			if cfg.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %#x, want %#x", cfg.MinVersion, tls.VersionTLS12)
			}
			if !slices.Equal(cfg.CurvePreferences, PreferredCurves()) {
				t.Errorf("CurvePreferences = %v, want %v", cfg.CurvePreferences, PreferredCurves())
			}

			other := newConfig()
			if cfg == other {
				t.Fatal("expected a fresh config per call")
			}
			if &cfg.CurvePreferences[0] == &other.CurvePreferences[0] {
				t.Fatal("expected non-aliased CurvePreferences slices")
			}
		})
	}
}

func TestIsPQCCurve(t *testing.T) {
	cases := map[tls.CurveID]bool{
		tls.X25519MLKEM768:     true,
		tls.SecP256r1MLKEM768:  true,
		tls.SecP384r1MLKEM1024: true,
		tls.X25519:             false,
		tls.CurveP256:          false,
		tls.CurveP384:          false,
		tls.CurveP521:          false,
	}
	for id, want := range cases {
		if got := IsPQCCurve(id); got != want {
			t.Errorf("IsPQCCurve(%v) = %t, want %t", id, got, want)
		}
	}
}

func TestCurveName(t *testing.T) {
	cases := map[tls.CurveID]string{
		0:                      "",
		tls.X25519MLKEM768:     "X25519MLKEM768",
		tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
		tls.X25519:             "X25519",
		tls.CurveP256:          "P-256",
		tls.CurveP384:          "P-384",
		tls.CurveP521:          "P-521",
	}
	for id, want := range cases {
		if got := CurveName(id); got != want {
			t.Errorf("CurveName(%v) = %q, want %q", id, got, want)
		}
	}

	unknown := tls.CurveID(0xFE00)
	if got, want := CurveName(unknown), unknown.String(); got != want {
		t.Errorf("CurveName(unknown) = %q, want %q", got, want)
	}
}

func TestTLSVersionName(t *testing.T) {
	cases := map[uint16]string{
		0:                "",
		tls.VersionTLS10: "TLS 1.0",
		tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2",
		tls.VersionTLS13: "TLS 1.3",
	}
	for version, want := range cases {
		if got := TLSVersionName(version); got != want {
			t.Errorf("TLSVersionName(%#x) = %q, want %q", version, got, want)
		}
	}

	if got, want := TLSVersionName(0x9999), tls.VersionName(0x9999); got != want {
		t.Errorf("TLSVersionName(unknown) = %q, want %q", got, want)
	}
}

func startTLSServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func dialTLS(t *testing.T, srv *httptest.Server, cfg *tls.Config) *tls.ConnectionState {
	t.Helper()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg.RootCAs = roots
	cfg.ServerName = "example.com"

	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	state := conn.ConnectionState()
	return &state
}

func TestHandshakeNegotiatesPQC(t *testing.T) {
	srv := startTLSServer(t, ServerTLSConfig())
	state := dialTLS(t, srv, ClientTLSConfig())

	if state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s, want TLS 1.3 for ML-KEM", TLSVersionName(state.Version))
	}
	if !IsPQCCurve(state.CurveID) {
		t.Fatalf("negotiated curve %s (%d), want a PQC ML-KEM hybrid", CurveName(state.CurveID), state.CurveID)
	}
}

func TestTLSMinVersionParsing(t *testing.T) {
	for _, raw := range []string{"", " ", "1.2", " 1.2 ", "1.3", "\t1.3\n"} {
		if _, err := ParseTLSMinVersion(raw); err != nil {
			t.Errorf("ParseTLSMinVersion(%q) returned error: %v", raw, err)
		}
		if _, err := NormalizeTLSMinVersion(raw); err != nil {
			t.Errorf("NormalizeTLSMinVersion(%q) returned error: %v", raw, err)
		}
	}
	for _, raw := range []string{"1.1", "1.0", "1.20", "TLS1.3", "13", "1.4"} {
		if _, err := ParseTLSMinVersion(raw); err == nil {
			t.Errorf("ParseTLSMinVersion(%q) expected error", raw)
		}
		if _, err := NormalizeTLSMinVersion(raw); err == nil {
			t.Errorf("NormalizeTLSMinVersion(%q) expected error", raw)
		}
	}
	if got, err := ParseTLSMinVersion("1.3"); err != nil || got != tls.VersionTLS13 {
		t.Errorf("ParseTLSMinVersion(1.3) = %#x, %v; want %#x", got, err, tls.VersionTLS13)
	}
	if got, err := NormalizeTLSMinVersion(""); err != nil || got != "1.2" {
		t.Errorf("NormalizeTLSMinVersion(empty) = %q, %v; want 1.2", got, err)
	}
	if got, err := NormalizeTLSMinVersion(" 1.3 "); err != nil || got != "1.3" {
		t.Errorf("NormalizeTLSMinVersion(1.3) = %q, %v; want 1.3", got, err)
	}

	for _, raw := range []string{"1.2", "1.3", " 1.2 ", "\t1.3\n"} {
		norm, version, err := ParseExplicitTLSMinVersion(raw)
		if err != nil {
			t.Errorf("ParseExplicitTLSMinVersion(%q) returned error: %v", raw, err)
			continue
		}
		wantVersion := uint16(tls.VersionTLS12)
		if norm == "1.3" {
			wantVersion = tls.VersionTLS13
		}
		if version != wantVersion {
			t.Errorf("ParseExplicitTLSMinVersion(%q) version = %#x, want %#x", raw, version, wantVersion)
		}
		if norm != "1.2" && norm != "1.3" {
			t.Errorf("ParseExplicitTLSMinVersion(%q) normalized = %q", raw, norm)
		}
	}
	for _, raw := range []string{"", " ", "1.1", "1.0", "1.20", "TLS1.3", "1.4"} {
		if _, _, err := ParseExplicitTLSMinVersion(raw); err == nil {
			t.Errorf("ParseExplicitTLSMinVersion(%q) expected error", raw)
		}
	}
}

func TestTLSConfigWithMinVersion(t *testing.T) {
	cases := []struct {
		name    string
		input   uint16
		wantMin uint16
	}{
		{name: "zero_clamps", input: 0, wantMin: tls.VersionTLS12},
		{name: "tls10_clamps", input: tls.VersionTLS10, wantMin: tls.VersionTLS12},
		{name: "tls11_clamps", input: tls.VersionTLS11, wantMin: tls.VersionTLS12},
		{name: "tls12", input: tls.VersionTLS12, wantMin: tls.VersionTLS12},
		{name: "tls13", input: tls.VersionTLS13, wantMin: tls.VersionTLS13},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := ClientTLSConfigWithMinVersion(tc.input)
			if client.MinVersion != tc.wantMin {
				t.Errorf("client MinVersion = %#x, want %#x", client.MinVersion, tc.wantMin)
			}
			if !slices.Equal(client.CurvePreferences, PreferredCurves()) {
				t.Errorf("client CurvePreferences = %v, want %v", client.CurvePreferences, PreferredCurves())
			}
			server := ServerTLSConfigWithMinVersion(tc.input)
			if server.MinVersion != tc.wantMin {
				t.Errorf("server MinVersion = %#x, want %#x", server.MinVersion, tc.wantMin)
			}
			if !slices.Equal(server.CurvePreferences, PreferredCurves()) {
				t.Errorf("server CurvePreferences = %v, want %v", server.CurvePreferences, PreferredCurves())
			}
		})
	}
}

func attemptTLSHandshake(srv *httptest.Server, cfg *tls.Config) error {
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg.RootCAs = roots
	cfg.ServerName = "example.com"
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if conn != nil {
		_ = conn.Close()
	}
	return err
}

func TestTLSMinVersionHandshakeEnforcement(t *testing.T) {
	t.Run("server_tls13_rejects_tls12_client", func(t *testing.T) {
		srv := startTLSServer(t, ServerTLSConfigWithMinVersion(tls.VersionTLS13))
		client := ClientTLSConfigWithMinVersion(tls.VersionTLS12)
		client.MaxVersion = tls.VersionTLS12
		if err := attemptTLSHandshake(srv, client); err == nil {
			t.Fatal("expected TLS 1.2 client to be rejected by TLS 1.3 server")
		}
	})

	t.Run("server_tls13_accepts_tls13_client", func(t *testing.T) {
		srv := startTLSServer(t, ServerTLSConfigWithMinVersion(tls.VersionTLS13))
		state := dialTLS(t, srv, ClientTLSConfigWithMinVersion(tls.VersionTLS13))
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("negotiated %s, want TLS 1.3", TLSVersionName(state.Version))
		}
	})

	t.Run("client_tls13_rejects_tls12_server", func(t *testing.T) {
		serverCfg := ServerTLSConfigWithMinVersion(tls.VersionTLS12)
		serverCfg.MaxVersion = tls.VersionTLS12
		srv := startTLSServer(t, serverCfg)
		client := ClientTLSConfigWithMinVersion(tls.VersionTLS13)
		if err := attemptTLSHandshake(srv, client); err == nil {
			t.Fatal("expected TLS 1.3 client to reject TLS 1.2-only server")
		}
	})

	t.Run("client_tls13_accepts_tls13_server", func(t *testing.T) {
		srv := startTLSServer(t, ServerTLSConfigWithMinVersion(tls.VersionTLS13))
		state := dialTLS(t, srv, ClientTLSConfigWithMinVersion(tls.VersionTLS13))
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("negotiated %s, want TLS 1.3", TLSVersionName(state.Version))
		}
	})
}

func TestHandshakeClassicalFallback(t *testing.T) {
	serverCfg := ServerTLSConfig()
	serverCfg.CurvePreferences = []tls.CurveID{tls.CurveP256}

	srv := startTLSServer(t, serverCfg)
	state := dialTLS(t, srv, ClientTLSConfig())

	if IsPQCCurve(state.CurveID) {
		t.Fatalf("negotiated PQC curve %s, want classical fallback", CurveName(state.CurveID))
	}
	if state.CurveID != tls.CurveP256 {
		t.Fatalf("negotiated curve %s (%d), want P-256", CurveName(state.CurveID), state.CurveID)
	}
}
