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
