// Package netutil provides stdlib-only hybrid ML-KEM TLS defaults shared by agent and hub.
package netutil

import (
	"crypto/fips140"
	"crypto/tls"
)

// PreferredCurves returns the key-exchange groups in negotiation preference order.
func PreferredCurves() []tls.CurveID {
	return preferredCurves(fips140.Enforced())
}

func preferredCurves(fipsEnforced bool) []tls.CurveID {
	if fipsEnforced {
		return []tls.CurveID{
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.CurveP256,
			tls.CurveP384,
		}
	}
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
}

// ClientTLSConfig returns a fresh client TLS configuration with post-quantum hybrids preferred.
func ClientTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: PreferredCurves(),
	}
}

// ServerTLSConfig returns a fresh server TLS configuration with post-quantum hybrids preferred.
func ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: PreferredCurves(),
	}
}

// IsPQCCurve reports whether id is a post-quantum ML-KEM hybrid group.
func IsPQCCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// CurveName returns a stable human-readable name for a CurveID.
func CurveName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return id.String()
	}
}

// TLSVersionName returns a human-readable TLS version name.
func TLSVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return tls.VersionName(version)
	}
}
