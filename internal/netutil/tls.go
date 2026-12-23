// Package netutil provides stdlib-only hybrid ML-KEM TLS defaults shared by agent and hub.
package netutil

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
	"strings"
)

// DefaultTLSMinVersion is the default minimum TLS version for client and server configs.
const DefaultTLSMinVersion = "1.2"

// ParseTLSMinVersion maps an empty or supported version string to a TLS version constant.
func ParseTLSMinVersion(raw string) (uint16, error) {
	switch strings.TrimSpace(raw) {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("invalid TLS min version %q: must be \"1.2\" or \"1.3\"", raw)
	}
}

// NormalizeTLSMinVersion canonicalizes an empty or supported version string.
func NormalizeTLSMinVersion(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	switch trimmed {
	case "", "1.2":
		return "1.2", nil
	case "1.3":
		return "1.3", nil
	default:
		return "", fmt.Errorf("invalid TLS min version %q: must be \"1.2\" or \"1.3\"", raw)
	}
}

// ParseExplicitTLSMinVersion validates a version string that must be explicitly "1.2" or "1.3".
func ParseExplicitTLSMinVersion(raw string) (string, uint16, error) {
	switch strings.TrimSpace(raw) {
	case "1.2":
		return "1.2", tls.VersionTLS12, nil
	case "1.3":
		return "1.3", tls.VersionTLS13, nil
	default:
		return "", 0, fmt.Errorf("invalid TLS min version %q: must be \"1.2\" or \"1.3\"", raw)
	}
}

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
	return ClientTLSConfigWithMinVersion(tls.VersionTLS12)
}

// ClientTLSConfigWithMinVersion returns a fresh client TLS config clamped to at least TLS 1.2.
func ClientTLSConfigWithMinVersion(minVersion uint16) *tls.Config {
	if minVersion < tls.VersionTLS12 {
		minVersion = tls.VersionTLS12
	}
	return &tls.Config{
		MinVersion:       minVersion,
		CurvePreferences: PreferredCurves(),
	}
}

// ServerTLSConfig returns a fresh server TLS configuration with post-quantum hybrids preferred.
func ServerTLSConfig() *tls.Config {
	return ServerTLSConfigWithMinVersion(tls.VersionTLS12)
}

// ServerTLSConfigWithMinVersion returns a fresh server TLS config clamped to at least TLS 1.2.
func ServerTLSConfigWithMinVersion(minVersion uint16) *tls.Config {
	if minVersion < tls.VersionTLS12 {
		minVersion = tls.VersionTLS12
	}
	return &tls.Config{
		MinVersion:       minVersion,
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
