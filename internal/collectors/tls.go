package collectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const tlsProbeTimeout = 3 * time.Second

func ParseCertPEM(pemBytes []byte, target string, now time.Time) ([]models.TLSCertInfo, error) {
	certificates := []*x509.Certificate{}
	rest := pemBytes
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		certificates = append(certificates, cert)
	}

	if len(certificates) == 0 {
		return nil, errors.New("no certificates found in PEM data")
	}

	leaf := certificates[0]
	for _, cert := range certificates {
		if !cert.IsCA {
			leaf = cert
			break
		}
	}

	return []models.TLSCertInfo{certInfo(leaf, "file", target, now)}, nil
}

func ProbeTLSEndpoint(ctx context.Context, endpoint string, now time.Time) models.TLSCertInfo {
	info := models.TLSCertInfo{Source: "probe", Target: endpoint}

	ctx, cancel := context.WithTimeout(ctx, tlsProbeTimeout)
	defer cancel()
	address := tlsDialAddress(endpoint)

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: tlsProbeTimeout},
		Config:    probeTLSConfig(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		info.Error = "connection is not TLS"
		return info
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		info.Error = "no peer certificates"
		return info
	}

	info = certInfo(state.PeerCertificates[0], "probe", endpoint, now)
	info.TLSVersion = netutil.TLSVersionName(state.Version)
	info.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	info.KeyExchange = netutil.CurveName(state.CurveID)
	info.PQCKeyExchange = netutil.IsPQCCurve(state.CurveID)
	return info
}

func probeTLSConfig() *tls.Config {
	// Probe legacy endpoints so tls-legacy-protocol can report TLS 1.0/1.1 accurately.
	minVersion := uint16(tls.VersionTLS10)
	if fips140.Enforced() {
		minVersion = tls.VersionTLS12
	}
	return &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         minVersion,
		CurvePreferences:   netutil.PreferredCurves(),
	}
}

func tlsDialAddress(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, port, err := net.SplitHostPort(endpoint); err == nil {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(strings.Trim(endpoint, "[]"), "443")
}

const (
	maxTLSCertFiles = 128
	maxTLSCertBytes = 256 << 10
)

func readCertFileCapped(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, maxTLSCertBytes))
}

func CollectTLS(ctx context.Context, paths []string, endpoints []string) ([]models.TLSCertInfo, error) {
	now := time.Now().UTC()
	certs := []models.TLSCertInfo{}

	var firstErr error
	scanned := 0
patterns:
	for _, pattern := range paths {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sort.Strings(matches)
		for _, path := range matches {
			if scanned >= maxTLSCertFiles {
				break patterns
			}
			scanned++
			data, err := readCertFileCapped(path)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			parsed, err := ParseCertPEM(data, path, now)
			if err != nil {
				continue
			}
			certs = append(certs, parsed...)
		}
	}

	targets := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if strings.TrimSpace(endpoint) != "" {
			targets = append(targets, endpoint)
		}
	}
	probes := make([]models.TLSCertInfo, len(targets))
	parallelFor(len(targets), 4, func(i int) { probes[i] = ProbeTLSEndpoint(ctx, targets[i], now) })
	certs = append(certs, probes...)

	if len(certs) == 0 {
		return certs, firstErr
	}
	return certs, nil
}

func certInfo(cert *x509.Certificate, source, target string, now time.Time) models.TLSCertInfo {
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses))
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	sans = append(sans, cert.EmailAddresses...)

	publicKeyAlgo, publicKeyBits := publicKeyDetails(cert)

	return models.TLSCertInfo{
		Source:        source,
		Target:        target,
		Subject:       cert.Subject.String(),
		Issuer:        cert.Issuer.String(),
		SANs:          sans,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		DaysRemaining: int(cert.NotAfter.Sub(now).Hours() / 24),
		SelfSigned:    cert.Issuer.String() == cert.Subject.String(),
		Expired:       now.After(cert.NotAfter),
		PublicKeyAlgo: publicKeyAlgo,
		PublicKeyBits: publicKeyBits,
		SignatureAlgo: cert.SignatureAlgorithm.String(),
	}
}

func publicKeyDetails(cert *x509.Certificate) (string, int) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", key.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
