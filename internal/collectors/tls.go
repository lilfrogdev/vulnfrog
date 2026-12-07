package collectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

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

	address := tlsDialAddress(endpoint)

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config:    &tls.Config{InsecureSkipVerify: true},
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

	return certInfo(state.PeerCertificates[0], "probe", endpoint, now)
}

func tlsDialAddress(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, port, err := net.SplitHostPort(endpoint); err == nil {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(strings.Trim(endpoint, "[]"), "443")
}

func CollectTLS(ctx context.Context, paths []string, endpoints []string) ([]models.TLSCertInfo, error) {
	now := time.Now().UTC()
	certs := []models.TLSCertInfo{}

	var firstErr error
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
			data, err := os.ReadFile(path)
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

	for _, endpoint := range endpoints {
		if strings.TrimSpace(endpoint) == "" {
			continue
		}
		certs = append(certs, ProbeTLSEndpoint(ctx, endpoint, now))
	}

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
	}
}
