package collectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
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

var errNoCertificates = errors.New("no certificates found in PEM data")

func countPEMCertMarkers(pemBytes []byte) (beginHeaders, endFooters int) {
	normalized := strings.ReplaceAll(string(pemBytes), "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		switch strings.TrimSpace(line) {
		case "-----BEGIN CERTIFICATE-----":
			beginHeaders++
		case "-----END CERTIFICATE-----":
			endFooters++
		}
	}
	return beginHeaders, endFooters
}

func ParseCertPEM(pemBytes []byte, target string, now time.Time) ([]models.TLSCertInfo, error) {
	certificates := []*x509.Certificate{}
	var firstParseErr error
	decodedCertBlocks := 0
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
		decodedCertBlocks++
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			if firstParseErr == nil {
				firstParseErr = err
			}
			continue
		}
		certificates = append(certificates, cert)
	}

	beginCertHeaders, endCertFooters := countPEMCertMarkers(pemBytes)
	if firstParseErr == nil && (decodedCertBlocks != beginCertHeaders || endCertFooters != beginCertHeaders) {
		firstParseErr = errors.New("malformed certificate PEM block")
	}

	if len(certificates) == 0 {
		if firstParseErr != nil {
			return nil, firstParseErr
		}
		return nil, errNoCertificates
	}

	leaf := certificates[0]
	for _, cert := range certificates {
		if !cert.IsCA {
			leaf = cert
			break
		}
	}

	out := []models.TLSCertInfo{certInfo(leaf, "file", target, now)}
	if firstParseErr != nil {
		out = append(out, models.TLSCertInfo{Source: "file", Target: target, Error: firstParseErr.Error()})
	}
	return out, nil
}

func ProbeTLSEndpoint(ctx context.Context, endpoint string, now time.Time) models.TLSCertInfo {
	info := models.TLSCertInfo{Source: "probe", Target: endpoint}

	ctx, cancel := context.WithTimeout(ctx, tlsProbeTimeout)
	defer cancel()
	address := tlsDialAddress(endpoint)
	serverName := tlsEndpointHost(endpoint)
	if serverName == "" {
		verified := false
		info.TrustVerified = &verified
		info.TrustError = "missing endpoint hostname for TLS verification"
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: tlsProbeTimeout},
		Config:    probeTLSConfig(serverName),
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
	verified, trustErr := verifyObservedCertificates(state.PeerCertificates, serverName, now)
	info.TrustVerified = &verified
	info.TrustError = trustErr
	info.VerifiedServerName = serverName
	return info
}

func verifyObservedCertificates(peerCerts []*x509.Certificate, serverName string, now time.Time) (bool, string) {
	if len(peerCerts) == 0 {
		return false, "no peer certificates"
	}
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return false, "missing endpoint hostname for TLS verification"
	}
	intermediates := x509.NewCertPool()
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}
	_, err := peerCerts[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		CurrentTime:   now,
		Intermediates: intermediates,
	})
	if err != nil {
		return false, truncateRunes(err.Error(), 256)
	}
	return true, ""
}

func probeTLSConfig(serverName string) *tls.Config {
	// Probe legacy endpoints so tls-legacy-protocol can report TLS 1.0/1.1 accurately.
	minVersion := uint16(tls.VersionTLS10)
	if fips140.Enforced() {
		minVersion = tls.VersionTLS12
	}
	return &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		MinVersion:         minVersion,
		CurvePreferences:   netutil.PreferredCurves(),
	}
}

func tlsEndpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(endpoint, "[") && strings.HasSuffix(endpoint, "]") {
		return strings.Trim(endpoint, "[]")
	}
	return strings.Trim(endpoint, "[]")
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

func hasPrivateKeyPEMOnly(data []byte) bool {
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "-----BEGIN ") {
		return false
	}
	rest := data
	found := false
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return false
		}
		found = true
		rest = remaining
	}
	return found && strings.TrimSpace(string(rest)) == ""
}

func readCertFileCapped(path string) ([]byte, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxTLSCertBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxTLSCertBytes {
		return data[:maxTLSCertBytes], true, nil
	}
	return data, false, nil
}

func CollectTLS(ctx context.Context, paths []string, endpoints []string) ([]models.TLSCertInfo, error) {
	now := time.Now().UTC()
	certs := []models.TLSCertInfo{}

	var firstErr error
	truncated := false
	fileTruncated := false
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
		if len(matches) == 0 && !strings.ContainsAny(pattern, "*?[") {
			if _, statErr := os.Stat(pattern); statErr != nil && firstErr == nil {
				firstErr = fmt.Errorf("tls cert path %s: %w", pattern, statErr)
			}
			continue
		}
		explicit := !strings.ContainsAny(pattern, "*?[")
		sort.Strings(matches)
		for _, path := range matches {
			if scanned >= maxTLSCertFiles {
				truncated = true
				break patterns
			}
			scanned++
			data, capped, err := readCertFileCapped(path)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if capped {
				fileTruncated = true
			}
			parsed, err := ParseCertPEM(data, path, now)
			if err != nil {
				if errors.Is(err, errNoCertificates) && !explicit && hasPrivateKeyPEMOnly(data) {
					continue
				}
				certs = append(certs, models.TLSCertInfo{Source: "file", Target: path, Error: err.Error()})
				if firstErr == nil {
					firstErr = fmt.Errorf("tls cert %s: %w", path, err)
				}
				continue
			}
			for _, info := range parsed {
				if info.Error != "" && firstErr == nil {
					firstErr = fmt.Errorf("tls cert %s: %s", path, info.Error)
				}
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
	probeFailed := false
	for _, probe := range probes {
		if probe.Error != "" {
			probeFailed = true
			break
		}
	}

	if truncated || fileTruncated || probeFailed || firstErr != nil {
		reasons := []string{}
		if truncated {
			reasons = append(reasons, "tls certificate scan truncated")
		}
		if fileTruncated {
			reasons = append(reasons, "tls certificate file exceeded size cap")
		}
		if probeFailed {
			reasons = append(reasons, "one or more tls probes failed")
		}
		if firstErr != nil {
			reasons = append(reasons, fmt.Sprintf("tls file error: %v", firstErr))
		}
		err := errors.New(strings.Join(reasons, "; "))
		if truncated || fileTruncated {
			return certs, truncatedStatusError(models.CollectorStatusPartial, err)
		}
		return certs, statusError(models.CollectorStatusPartial, err)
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
		SignatureAlgo: signatureAlgoName(cert),
	}
}

type pqcAlgorithmSpec struct {
	name        string
	pubKeyBytes int
	sigBytes    int
}

var pqcAlgorithmSpecs = map[string]pqcAlgorithmSpec{
	"2.16.840.1.101.3.4.3.17": {name: "ML-DSA-44", pubKeyBytes: 1312, sigBytes: 2420},
	"2.16.840.1.101.3.4.3.18": {name: "ML-DSA-65", pubKeyBytes: 1952, sigBytes: 3309},
	"2.16.840.1.101.3.4.3.19": {name: "ML-DSA-87", pubKeyBytes: 2592, sigBytes: 4627},
	"2.16.840.1.101.3.4.3.20": {name: "SLH-DSA-SHA2-128s", pubKeyBytes: 32, sigBytes: 7856},
	"2.16.840.1.101.3.4.3.21": {name: "SLH-DSA-SHA2-128f", pubKeyBytes: 32, sigBytes: 17088},
	"2.16.840.1.101.3.4.3.22": {name: "SLH-DSA-SHA2-192s", pubKeyBytes: 48, sigBytes: 16224},
	"2.16.840.1.101.3.4.3.23": {name: "SLH-DSA-SHA2-192f", pubKeyBytes: 48, sigBytes: 35664},
	"2.16.840.1.101.3.4.3.24": {name: "SLH-DSA-SHA2-256s", pubKeyBytes: 64, sigBytes: 29792},
	"2.16.840.1.101.3.4.3.25": {name: "SLH-DSA-SHA2-256f", pubKeyBytes: 64, sigBytes: 49856},
	"2.16.840.1.101.3.4.3.26": {name: "SLH-DSA-SHAKE-128s", pubKeyBytes: 32, sigBytes: 7856},
	"2.16.840.1.101.3.4.3.27": {name: "SLH-DSA-SHAKE-128f", pubKeyBytes: 32, sigBytes: 17088},
	"2.16.840.1.101.3.4.3.28": {name: "SLH-DSA-SHAKE-192s", pubKeyBytes: 48, sigBytes: 16224},
	"2.16.840.1.101.3.4.3.29": {name: "SLH-DSA-SHAKE-192f", pubKeyBytes: 48, sigBytes: 35664},
	"2.16.840.1.101.3.4.3.30": {name: "SLH-DSA-SHAKE-256s", pubKeyBytes: 64, sigBytes: 29792},
	"2.16.840.1.101.3.4.3.31": {name: "SLH-DSA-SHAKE-256f", pubKeyBytes: 64, sigBytes: 49856},
}

var classicalCertOIDNames = map[string]string{
	"1.3.101.112": "Ed25519",
	"1.3.101.113": "Ed448",
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func validDERBitStringBytes(b []byte) bool {
	if len(b) == 0 || b[0] > 7 {
		return false
	}
	if len(b) == 1 {
		return b[0] == 0
	}
	return b[0] == 0 || (b[len(b)-1]&((1<<b[0])-1)) == 0
}

func parseASN1Sequence(raw []byte) ([]byte, bool) {
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &rv)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagSequence || !rv.IsCompound {
		return nil, false
	}
	return rv.Bytes, true
}

func parseBareAlgorithmOID(raw asn1.RawValue) (asn1.ObjectIdentifier, bool) {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return nil, false
	}
	var oid asn1.ObjectIdentifier
	rem, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil || len(rem) != 0 {
		return nil, false
	}
	return oid, true
}

func signatureAlgoName(cert *x509.Certificate) string {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}
	certBytes, ok := parseASN1Sequence(cert.Raw)
	if !ok {
		return ""
	}
	var tbsRaw asn1.RawValue
	rem, err := asn1.Unmarshal(certBytes, &tbsRaw)
	if err != nil || tbsRaw.Class != asn1.ClassUniversal || tbsRaw.Tag != asn1.TagSequence || !tbsRaw.IsCompound {
		return ""
	}
	var outerAlgRaw asn1.RawValue
	rem, err = asn1.Unmarshal(rem, &outerAlgRaw)
	if err != nil {
		return ""
	}
	var sigVal asn1.BitString
	rem, err = asn1.Unmarshal(rem, &sigVal)
	if err != nil || len(rem) != 0 {
		return ""
	}
	outerOID, ok := parseBareAlgorithmOID(outerAlgRaw)
	if !ok {
		return ""
	}
	spec, isPQC := pqcAlgorithmSpecs[outerOID.String()]
	classicalName, isClassical := classicalCertOIDNames[outerOID.String()]
	if !isPQC && !isClassical {
		return ""
	}
	var elem asn1.RawValue
	tbsRem, err := asn1.Unmarshal(tbsRaw.Bytes, &elem)
	if err != nil {
		return ""
	}
	version := 0
	if elem.Class == asn1.ClassContextSpecific && elem.Tag == 0 && elem.IsCompound {
		var v int
		vRem, err := asn1.Unmarshal(elem.Bytes, &v)
		if err != nil || len(vRem) != 0 || v < 0 || v > 2 {
			return ""
		}
		version = v
		tbsRem, err = asn1.Unmarshal(tbsRem, &elem)
		if err != nil {
			return ""
		}
	}
	if elem.Class != asn1.ClassUniversal || elem.Tag != asn1.TagInteger {
		return ""
	}
	var innerAlgRaw asn1.RawValue
	tbsRem, err = asn1.Unmarshal(tbsRem, &innerAlgRaw)
	if err != nil {
		return ""
	}
	innerOID, ok := parseBareAlgorithmOID(innerAlgRaw)
	if !ok || !innerOID.Equal(outerOID) {
		return ""
	}
	if isClassical {
		return classicalName
	}
	for i := 0; i < 4; i++ {
		var field asn1.RawValue
		tbsRem, err = asn1.Unmarshal(tbsRem, &field)
		if err != nil || field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence || !field.IsCompound {
			return ""
		}
	}
	lastOptTag := 0
	for len(tbsRem) > 0 {
		var opt asn1.RawValue
		tbsRem, err = asn1.Unmarshal(tbsRem, &opt)
		if err != nil || opt.Class != asn1.ClassContextSpecific || opt.Tag <= lastOptTag {
			return ""
		}
		switch opt.Tag {
		case 1, 2:
			if version < 1 || opt.IsCompound || !validDERBitStringBytes(opt.Bytes) {
				return ""
			}
		case 3:
			if version != 2 || !opt.IsCompound {
				return ""
			}
			if _, ok := parseASN1Sequence(opt.Bytes); !ok {
				return ""
			}
		default:
			return ""
		}
		lastOptTag = opt.Tag
	}
	if sigVal.BitLength != spec.sigBytes*8 || len(sigVal.Bytes) != spec.sigBytes {
		return ""
	}
	if isAllZero(sigVal.Bytes) {
		return ""
	}
	return spec.name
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
		if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
			spkiBytes, ok := parseASN1Sequence(cert.RawSubjectPublicKeyInfo)
			if !ok {
				return "", 0
			}
			var algRaw asn1.RawValue
			rem, err := asn1.Unmarshal(spkiBytes, &algRaw)
			if err != nil {
				return "", 0
			}
			var pubKey asn1.BitString
			rem, err = asn1.Unmarshal(rem, &pubKey)
			if err != nil || len(rem) != 0 {
				return "", 0
			}
			oid, ok := parseBareAlgorithmOID(algRaw)
			if !ok {
				return "", 0
			}
			if spec, isPQC := pqcAlgorithmSpecs[oid.String()]; isPQC {
				if pubKey.BitLength != spec.pubKeyBytes*8 || len(pubKey.Bytes) != spec.pubKeyBytes {
					return "", 0
				}
				if isAllZero(pubKey.Bytes) {
					return "", 0
				}
				return spec.name, spec.pubKeyBytes * 8
			}
			if name, isClassical := classicalCertOIDNames[oid.String()]; isClassical {
				return name, 0
			}
			return "", 0
		}
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
