package compliance

import (
	"math"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var sigAlgoReplacer = strings.NewReplacer("-", "", "_", "", " ", "")

func isVersionedGoPackage(name string) bool {
	if !strings.HasPrefix(name, "golang-") {
		return false
	}
	rest := name[len("golang-"):]
	_, rest, ok := readNumberPrefix(rest)
	if !ok || rest == "" || rest[0] != '.' {
		return false
	}
	_, rest, ok = readNumberPrefix(rest[1:])
	if !ok {
		return false
	}
	return rest == "" || rest == "-go"
}

var opensslLibraryNames = map[string]bool{
	"openssl": true, "openssl-libs": true, "openssl3": true, "libssl3": true,
	"libssl3t64": true, "libssl1.1": true, "libssl1.0.0": true, "libssl1.0.2": true,
	"libcrypto3": true, "libcrypto1.1": true, "libopenssl3": true, "libopenssl1_1": true,
}

var goLibraryNames = map[string]bool{
	"go": true, "golang": true, "golang-go": true, "golang-bin": true,
}

func selectSortedCryptoHosts(hosts []models.Host, hostFilter string) []models.Host {
	filter := strings.TrimSpace(hostFilter)
	included := make([]models.Host, 0, len(hosts))
	for _, host := range hosts {
		if filter != "" && host.ID != filter && !strings.EqualFold(host.Hostname, filter) {
			continue
		}
		included = append(included, host)
	}
	sort.Slice(included, func(i, j int) bool {
		left, right := strings.ToLower(included[i].Hostname), strings.ToLower(included[j].Hostname)
		if left != right {
			return left < right
		}
		return included[i].ID < included[j].ID
	})
	return included
}

// BuildCryptoPosture aggregates the canonical fleet CBOM and PQC readiness view.
func BuildCryptoPosture(hosts []models.Host, snapshots map[string]*models.Snapshot, hostFilter string) models.CryptoPostureResponse {
	return buildCryptoPosture(selectSortedCryptoHosts(hosts, hostFilter), snapshots, true)
}

func buildCryptoPosture(included []models.Host, snapshots map[string]*models.Snapshot, includeEndpoints bool) models.CryptoPostureResponse {
	resp := models.CryptoPostureResponse{
		TLSVersionCounts: map[string]int{},
		Hosts:            []models.HostCryptoSummary{},
	}
	if includeEndpoints {
		resp.Endpoints = []models.CryptoEndpointSummary{}
	}

	for _, host := range included {
		summary := models.HostCryptoSummary{
			HostID:     host.ID,
			Hostname:   host.Hostname,
			HostStatus: host.Status,
		}

		snap := snapshots[host.ID]
		if snap != nil {
			if c := snap.Facts.Compliance; c != nil {
				summary.FIPSEnabled = c.FIPSEnabled
				summary.CryptoPolicy = c.CryptoPolicy
				summary.SSHKexAlgorithms = append([]string(nil), c.SSHKexAlgorithms...)
				summary.SSHPQCKex = c.SSHPQCKex
				if len(c.SSHKexAlgorithms) > 0 || c.SSHPQCKex {
					resp.SSHTotalHosts++
					if c.SSHPQCKex {
						resp.SSHPQCHosts++
					}
				}
			}

			for _, cert := range snap.Facts.TLSCerts {
				if cert.Error != "" {
					continue
				}
				legacy := isLegacyTLS(cert.TLSVersion)
				weak := isWeakKey(cert)
				if legacy {
					summary.TLSLegacyCount++
					resp.TLSLegacyCount++
				}
				if weak {
					summary.WeakCertCount++
					resp.WeakCertCount++
				}
				if cert.TLSVersion != "" {
					resp.TLSVersionCounts[cert.TLSVersion]++
				}

				live := isLiveTLSEndpoint(cert)
				if live {
					summary.TLSEndpoints++
					resp.TLSEndpointsTotal++
					if cert.PQCKeyExchange {
						summary.TLSPQCEnabled++
						resp.TLSPQCEnabled++
					}
				}

				if includeEndpoints {
					resp.Endpoints = append(resp.Endpoints, models.CryptoEndpointSummary{
						HostID:         host.ID,
						Hostname:       host.Hostname,
						Source:         cert.Source,
						Target:         cert.Target,
						Subject:        cert.Subject,
						TLSVersion:     cert.TLSVersion,
						CipherSuite:    cert.CipherSuite,
						KeyExchange:    cert.KeyExchange,
						PQCKeyExchange: cert.PQCKeyExchange,
						PublicKeyAlgo:  cert.PublicKeyAlgo,
						PublicKeyBits:  cert.PublicKeyBits,
						SignatureAlgo:  cert.SignatureAlgo,
						LegacyTLS:      legacy,
						WeakKey:        weak,
						DaysRemaining:  cert.DaysRemaining,
						Expired:        cert.Expired,
					})
				}
			}
		}

		assessHostPQC(&summary, snap)
		addPQCMetric(&resp.KEXReady, summary.KEXReady)
		addPQCMetric(&resp.SignatureReady, summary.SignatureReady)
		addPQCMetric(&resp.LibraryReady, summary.LibraryReady)

		resp.Hosts = append(resp.Hosts, summary)
	}

	finalizePQCMetric(&resp.KEXReady)
	finalizePQCMetric(&resp.SignatureReady)
	finalizePQCMetric(&resp.LibraryReady)

	denominator := resp.TLSEndpointsTotal + resp.SSHTotalHosts
	if denominator > 0 {
		numerator := resp.TLSPQCEnabled + resp.SSHPQCHosts
		resp.PQCReadinessPct = math.Round((float64(numerator)/float64(denominator))*100*10) / 10
	}

	if includeEndpoints {
		sort.Slice(resp.Endpoints, func(i, j int) bool {
			left, right := resp.Endpoints[i], resp.Endpoints[j]
			leftHost, rightHost := strings.ToLower(left.Hostname), strings.ToLower(right.Hostname)
			if leftHost != rightHost {
				return leftHost < rightHost
			}
			if left.Target != right.Target {
				return left.Target < right.Target
			}
			return left.Source < right.Source
		})
	}

	return resp
}

func addPQCMetric(metric *models.PQCMetric, ready *bool) {
	if ready == nil {
		metric.Unknown++
		return
	}
	metric.Assessed++
	if *ready {
		metric.Ready++
	}
}

func finalizePQCMetric(metric *models.PQCMetric) {
	if metric.Assessed == 0 {
		metric.Pct = nil
		return
	}
	v := math.Round(float64(metric.Ready)*1000/float64(metric.Assessed)) / 10
	metric.Pct = &v
}

func boolPtr(v bool) *bool {
	return &v
}

func assessHostPQC(summary *models.HostCryptoSummary, snap *models.Snapshot) {
	if snap == nil {
		return
	}
	assessHostKEX(summary, snap)
	assessHostSignature(summary, snap)
	assessHostLibrary(summary, snap)
}

var pqcTLSKEXGroups = map[string]bool{
	"X25519MLKEM768": true, "SECP256R1MLKEM768": true, "SECP384R1MLKEM1024": true,
}

var classicalTLSKEXGroups = map[string]bool{
	"X25519": true, "X448": true, "P256": true, "P384": true, "P521": true,
	"CURVEP256": true, "CURVEP384": true, "CURVEP521": true,
	"SECP256R1": true, "SECP384R1": true, "SECP521R1": true,
	"ECDHE": true, "DHE": true, "RSA": true,
	"FFDHE2048": true, "FFDHE3072": true, "FFDHE4096": true, "FFDHE6144": true, "FFDHE8192": true,
}

func normalizedTLSVersion(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "TLS 1.0", "TLS1.0":
		return "TLS 1.0"
	case "TLS 1.1", "TLS1.1":
		return "TLS 1.1"
	case "TLS 1.2", "TLS1.2":
		return "TLS 1.2"
	case "TLS 1.3", "TLS1.3":
		return "TLS 1.3"
	default:
		return ""
	}
}

func isClassicalSSHKEX(alg string) bool {
	switch alg {
	case "curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
		"diffie-hellman-group1-sha1":
		return true
	}
	for _, prefix := range []string{
		"gss-group14-sha256-", "gss-group16-sha512-", "gss-nistp256-sha256-",
		"gss-curve25519-sha256-", "gss-gex-sha1-", "gss-group1-sha1-", "gss-group14-sha1-",
	} {
		if strings.HasPrefix(alg, prefix) {
			return true
		}
	}
	return false
}

func assessHostKEX(summary *models.HostCryptoSummary, snap *models.Snapshot) {
	tlsIncomplete := false
	tlsReady, tlsFailed := 0, 0
	if !snap.Facts.CollectorAuthoritative("tls") {
		tlsIncomplete = true
	} else {
		for _, cert := range snap.Facts.TLSCerts {
			if cert.Error != "" {
				if cert.Source == "probe" || isLiveTLSEndpoint(cert) {
					tlsIncomplete = true
				}
				continue
			}
			if !isLiveTLSEndpoint(cert) {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(cert.Source), "file") {
				tlsIncomplete = true
				continue
			}
			tlsVer := normalizedTLSVersion(cert.TLSVersion)
			if cert.KeyExchange != "" {
				if tlsVer == "" {
					tlsIncomplete = true
					continue
				}
				normKEX := sigAlgoReplacer.Replace(strings.ToUpper(strings.TrimSpace(cert.KeyExchange)))
				switch {
				case pqcTLSKEXGroups[normKEX]:
					if tlsVer != "TLS 1.3" {
						tlsIncomplete = true
					} else {
						tlsReady++
					}
				case classicalTLSKEXGroups[normKEX]:
					if cert.PQCKeyExchange {
						tlsIncomplete = true
					} else {
						tlsFailed++
					}
				default:
					tlsIncomplete = true
				}
			} else {
				if cert.PQCKeyExchange {
					tlsIncomplete = true
				} else if tlsVer == "TLS 1.0" || tlsVer == "TLS 1.1" || tlsVer == "TLS 1.2" {
					tlsFailed++
				} else {
					tlsIncomplete = true
				}
			}
		}
	}

	sshIncomplete := false
	sshAssessed := false
	sshReady := false
	sshFailed := false
	hasMLKEM := false
	hasSNTRUP := false
	hasClassical := false
	hasUnknown := false
	sshAuth := snap.Facts.CollectorAuthoritative("ssh")
	compAuth := snap.Facts.CollectorAuthoritative("compliance")
	sshKnownPresent := snap.Facts.SSH.Present
	if !sshAuth || !compAuth {
		sshIncomplete = true
	} else {
		c := snap.Facts.Compliance
		if c != nil && len(c.SSHKexAlgorithms) > 0 {
			sshAssessed = true
			for _, alg := range c.SSHKexAlgorithms {
				norm := strings.ToLower(strings.TrimSpace(alg))
				switch norm {
				case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384":
					hasMLKEM = true
				case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
					hasSNTRUP = true
				default:
					if isClassicalSSHKEX(norm) {
						hasClassical = true
					} else {
						hasUnknown = true
					}
				}
			}
			if hasMLKEM || hasSNTRUP {
				sshReady = true
			} else if c.SSHPQCKex {
				sshIncomplete = true
			} else if hasClassical && !hasUnknown {
				sshFailed = true
			} else {
				sshIncomplete = true
			}
		} else if sshKnownPresent || (c != nil && c.SSHPQCKex) {
			sshIncomplete = true
		}
	}

	sshReadyPart := "ssh:configured"
	if hasMLKEM {
		sshReadyPart = "ssh:configured(mlkem)"
	} else if hasSNTRUP {
		sshReadyPart = "ssh:configured(sntrup)"
	}

	if tlsIncomplete || sshIncomplete {
		return
	}
	if tlsFailed > 0 || sshFailed {
		var parts []string
		if tlsReady > 0 {
			parts = append(parts, "tls:negotiated")
		}
		if tlsFailed > 0 {
			parts = append(parts, "tls:negotiated_classical")
		}
		if sshAssessed {
			if sshFailed {
				parts = append(parts, "ssh:configured_classical")
			} else if sshReady {
				parts = append(parts, sshReadyPart)
			}
		}
		summary.KEXReady = boolPtr(false)
		summary.KEXBasis = strings.Join(parts, ",")
		return
	}
	if tlsReady > 0 || sshReady {
		var parts []string
		if tlsReady > 0 {
			parts = append(parts, "tls:negotiated")
		}
		if sshReady {
			parts = append(parts, sshReadyPart)
		}
		summary.KEXReady = boolPtr(true)
		summary.KEXBasis = strings.Join(parts, ",")
	}
}

type signatureAlgoClass int

const (
	algoUnknown signatureAlgoClass = iota
	algoPQC
	algoClassical
)

var pqcSignatureAlgos = map[string]bool{
	"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true,
	"id-ml-dsa-44": true, "id-ml-dsa-65": true, "id-ml-dsa-87": true,
	"SLH-DSA-SHA2-128s": true, "SLH-DSA-SHA2-128f": true, "SLH-DSA-SHA2-192s": true, "SLH-DSA-SHA2-192f": true,
	"SLH-DSA-SHA2-256s": true, "SLH-DSA-SHA2-256f": true,
	"SLH-DSA-SHAKE-128s": true, "SLH-DSA-SHAKE-128f": true, "SLH-DSA-SHAKE-192s": true, "SLH-DSA-SHAKE-192f": true,
	"SLH-DSA-SHAKE-256s": true, "SLH-DSA-SHAKE-256f": true,
	"id-slh-dsa-sha2-128s": true, "id-slh-dsa-sha2-128f": true, "id-slh-dsa-sha2-192s": true, "id-slh-dsa-sha2-192f": true,
	"id-slh-dsa-sha2-256s": true, "id-slh-dsa-sha2-256f": true,
	"id-slh-dsa-shake-128s": true, "id-slh-dsa-shake-128f": true, "id-slh-dsa-shake-192s": true, "id-slh-dsa-shake-192f": true,
	"id-slh-dsa-shake-256s": true, "id-slh-dsa-shake-256f": true,
}

var pqcSignatureOIDs = map[string]bool{
	"2.16.840.1.101.3.4.3.17": true,
	"2.16.840.1.101.3.4.3.18": true,
	"2.16.840.1.101.3.4.3.19": true,
	"2.16.840.1.101.3.4.3.20": true,
	"2.16.840.1.101.3.4.3.21": true,
	"2.16.840.1.101.3.4.3.22": true,
	"2.16.840.1.101.3.4.3.23": true,
	"2.16.840.1.101.3.4.3.24": true,
	"2.16.840.1.101.3.4.3.25": true,
	"2.16.840.1.101.3.4.3.26": true,
	"2.16.840.1.101.3.4.3.27": true,
	"2.16.840.1.101.3.4.3.28": true,
	"2.16.840.1.101.3.4.3.29": true,
	"2.16.840.1.101.3.4.3.30": true,
	"2.16.840.1.101.3.4.3.31": true,
}

var classicalSignatureOIDs = map[string]bool{
	"1.3.101.112": true, "1.3.101.113": true,
	"1.2.840.113549.1.1.1": true, "1.2.840.113549.1.1.2": true, "1.2.840.113549.1.1.4": true,
	"1.2.840.113549.1.1.5": true, "1.2.840.113549.1.1.10": true, "1.2.840.113549.1.1.11": true,
	"1.2.840.113549.1.1.12": true, "1.2.840.113549.1.1.13": true, "1.2.840.113549.1.1.14": true,
	"1.2.840.10045.2.1": true, "1.2.840.10045.4.1": true,
	"1.2.840.10045.4.3.1": true, "1.2.840.10045.4.3.2": true,
	"1.2.840.10045.4.3.3": true, "1.2.840.10045.4.3.4": true,
	"1.2.840.10040.4.1": true, "1.2.840.10040.4.3": true,
}

var classicalSignatureAlgos = map[string]bool{
	"RSA": true, "RSAPSS": true, "RSAENCRYPTION": true, "ECDSA": true, "EC": true,
	"IDECPUBLICKEY": true, "DSA": true, "ED25519": true, "ED448": true,
	"MD2RSA": true, "MD5RSA": true, "SHA1RSA": true, "SHA256RSA": true, "SHA384RSA": true, "SHA512RSA": true,
	"RSASHA1": true, "RSASHA256": true, "RSASHA384": true, "RSASHA512": true,
	"SHA1WITHRSA": true, "SHA256WITHRSA": true, "SHA384WITHRSA": true, "SHA512WITHRSA": true,
	"SHA1WITHRSAENCRYPTION": true, "SHA256WITHRSAENCRYPTION": true, "SHA384WITHRSAENCRYPTION": true, "SHA512WITHRSAENCRYPTION": true,
	"SHA256RSAPSS": true, "SHA384RSAPSS": true, "SHA512RSAPSS": true,
	"DSASHA1": true, "DSASHA256": true, "SHA1DSA": true, "SHA256DSA": true,
	"ECDSASHA1": true, "ECDSASHA256": true, "ECDSASHA384": true, "ECDSASHA512": true,
	"ECDSAWITHSHA1": true, "ECDSAWITHSHA256": true, "ECDSAWITHSHA384": true, "ECDSAWITHSHA512": true,
	"SHA1ECDSA": true, "SHA256ECDSA": true, "SHA384ECDSA": true, "SHA512ECDSA": true,
	"PUREED25519": true,
}

func classifySignatureAlgo(alg string) signatureAlgoClass {
	if alg == "" {
		return algoUnknown
	}
	if pqcSignatureOIDs[alg] || pqcSignatureAlgos[alg] {
		return algoPQC
	}
	if oid, ok := strings.CutPrefix(alg, "OID "); ok && pqcSignatureOIDs[oid] {
		return algoPQC
	}
	upper := strings.ToUpper(strings.TrimSpace(alg))
	if upper == "" {
		return algoUnknown
	}
	oid := upper
	if strings.HasPrefix(oid, "OID ") {
		oid = strings.TrimSpace(oid[4:])
	}
	const oidPrefix = "2.16.840.1.101.3.4.3."
	if strings.HasPrefix(oid, oidPrefix) {
		suffix := strings.TrimPrefix(oid, oidPrefix)
		if n, rest, ok := readNumberPrefix(suffix); ok && rest == "" && n >= 1 && n <= 16 {
			return algoClassical
		}
	}
	if classicalSignatureOIDs[oid] {
		return algoClassical
	}
	compact := sigAlgoReplacer.Replace(upper)
	if classicalSignatureAlgos[compact] {
		return algoClassical
	}
	return algoUnknown
}

func hostHasSSH(snap *models.Snapshot) bool {
	if snap.Facts.SSH.Present {
		return true
	}
	c := snap.Facts.Compliance
	return c != nil && (len(c.SSHKexAlgorithms) > 0 || c.SSHPQCKex)
}

func assessHostSignature(summary *models.HostCryptoSummary, snap *models.Snapshot) {
	if !snap.Facts.CollectorAuthoritative("tls") {
		return
	}
	sigIncomplete := false
	sigFailed := false
	sigReadyCount := 0
	sawLeafPQC, sawIssuerPQC := false, false
	sawLeafClassical, sawIssuerClassical := false, false
	for _, cert := range snap.Facts.TLSCerts {
		if cert.Error != "" {
			sigIncomplete = true
			continue
		}
		leaf := classifySignatureAlgo(cert.PublicKeyAlgo)
		issuer := classifySignatureAlgo(cert.SignatureAlgo)
		if leaf == algoUnknown || issuer == algoUnknown {
			sigIncomplete = true
			continue
		}
		if leaf == algoPQC {
			sawLeafPQC = true
		}
		if issuer == algoPQC {
			sawIssuerPQC = true
		}
		if leaf == algoClassical || issuer == algoClassical {
			sigFailed = true
			if leaf == algoClassical {
				sawLeafClassical = true
			}
			if issuer == algoClassical {
				sawIssuerClassical = true
			}
		} else {
			sigReadyCount++
		}
	}
	if sigIncomplete {
		return
	}
	if sigFailed {
		basis := "tls:classical"
		if sawLeafPQC && !sawIssuerPQC && sawIssuerClassical {
			basis = "tls:leaf_pqc_issuer_classical"
		} else if sawIssuerPQC && !sawLeafPQC && sawLeafClassical {
			basis = "tls:issuer_pqc_leaf_classical"
		} else if sawLeafPQC || sawIssuerPQC {
			basis = "tls:mixed_pqc_classical"
		}
		summary.SignatureReady = boolPtr(false)
		summary.SignatureBasis = basis
		return
	}
	if sigReadyCount == 0 {
		return
	}
	basis := "tls:leaf+issuer_pqc"
	if hostHasSSH(snap) {
		basis += ";ssh:uncollected"
	}
	summary.SignatureReady = boolPtr(true)
	summary.SignatureBasis = basis
}

func assessHostLibrary(summary *models.HostCryptoSummary, snap *models.Snapshot) {
	if !snap.Facts.CollectorAuthoritative("packages") || len(snap.Facts.Packages) == 0 {
		return
	}
	hasOpenSSLReady := false
	hasGoReady := false
	sawParsedBelow := false
	sawUnparseable := false
	for _, pkg := range snap.Facts.Packages {
		name := strings.ToLower(strings.TrimSpace(pkg.Name))
		isOpenSSL := opensslLibraryNames[name]
		isGo := goLibraryNames[name] || isVersionedGoPackage(name)
		if !isOpenSSL && !isGo {
			continue
		}
		if isOpenSSL {
			meets, ok := versionAtLeast(pkg.Version, 3, 5, true)
			if !ok {
				sawUnparseable = true
			} else if meets {
				hasOpenSSLReady = true
			} else {
				sawParsedBelow = true
			}
		}
		if isGo {
			meets, ok := versionAtLeast(pkg.Version, 1, 24, false)
			if !ok {
				sawUnparseable = true
			} else if meets {
				hasGoReady = true
			} else {
				sawParsedBelow = true
			}
		}
	}
	if hasOpenSSLReady || hasGoReady {
		var parts []string
		if hasOpenSSLReady {
			parts = append(parts, "openssl>=3.5")
		}
		if hasGoReady {
			parts = append(parts, "go>=1.24")
		}
		summary.LibraryReady = boolPtr(true)
		summary.LibraryBasis = "capability:" + strings.Join(parts, ",")
		return
	}
	if sawUnparseable {
		return
	}
	if sawParsedBelow {
		summary.LibraryReady = boolPtr(false)
		summary.LibraryBasis = "capability:below_threshold"
	}
}

func versionAtLeast(raw string, reqMajor, reqMinor int, allowOpenSSLLetter bool) (bool, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		if _, rest, ok := readNumberPrefix(s[:idx]); ok && rest == "" {
			s = s[idx+1:]
		}
	}
	if idx := strings.Index(s, "+really"); idx > 0 && len(s) > 0 && isDigit(s[0]) {
		s = strings.TrimSpace(s[idx+len("+really"):])
	}
	if strings.HasPrefix(s, "go") && len(s) > 2 && isDigit(s[2]) {
		s = s[2:]
	} else if len(s) > 1 && s[0] == 'v' && isDigit(s[1]) {
		s = s[1:]
	}
	major, rest, ok := readNumberPrefix(s)
	if !ok || rest == "" || rest[0] != '.' {
		return false, false
	}
	minor, rest, ok := readNumberPrefix(rest[1:])
	if !ok {
		return false, false
	}
	patch := 0
	if rest != "" && rest[0] == '.' {
		p, after, okPatch := readNumberPrefix(rest[1:])
		if !okPatch {
			return false, false
		}
		patch = p
		rest = after
	}
	prerelease := false
	if rest != "" {
		switch {
		case allowOpenSSLLetter && major < 3 && rest[0] >= 'a' && rest[0] <= 'z':
			rest = rest[1:]
			if rest != "" {
				if !isVersionSep(rest[0]) || !isValidDistroSuffix(rest) {
					return false, false
				}
			}
			prerelease = isPrereleaseSuffix(rest)
		case isVersionSep(rest[0]):
			if !isValidDistroSuffix(rest) {
				return false, false
			}
			prerelease = isPrereleaseSuffix(rest)
		default:
			if !isValidInlinePrerelease(rest) {
				return false, false
			}
			prerelease = true
		}
	}
	if major > reqMajor {
		return true, true
	}
	if major < reqMajor {
		return false, true
	}
	if minor > reqMinor {
		return true, true
	}
	if minor < reqMinor {
		return false, true
	}
	if patch > 0 {
		return true, true
	}
	return !prerelease, true
}

func isVersionSep(b byte) bool {
	return b == '-' || b == '~' || b == '+' || b == '_'
}

func isValidDistroSuffix(s string) bool {
	if len(s) < 2 {
		return false
	}
	if !isAlphaNum(s[1]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isAlphaNum(s[i]) && !isVersionSep(s[i]) && s[i] != '.' {
			return false
		}
	}
	return isAlphaNum(s[len(s)-1])
}

func isAlphaNum(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'z')
}

func isValidInlinePrerelease(rest string) bool {
	for _, word := range []string{"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot"} {
		if !strings.HasPrefix(rest, word) {
			continue
		}
		tail := rest[len(word):]
		i := 0
		for i < len(tail) && isDigit(tail[i]) {
			i++
		}
		if i == 0 {
			continue
		}
		after := tail[i:]
		if after == "" {
			return true
		}
		if isVersionSep(after[0]) && isValidDistroSuffix(after) {
			return true
		}
	}
	return false
}

func readNumberPrefix(s string) (int, string, bool) {
	i := 0
	n := 0
	for i < len(s) && isDigit(s[i]) {
		if i >= 9 {
			return 0, s, false
		}
		n = n*10 + int(s[i]-'0')
		i++
	}
	if i == 0 {
		return 0, s, false
	}
	return n, s[i:], true
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isPrereleaseSuffix(rest string) bool {
	r := strings.ToLower(strings.TrimSpace(rest))
	if r == "" {
		return false
	}
	if strings.ContainsRune("-~_.", rune(r[0])) {
		r = r[1:]
	}
	for _, word := range []string{"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot"} {
		if strings.HasPrefix(r, word) {
			if len(r) == len(word) {
				return true
			}
			if c := r[len(word)]; c < 'a' || c > 'z' {
				return true
			}
		}
	}
	return false
}

func isLiveTLSEndpoint(cert models.TLSCertInfo) bool {
	return cert.Source == "probe" || cert.TLSVersion != "" || cert.KeyExchange != "" || cert.PQCKeyExchange
}

func isLegacyTLS(version string) bool {
	return analyzer.IsLegacyTLSVersion(version)
}

func isWeakKey(cert models.TLSCertInfo) bool {
	return analyzer.WeakKeyReason(cert) != ""
}
