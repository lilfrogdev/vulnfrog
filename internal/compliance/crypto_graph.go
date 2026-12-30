package compliance

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	CryptoPolicyCNSA20     = "cnsa_2_0"
	CryptoPolicyNISTIR8547 = "nist_ir_8547"
	CryptoPolicyEUDORA     = "eu_dora"

	ExposureConfirmedPublic = "confirmed_public"
	ExposureInferredPublic  = "inferred_public"
	ExposureInternal        = "internal"
	ExposureUnknown         = "unknown"
)

const (
	cgMaxFreshnessAge = 24 * time.Hour
	cgMaxClockSkew    = models.DefaultMaxClockSkew
)

type CryptoGraphNode struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Label    string         `json:"label"`
	HostID   string         `json:"host_id,omitempty"`
	PQCReady *bool          `json:"pqc_ready,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type CryptoGraphEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

type HostCryptoReadiness struct {
	HostID           string            `json:"host_id"`
	Hostname         string            `json:"hostname"`
	Tags             map[string]string `json:"tags,omitempty"`
	FIPSEnabled      bool              `json:"fips_enabled"`
	CryptoPolicy     string            `json:"crypto_policy,omitempty"`
	KEXReady         *bool             `json:"kex_ready"`
	SignatureReady   *bool             `json:"signature_ready"`
	LibraryReady     *bool             `json:"library_ready"`
	ProtocolReady    *bool             `json:"protocol_ready"`
	KEXBasis         string            `json:"kex_basis,omitempty"`
	SignatureBasis   string            `json:"signature_basis,omitempty"`
	LibraryBasis     string            `json:"library_basis,omitempty"`
	ProtocolBasis    string            `json:"protocol_basis,omitempty"`
	LoadedLibCount   int               `json:"loaded_lib_count"`
	TrustAnchorCount int               `json:"trust_anchor_count"`
}

type CryptoAssetGraph struct {
	GeneratedAt    time.Time             `json:"generated_at"`
	TotalHosts     int                   `json:"total_hosts"`
	ObservedHosts  int                   `json:"observed_hosts"`
	KEXReady       models.PQCMetric      `json:"kex_ready"`
	SignatureReady models.PQCMetric      `json:"signature_ready"`
	LibraryReady   models.PQCMetric      `json:"library_ready"`
	ProtocolReady  models.PQCMetric      `json:"protocol_ready"`
	NodeCounts     map[string]int        `json:"node_counts"`
	Nodes          []CryptoGraphNode     `json:"nodes"`
	Edges          []CryptoGraphEdge     `json:"edges"`
	Hosts          []HostCryptoReadiness `json:"hosts"`
}

type CryptoPolicyInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Timeline    string `json:"timeline,omitempty"`
	Description string `json:"description"`
}

type CryptoPolicyGap struct {
	Dimension    string `json:"dimension"`
	Severity     string `json:"severity"`
	Asset        string `json:"asset,omitempty"`
	Code         string `json:"code"`
	Heuristic    bool   `json:"heuristic,omitempty"`
	HNDLRelevant bool   `json:"hndl_relevant,omitempty"`
	Requirement  string `json:"requirement"`
	Observed     string `json:"observed"`
}

type HostMigrationPlanItem struct {
	Rank             int               `json:"rank"`
	HostID           string            `json:"host_id"`
	Hostname         string            `json:"hostname"`
	Tags             map[string]string `json:"tags,omitempty"`
	UrgencyScore     int               `json:"urgency_score"`
	Urgency          string            `json:"urgency"`
	ExposureState    string            `json:"exposure_state"`
	DataSensitivity  string            `json:"data_sensitivity,omitempty"`
	PolicyCompliant  *bool             `json:"policy_compliant"`
	HNDLFactors      []string          `json:"hndl_factors,omitempty"`
	Gaps             []CryptoPolicyGap `json:"gaps,omitempty"`
	RemediationSteps []string          `json:"remediation_steps,omitempty"`
}

type CryptoMigrationPlan struct {
	Policy         CryptoPolicyInfo        `json:"policy"`
	GeneratedAt    time.Time               `json:"generated_at"`
	TotalHosts     int                     `json:"total_hosts"`
	CompliantHosts int                     `json:"compliant_hosts"`
	NonCompliant   int                     `json:"non_compliant_hosts"`
	UnknownHosts   int                     `json:"unknown_hosts"`
	CriticalCount  int                     `json:"critical_count"`
	HighCount      int                     `json:"high_count"`
	MediumCount    int                     `json:"medium_count"`
	LowCount       int                     `json:"low_count"`
	Hosts          []HostMigrationPlanItem `json:"hosts"`
}

func cgBoolPtr(v bool) *bool {
	return &v
}

func cgHashID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s;", len(p), p)
	}
	return prefix + ":" + hex.EncodeToString(h.Sum(nil))[:16]
}

func cgStrictCollectorAuthoritative(snap *models.Snapshot, name string, now time.Time, maxAge, maxSkew time.Duration) bool {
	if snap == nil {
		return false
	}
	if maxAge <= 0 {
		maxAge = cgMaxFreshnessAge
	}
	if maxSkew <= 0 {
		maxSkew = cgMaxClockSkew
	}
	rep, ok := snap.Facts.RawCollectorReport(name)
	if !ok || rep.Status != models.CollectorStatusComplete || !rep.Authoritative || rep.Truncated || rep.Observation.IsCarriedInventory() {
		return false
	}
	if rep.CollectedAt.IsZero() {
		return false
	}
	if !rep.StartedAt.IsZero() && rep.CollectedAt.Before(rep.StartedAt) {
		return false
	}
	if now.Sub(rep.CollectedAt) > maxAge {
		return false
	}
	if rep.CollectedAt.After(now.Add(maxSkew)) {
		return false
	}
	return true
}

func cgNormalizeTLSKEX(raw string) string {
	return sigAlgoReplacer.Replace(strings.ToUpper(strings.TrimSpace(raw)))
}

var cgNISTPQTLSKEXGroups = map[string]bool{
	"X25519MLKEM768": true, "SECP256R1MLKEM768": true, "SECP384R1MLKEM1024": true,
	"MLKEM512": true, "MLKEM768": true,
}

var cgPureMLKEM1024SSHKEX = map[string]bool{"mlkem1024-sha384": true}

var cgNISTPQSSHKEX = map[string]bool{
	"mlkem768x25519-sha256": true, "mlkem768nistp256-sha256": true, "mlkem1024nistp384-sha384": true,
}

var cgSNTRUPSSHKEX = map[string]bool{
	"sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
}

type cgKEXClass int

const (
	cgKEXUnknown cgKEXClass = iota
	cgKEXClassical
	cgKEXPureMLKEM1024
	cgKEXNISTPQ
)

func cgClassifyTLSKEX(raw string) cgKEXClass {
	norm := cgNormalizeTLSKEX(raw)
	switch {
	case norm == "":
		return cgKEXUnknown
	case norm == "MLKEM1024":
		return cgKEXPureMLKEM1024
	case cgNISTPQTLSKEXGroups[norm]:
		return cgKEXNISTPQ
	case classicalTLSKEXGroups[norm]:
		return cgKEXClassical
	default:
		return cgKEXUnknown
	}
}

func cgClassifyCertTLSKEX(cert models.TLSCertInfo) cgKEXClass {
	if strings.TrimSpace(cert.KeyExchange) != "" {
		return cgClassifyTLSKEX(cert.KeyExchange)
	}
	switch normalizedTLSVersion(cert.TLSVersion) {
	case "TLS 1.0", "TLS 1.1", "TLS 1.2":
		return cgKEXClassical
	default:
		return cgKEXUnknown
	}
}

func cgIsPureMLKEM1024(raw string) bool {
	return cgNormalizeTLSKEX(raw) == "MLKEM1024"
}

func cgIsPQCTLSKEX(raw string) bool {
	switch cgClassifyTLSKEX(raw) {
	case cgKEXPureMLKEM1024, cgKEXNISTPQ:
		return true
	default:
		return false
	}
}

type cgSSHKEXClass int

const (
	cgSSHKEXUnknown cgSSHKEXClass = iota
	cgSSHKEXClassical
	cgSSHKEXPureMLKEM1024
	cgSSHKEXNISTPQ
	cgSSHKEXSNTRUP
)

var cgGSSKEXPrefixes = []string{
	"gss-group1-sha1-", "gss-group14-sha1-", "gss-gex-sha1-",
	"gss-group14-sha256-", "gss-group15-sha512-", "gss-group16-sha512-",
	"gss-group17-sha512-", "gss-group18-sha512-",
	"gss-nistp256-sha256-", "gss-nistp384-sha384-", "gss-nistp521-sha512-",
	"gss-curve25519-sha256-", "gss-curve448-sha512-",
}

const cgGSSKEXKerberosV5Suffix = "towm5slw5ew8mqkay+al2g=="

func cgIsRecognizedGSSKEX(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	for _, prefix := range cgGSSKEXPrefixes {
		if lower == prefix+cgGSSKEXKerberosV5Suffix {
			return true
		}
	}
	return false
}

func cgClassifySSHKEX(raw string) cgSSHKEXClass {
	trimmed := strings.TrimSpace(raw)
	norm := strings.ToLower(trimmed)
	switch {
	case cgPureMLKEM1024SSHKEX[norm]:
		return cgSSHKEXPureMLKEM1024
	case cgNISTPQSSHKEX[norm]:
		return cgSSHKEXNISTPQ
	case cgSNTRUPSSHKEX[norm]:
		return cgSSHKEXSNTRUP
	case strings.HasPrefix(norm, "gss-"):
		if cgIsRecognizedGSSKEX(trimmed) {
			return cgSSHKEXClassical
		}
		return cgSSHKEXUnknown
	case isClassicalSSHKEX(norm):
		return cgSSHKEXClassical
	default:
		return cgSSHKEXUnknown
	}
}

type cgCipherClass int

const (
	cgCipherUnknown cgCipherClass = iota
	cgCipherCompliant
	cgCipherRecognizedAEAD
	cgCipherRecognizedWeak
)

func cgBuildTLSCipherClasses() map[string]cgCipherClass {
	// Strictly IANA-registered TLS cipher suite names plus Go crypto/tls suites.
	classes := map[string]cgCipherClass{
		"TLS_AES_256_GCM_SHA384":       cgCipherCompliant,
		"TLS_AES_128_GCM_SHA256":       cgCipherRecognizedAEAD,
		"TLS_CHACHA20_POLY1305_SHA256": cgCipherRecognizedAEAD,
		"TLS_AES_128_CCM_SHA256":       cgCipherRecognizedAEAD,
		"TLS_AES_128_CCM_8_SHA256":     cgCipherRecognizedAEAD,

		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":         cgCipherRecognizedAEAD,
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":         cgCipherRecognizedAEAD,
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":   cgCipherRecognizedAEAD,
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":       cgCipherRecognizedAEAD,
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":       cgCipherRecognizedAEAD,
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": cgCipherRecognizedAEAD,
		"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256":           cgCipherRecognizedAEAD,
		"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384":           cgCipherRecognizedAEAD,
		"TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256":     cgCipherRecognizedAEAD,
		"TLS_RSA_WITH_AES_128_GCM_SHA256":               cgCipherRecognizedAEAD,
		"TLS_RSA_WITH_AES_256_GCM_SHA384":               cgCipherRecognizedAEAD,

		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":      cgCipherRecognizedWeak,
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":      cgCipherRecognizedWeak,
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256":   cgCipherRecognizedWeak,
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384":   cgCipherRecognizedWeak,
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":     cgCipherRecognizedWeak,
		"TLS_ECDHE_RSA_WITH_RC4_128_SHA":          cgCipherRecognizedWeak,
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":    cgCipherRecognizedWeak,
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA":    cgCipherRecognizedWeak,
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": cgCipherRecognizedWeak,
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": cgCipherRecognizedWeak,
		"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA":        cgCipherRecognizedWeak,
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA":        cgCipherRecognizedWeak,
		"TLS_DHE_RSA_WITH_AES_256_CBC_SHA":        cgCipherRecognizedWeak,
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256":     cgCipherRecognizedWeak,
		"TLS_DHE_RSA_WITH_AES_256_CBC_SHA256":     cgCipherRecognizedWeak,
		"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA":       cgCipherRecognizedWeak,
		"TLS_RSA_WITH_AES_128_CBC_SHA":            cgCipherRecognizedWeak,
		"TLS_RSA_WITH_AES_256_CBC_SHA":            cgCipherRecognizedWeak,
		"TLS_RSA_WITH_AES_128_CBC_SHA256":         cgCipherRecognizedWeak,
		"TLS_RSA_WITH_AES_256_CBC_SHA256":         cgCipherRecognizedWeak,
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":           cgCipherRecognizedWeak,
		"TLS_RSA_WITH_RC4_128_SHA":                cgCipherRecognizedWeak,
		"TLS_RSA_WITH_RC4_128_MD5":                cgCipherRecognizedWeak,
		"TLS_RSA_WITH_NULL_SHA":                   cgCipherRecognizedWeak,
		"TLS_RSA_WITH_NULL_SHA256":                cgCipherRecognizedWeak,
		"TLS_RSA_WITH_NULL_MD5":                   cgCipherRecognizedWeak,
		"TLS_DH_ANON_WITH_AES_128_CBC_SHA":        cgCipherRecognizedWeak,
		"TLS_DH_ANON_WITH_AES_256_CBC_SHA":        cgCipherRecognizedWeak,
		"TLS_DH_ANON_WITH_3DES_EDE_CBC_SHA":       cgCipherRecognizedWeak,
		"TLS_DH_ANON_WITH_RC4_128_MD5":            cgCipherRecognizedWeak,
		"TLS_ECDH_ANON_WITH_AES_128_CBC_SHA":      cgCipherRecognizedWeak,
		"TLS_ECDH_ANON_WITH_AES_256_CBC_SHA":      cgCipherRecognizedWeak,
		"TLS_ECDH_ANON_WITH_3DES_EDE_CBC_SHA":     cgCipherRecognizedWeak,
		"TLS_ECDH_ANON_WITH_RC4_128_SHA":          cgCipherRecognizedWeak,
		"TLS_ECDH_ANON_WITH_NULL_SHA":             cgCipherRecognizedWeak,
	}
	for _, suites := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, suite := range suites {
			upper := strings.ToUpper(suite.Name)
			if _, ok := classes[upper]; ok {
				continue
			}
			if suite.Insecure {
				classes[upper] = cgCipherRecognizedWeak
			} else {
				classes[upper] = cgCipherUnknown
			}
		}
	}
	return classes
}

var cgTLSCipherClasses = cgBuildTLSCipherClasses()

func cgClassifyCipherSuite(raw string) cgCipherClass {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return cgCipherUnknown
	}
	if class, ok := cgTLSCipherClasses[upper]; ok {
		return class
	}
	return cgCipherUnknown
}

func cgIsAEADCipher(raw string) bool {
	switch cgClassifyCipherSuite(raw) {
	case cgCipherCompliant, cgCipherRecognizedAEAD:
		return true
	default:
		return false
	}
}

func cgIsFileSourcedCert(cert models.TLSCertInfo) bool {
	return strings.EqualFold(strings.TrimSpace(cert.Source), "file")
}

func cgCertHasTLSMetadata(cert models.TLSCertInfo) bool {
	return strings.TrimSpace(cert.TLSVersion) != "" ||
		strings.TrimSpace(cert.KeyExchange) != "" ||
		strings.TrimSpace(cert.CipherSuite) != "" ||
		cert.PQCKeyExchange
}

func cgIsNegotiatedTLSEndpoint(cert models.TLSCertInfo) bool {
	return !cgIsFileSourcedCert(cert) && isLiveTLSEndpoint(cert)
}

func cgCertNotYetValid(cert models.TLSCertInfo, now time.Time) bool {
	return !cert.NotBefore.IsZero() && now.Before(cert.NotBefore)
}

func cgCertExpired(cert models.TLSCertInfo, now time.Time) bool {
	return (!cert.NotAfter.IsZero() && now.After(cert.NotAfter)) || (cert.NotAfter.IsZero() && cert.Expired)
}

func cgIsWeakSignatureAlgo(raw string) bool {
	compact := strings.ToUpper(sigAlgoReplacer.Replace(strings.TrimSpace(raw)))
	if compact == "" {
		return false
	}
	return strings.Contains(compact, "SHA1") || strings.Contains(compact, "MD5") || strings.Contains(compact, "MD2")
}

func cgCertWeakKey(cert models.TLSCertInfo) bool {
	algo := strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo))
	if strings.Contains(algo, "RSA") && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 2048 {
		return true
	}
	if strings.Contains(algo, "ECDSA") && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 256 {
		return true
	}
	return false
}

func cgCertKeyObservation(cert models.TLSCertInfo) string {
	if cert.PublicKeyBits > 0 {
		return fmt.Sprintf("%s %d bits", cert.PublicKeyAlgo, cert.PublicKeyBits)
	}
	return cert.PublicKeyAlgo
}

func cgCertDays(cert models.TLSCertInfo, now time.Time) (int, bool) {
	if cert.NotAfter.IsZero() {
		return cert.DaysRemaining, cert.Expired
	}
	remaining := cert.NotAfter.Sub(now)
	days := int(remaining.Hours() / 24)
	if remaining < 0 && days == 0 {
		days = -1
	}
	return days, now.After(cert.NotAfter)
}

func cgCertAsset(cert models.TLSCertInfo) string {
	if strings.TrimSpace(cert.Target) != "" {
		return cert.Target
	}
	return cert.Source
}

func cgIsMLDSA87(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if sigAlgoReplacer.Replace(strings.ToUpper(trimmed)) == "MLDSA87" {
		return true
	}
	lower := strings.ToLower(trimmed)
	if lower == "id-ml-dsa-87" {
		return true
	}
	oid := lower
	if strings.HasPrefix(oid, "oid ") {
		oid = strings.TrimSpace(oid[4:])
	}
	return oid == "2.16.840.1.101.3.4.3.19"
}

func cgJoinBasis(parts ...string) string {
	var out []string
	seen := map[string]struct{}{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return strings.Join(out, ",")
}

func cgCloneTags(tags map[string]string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for k, v := range tags {
		out[k] = v
	}
	return out
}

func cgHostKEXReady(snap *models.Snapshot, now time.Time) (*bool, string) {
	if !cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		return nil, ""
	}
	tlsIncomplete := false
	tlsReady, tlsFailed := 0, 0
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
		if strings.TrimSpace(cert.KeyExchange) != "" {
			if tlsVer == "" {
				tlsIncomplete = true
				continue
			}
			switch cgClassifyTLSKEX(cert.KeyExchange) {
			case cgKEXPureMLKEM1024, cgKEXNISTPQ:
				if tlsVer != "TLS 1.3" {
					tlsIncomplete = true
				} else {
					tlsReady++
				}
			case cgKEXClassical:
				tlsFailed++
			default:
				tlsIncomplete = true
			}
		} else {
			switch tlsVer {
			case "TLS 1.0", "TLS 1.1", "TLS 1.2":
				tlsFailed++
			default:
				tlsIncomplete = true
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
	if hostHasSSH(snap) {
		if !cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew) ||
			!cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew) {
			sshIncomplete = true
		} else {
			c := snap.Facts.Compliance
			if c != nil && len(c.SSHKexAlgorithms) > 0 {
				sshAssessed = true
				for _, alg := range c.SSHKexAlgorithms {
					switch cgClassifySSHKEX(alg) {
					case cgSSHKEXPureMLKEM1024, cgSSHKEXNISTPQ:
						hasMLKEM = true
					case cgSSHKEXSNTRUP:
						hasSNTRUP = true
					case cgSSHKEXClassical:
						hasClassical = true
					default:
						hasUnknown = true
					}
				}
				if hasMLKEM || hasSNTRUP {
					if hasUnknown {
						sshIncomplete = true
					} else {
						sshReady = true
					}
				} else if hasClassical && !hasUnknown {
					sshFailed = true
				} else {
					sshIncomplete = true
				}
			} else {
				sshIncomplete = true
			}
		}
	}
	sshReadyPart := "ssh:configured"
	if hasMLKEM {
		sshReadyPart = "ssh:configured(mlkem)"
	} else if hasSNTRUP {
		sshReadyPart = "ssh:configured(sntrup)"
	}
	if tlsIncomplete || sshIncomplete {
		return nil, ""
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
		return cgBoolPtr(false), strings.Join(parts, ",")
	}
	if tlsReady > 0 || sshReady {
		var parts []string
		if tlsReady > 0 {
			parts = append(parts, "tls:negotiated")
		}
		if sshReady {
			parts = append(parts, sshReadyPart)
		}
		return cgBoolPtr(true), strings.Join(parts, ",")
	}
	return nil, ""
}

func cgHostSignatureReady(snap *models.Snapshot, now time.Time) (*bool, string) {
	if !cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		return nil, ""
	}
	summary := models.HostCryptoSummary{}
	assessHostSignature(&summary, snap)
	return summary.SignatureReady, summary.SignatureBasis
}

func cgHostLibraryReady(snap *models.Snapshot, now time.Time) (*bool, string) {
	pkgStrict := cgStrictCollectorAuthoritative(snap, "packages", now, cgMaxFreshnessAge, cgMaxClockSkew)
	cryptoStrict := cgStrictCollectorAuthoritative(snap, "crypto_assets", now, cgMaxFreshnessAge, cgMaxClockSkew)
	summary := models.HostCryptoSummary{}
	if pkgStrict {
		assessHostLibrary(&summary, snap)
	}
	loadedReady := false
	loadedBelow := false
	if cryptoStrict && snap.Facts.CryptoAssets != nil {
		for _, lib := range snap.Facts.CryptoAssets.LoadedLibs {
			if lib.Deleted {
				continue
			}
			if lib.Provenance != "dpkg_owner" && lib.Provenance != "filename_version" {
				continue
			}
			libName := strings.ToLower(strings.TrimSpace(lib.Library))
			if libName != "libcrypto" && libName != "libssl" {
				continue
			}
			meets, ok := versionAtLeast(lib.Version, 3, 5, true)
			if !ok {
				continue
			}
			if meets {
				loadedReady = true
			} else {
				loadedBelow = true
			}
		}
	}
	if summary.LibraryReady != nil && *summary.LibraryReady {
		basis := summary.LibraryBasis
		if loadedReady {
			basis = cgJoinBasis(basis, "runtime:openssl>=3.5")
		}
		return cgBoolPtr(true), basis
	}
	if loadedReady {
		return cgBoolPtr(true), cgJoinBasis(summary.LibraryBasis, "runtime:openssl>=3.5")
	}
	if summary.LibraryReady != nil && !*summary.LibraryReady {
		return cgBoolPtr(false), summary.LibraryBasis
	}
	if loadedBelow {
		return cgBoolPtr(false), "runtime:openssl_below_threshold"
	}
	return nil, ""
}

func cgHostProtocolReady(snap *models.Snapshot, now time.Time) (*bool, string) {
	if !cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew) ||
		!cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		return nil, ""
	}
	c := snap.Facts.Compliance
	if c == nil {
		return nil, ""
	}
	sshPresent := hostHasSSH(snap)
	sshEvidence := sshPresent || c.SSHCryptoObserved || len(c.WeakSSHCrypto) > 0
	if sshEvidence && !cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		return nil, ""
	}
	incomplete := false
	failed := false
	tlsObserved := 0
	sshObserved := 0
	for _, cert := range snap.Facts.TLSCerts {
		if cert.Error != "" {
			if cert.Source == "probe" || isLiveTLSEndpoint(cert) {
				incomplete = true
			}
			continue
		}
		if cgIsFileSourcedCert(cert) {
			if cgCertHasTLSMetadata(cert) {
				incomplete = true
			}
			continue
		}
		if !isLiveTLSEndpoint(cert) {
			continue
		}
		tlsVer := normalizedTLSVersion(cert.TLSVersion)
		if tlsVer == "" {
			incomplete = true
			continue
		}
		if tlsVer != "TLS 1.3" {
			failed = true
			tlsObserved++
			continue
		}
		if strings.TrimSpace(cert.CipherSuite) == "" {
			incomplete = true
			continue
		}
		switch cgClassifyCipherSuite(cert.CipherSuite) {
		case cgCipherUnknown:
			incomplete = true
			continue
		case cgCipherRecognizedWeak:
			failed = true
		}
		tlsObserved++
	}
	if len(c.WeakSSHCrypto) > 0 {
		failed = true
	}
	if sshPresent {
		if c.SSHCryptoObserved {
			if len(c.WeakSSHCrypto) == 0 {
				sshObserved++
			}
		} else if len(c.WeakSSHCrypto) == 0 {
			incomplete = true
		}
	}
	var parts []string
	if tlsObserved > 0 {
		if failed {
			parts = append(parts, "tls:legacy_or_non_aead")
		} else {
			parts = append(parts, "tls:tls1.3+aead")
		}
	}
	if sshPresent {
		if c.SSHCryptoObserved && len(c.WeakSSHCrypto) == 0 {
			parts = append(parts, "ssh:observed")
		} else if len(c.WeakSSHCrypto) > 0 {
			parts = append(parts, "ssh:weak_crypto")
		} else {
			parts = append(parts, "ssh:unobserved")
		}
	}
	basis := strings.Join(parts, ",")
	if failed || len(c.WeakSSHCrypto) > 0 {
		return cgBoolPtr(false), basis
	}
	if incomplete {
		return nil, ""
	}
	if tlsObserved > 0 || sshObserved > 0 {
		return cgBoolPtr(true), basis
	}
	return nil, ""
}

func cgHostAggregatePQC(r HostCryptoReadiness) *bool {
	dims := []*bool{r.KEXReady, r.SignatureReady, r.LibraryReady, r.ProtocolReady}
	anyAssessed := false
	anyFalse := false
	allTrue := true
	for _, dim := range dims {
		if dim == nil {
			allTrue = false
			continue
		}
		anyAssessed = true
		if !*dim {
			anyFalse = true
			allTrue = false
		}
	}
	if anyFalse {
		return cgBoolPtr(false)
	}
	if anyAssessed && allTrue {
		return cgBoolPtr(true)
	}
	return nil
}

func cgTLSNodeHash(hostID string, cert models.TLSCertInfo) string {
	return cgHashID("tls",
		hostID,
		cert.Source,
		cert.Target,
		cert.Subject,
		cert.Issuer,
		cert.NotBefore.UTC().Format(time.RFC3339Nano),
		cert.NotAfter.UTC().Format(time.RFC3339Nano),
		cert.PublicKeyAlgo,
		strconv.Itoa(cert.PublicKeyBits),
		cert.SignatureAlgo,
		cert.TLSVersion,
		cert.CipherSuite,
		cert.KeyExchange,
	)
}

func cgLoadedLibHash(hostID string, lib models.LoadedCryptoLibrary) string {
	parts := []string{
		hostID,
		"runtime",
		lib.Library,
		lib.Path,
		lib.Device,
		strconv.FormatUint(lib.Inode, 10),
		lib.NamespaceID,
		strconv.FormatBool(lib.Deleted),
	}
	if lib.NamespaceID == "" {
		if len(lib.SamplePIDs) > 0 {
			pids := append([]int(nil), lib.SamplePIDs...)
			sort.Ints(pids)
			parts = append(parts, "pids", strconv.Itoa(len(pids)))
			for _, pid := range pids {
				parts = append(parts, strconv.Itoa(pid))
			}
		} else if len(lib.SampleComms) > 0 {
			comms := append([]string(nil), lib.SampleComms...)
			sort.Strings(comms)
			parts = append(parts, "comms", strconv.Itoa(len(comms)))
			parts = append(parts, comms...)
		}
	}
	return cgHashID("lib", parts...)
}

func cgPackageHash(hostID string, pkg models.PackageInfo) string {
	return cgHashID("lib",
		hostID,
		"pkg",
		pkg.Name,
		pkg.Version,
		pkg.Arch,
		pkg.Manager,
	)
}

func cgIsCryptoPackage(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if opensslLibraryNames[n] || goLibraryNames[n] || isVersionedGoPackage(n) {
		return true
	}
	for _, marker := range []string{"openssl", "gnutls", "nss", "mbedtls", "libcrypto", "libssl"} {
		if strings.Contains(n, marker) {
			return true
		}
	}
	return false
}

func cgPackagePQCReady(pkg models.PackageInfo) *bool {
	name := strings.ToLower(strings.TrimSpace(pkg.Name))
	if opensslLibraryNames[name] {
		meets, ok := versionAtLeast(pkg.Version, 3, 5, true)
		if ok {
			return cgBoolPtr(meets)
		}
		return nil
	}
	if goLibraryNames[name] || isVersionedGoPackage(name) {
		meets, ok := versionAtLeast(pkg.Version, 1, 24, false)
		if ok {
			return cgBoolPtr(meets)
		}
	}
	return nil
}

func cgLoadedLibPQCReady(lib models.LoadedCryptoLibrary) *bool {
	if lib.Deleted {
		return nil
	}
	if lib.Provenance != "dpkg_owner" && lib.Provenance != "filename_version" {
		return nil
	}
	name := strings.ToLower(strings.TrimSpace(lib.Library))
	if name != "libcrypto" && name != "libssl" {
		return nil
	}
	meets, ok := versionAtLeast(lib.Version, 3, 5, true)
	if !ok {
		return nil
	}
	return cgBoolPtr(meets)
}

func cgAnchorKey(a models.CATrustAnchor) string {
	return strings.Join([]string{
		strings.ToLower(a.SourcePath),
		strings.ToLower(a.Subject),
		strings.ToLower(a.Issuer),
		a.NotBefore.UTC().Format(time.RFC3339Nano),
		a.NotAfter.UTC().Format(time.RFC3339Nano),
		a.PublicKeyAlgo,
		strconv.Itoa(a.PublicKeyBits),
		a.SignatureAlgo,
		strconv.FormatBool(a.IsCA),
	}, "\x00")
}

func cgAnchorMetadata(a models.CATrustAnchor, now time.Time) map[string]any {
	days := a.DaysRemaining
	expired := a.Expired
	if !a.NotAfter.IsZero() {
		remaining := a.NotAfter.Sub(now)
		days = int(remaining.Hours() / 24)
		if remaining < 0 && days == 0 {
			days = -1
		}
		expired = now.After(a.NotAfter)
	}
	md := map[string]any{
		"sha256":         strings.ToLower(a.SHA256),
		"source_path":    a.SourcePath,
		"subject":        a.Subject,
		"issuer":         a.Issuer,
		"not_before":     a.NotBefore.UTC().Format(time.RFC3339Nano),
		"not_after":      a.NotAfter.UTC().Format(time.RFC3339Nano),
		"days_remaining": days,
		"expired":        expired,
		"is_ca":          a.IsCA,
	}
	if a.PublicKeyAlgo != "" {
		md["public_key_algo"] = a.PublicKeyAlgo
	}
	if a.PublicKeyBits > 0 {
		md["public_key_bits"] = a.PublicKeyBits
	}
	if a.SignatureAlgo != "" {
		md["signature_algo"] = a.SignatureAlgo
	}
	return md
}

func cgTLSMetadata(cert models.TLSCertInfo, now time.Time) map[string]any {
	days, expired := cgCertDays(cert, now)
	md := map[string]any{
		"source":           cert.Source,
		"target":           cert.Target,
		"subject":          cert.Subject,
		"issuer":           cert.Issuer,
		"tls_version":      cert.TLSVersion,
		"cipher_suite":     cert.CipherSuite,
		"key_exchange":     cert.KeyExchange,
		"pqc_key_exchange": cert.PQCKeyExchange,
		"public_key_algo":  cert.PublicKeyAlgo,
		"public_key_bits":  cert.PublicKeyBits,
		"signature_algo":   cert.SignatureAlgo,
		"days_remaining":   days,
		"expired":          expired,
		"self_signed":      cert.SelfSigned,
	}
	if !cert.NotBefore.IsZero() {
		md["not_before"] = cert.NotBefore.UTC().Format(time.RFC3339Nano)
	}
	if !cert.NotAfter.IsZero() {
		md["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	if cert.TrustVerified != nil {
		md["trust_verified"] = *cert.TrustVerified
	}
	if cert.TrustError != "" {
		md["trust_error"] = cert.TrustError
	}
	return md
}

func cgTLSNodePQCReady(cert models.TLSCertInfo) *bool {
	if cgIsFileSourcedCert(cert) || !isLiveTLSEndpoint(cert) {
		return nil
	}
	version := normalizedTLSVersion(cert.TLSVersion)
	if version == "" {
		return nil
	}
	if version != "TLS 1.3" {
		return cgBoolPtr(false)
	}
	if strings.TrimSpace(cert.KeyExchange) == "" {
		return nil
	}
	switch cgClassifyTLSKEX(cert.KeyExchange) {
	case cgKEXPureMLKEM1024, cgKEXNISTPQ:
		return cgBoolPtr(true)
	case cgKEXClassical:
		return cgBoolPtr(false)
	default:
		return nil
	}
}

func cgSSHNodePQCReady(algs []string) *bool {
	if len(algs) == 0 {
		return nil
	}
	hasPQ := false
	hasClassical := false
	hasUnknown := false
	for _, alg := range algs {
		switch cgClassifySSHKEX(alg) {
		case cgSSHKEXPureMLKEM1024, cgSSHKEXNISTPQ, cgSSHKEXSNTRUP:
			hasPQ = true
		case cgSSHKEXClassical:
			hasClassical = true
		default:
			hasUnknown = true
		}
	}
	if hasPQ && !hasUnknown {
		return cgBoolPtr(true)
	}
	if hasClassical && !hasPQ && !hasUnknown {
		return cgBoolPtr(false)
	}
	return nil
}

// BuildCryptoAssetGraph builds the deterministic fleet crypto asset graph.
func BuildCryptoAssetGraph(hosts []models.Host, snapshots map[string]*models.Snapshot, now time.Time) CryptoAssetGraph {
	graph := CryptoAssetGraph{
		GeneratedAt: now,
		TotalHosts:  len(hosts),
		NodeCounts:  map[string]int{},
		Nodes:       []CryptoGraphNode{},
		Edges:       []CryptoGraphEdge{},
		Hosts:       []HostCryptoReadiness{},
	}
	included := selectSortedCryptoHosts(hosts, "")
	nodeByID := map[string]CryptoGraphNode{}
	addNode := func(node CryptoGraphNode) {
		if node.ID == "" {
			return
		}
		if _, exists := nodeByID[node.ID]; !exists {
			nodeByID[node.ID] = node
		}
	}
	edgeSet := map[CryptoGraphEdge]struct{}{}
	addEdge := func(from, relation, to string) {
		if from == "" || to == "" {
			return
		}
		edgeSet[CryptoGraphEdge{From: from, Relation: relation, To: to}] = struct{}{}
	}
	anchors := map[string]models.CATrustAnchor{}

	for _, host := range included {
		snap := snapshots[host.ID]
		if snap != nil {
			graph.ObservedHosts++
		}
		readiness := HostCryptoReadiness{HostID: host.ID, Hostname: host.Hostname, Tags: cgCloneTags(host.Tags)}
		if snap != nil {
			if c := snap.Facts.Compliance; c != nil {
				readiness.FIPSEnabled = c.FIPSEnabled
				readiness.CryptoPolicy = c.CryptoPolicy
			}
			if ev := snap.Facts.CryptoAssets; ev != nil {
				readiness.LoadedLibCount = len(ev.LoadedLibs)
				readiness.TrustAnchorCount = len(ev.TrustAnchors)
			}
			readiness.KEXReady, readiness.KEXBasis = cgHostKEXReady(snap, now)
			readiness.SignatureReady, readiness.SignatureBasis = cgHostSignatureReady(snap, now)
			readiness.LibraryReady, readiness.LibraryBasis = cgHostLibraryReady(snap, now)
			readiness.ProtocolReady, readiness.ProtocolBasis = cgHostProtocolReady(snap, now)
		}
		graph.Hosts = append(graph.Hosts, readiness)
		addPQCMetric(&graph.KEXReady, readiness.KEXReady)
		addPQCMetric(&graph.SignatureReady, readiness.SignatureReady)
		addPQCMetric(&graph.LibraryReady, readiness.LibraryReady)
		addPQCMetric(&graph.ProtocolReady, readiness.ProtocolReady)

		hostNodeID := "host:" + host.ID
		hostLabel := host.Hostname
		if hostLabel == "" {
			hostLabel = host.ID
		}
		hostMD := map[string]any{"fips_enabled": readiness.FIPSEnabled}
		if readiness.CryptoPolicy != "" {
			hostMD["crypto_policy"] = readiness.CryptoPolicy
		}
		addNode(CryptoGraphNode{
			ID:       hostNodeID,
			Kind:     "host",
			Label:    hostLabel,
			HostID:   host.ID,
			PQCReady: cgHostAggregatePQC(readiness),
			Metadata: hostMD,
		})

		if snap == nil {
			continue
		}
		tlsAuth := cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew)
		compAuth := cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew)
		sshAuth := cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew)
		pkgAuth := cgStrictCollectorAuthoritative(snap, "packages", now, cgMaxFreshnessAge, cgMaxClockSkew)
		cryptoAssetsAuth := cgStrictCollectorAuthoritative(snap, "crypto_assets", now, cgMaxFreshnessAge, cgMaxClockSkew)
		for _, cert := range snap.Facts.TLSCerts {
			if cert.Error != "" {
				continue
			}
			tlsID := cgTLSNodeHash(host.ID, cert)
			label := strings.TrimSpace(cert.Subject)
			if label == "" {
				label = strings.TrimSpace(cert.Target)
			}
			if label == "" {
				label = strings.TrimSpace(cert.Source)
			}
			var tlsPQC *bool
			if tlsAuth {
				tlsPQC = cgTLSNodePQCReady(cert)
			}
			addNode(CryptoGraphNode{
				ID:       tlsID,
				Kind:     "tls_cert",
				Label:    label,
				HostID:   host.ID,
				PQCReady: tlsPQC,
				Metadata: cgTLSMetadata(cert, now),
			})
			addEdge(hostNodeID, "serves_tls", tlsID)
		}
		c := snap.Facts.Compliance
		if hostHasSSH(snap) || (c != nil && c.SSHCryptoObserved) {
			sshID := "ssh:" + host.ID
			sshMD := map[string]any{
				"present":            snap.Facts.SSH.Present,
				"port":               snap.Facts.SSH.Port,
				"effective_observed": snap.Facts.SSH.EffectiveObserved,
			}
			var sshPQC *bool
			if c != nil {
				if compAuth && sshAuth {
					sshPQC = cgSSHNodePQCReady(c.SSHKexAlgorithms)
				}
				sshMD["ssh_pqc_kex"] = c.SSHPQCKex
				sshMD["ssh_crypto_observed"] = c.SSHCryptoObserved
				if len(c.SSHKexAlgorithms) > 0 {
					sshMD["kex_algorithms"] = append([]string(nil), c.SSHKexAlgorithms...)
				}
				if len(c.WeakSSHCrypto) > 0 {
					sshMD["weak_crypto"] = append([]string(nil), c.WeakSSHCrypto...)
				}
			}
			addNode(CryptoGraphNode{
				ID:       sshID,
				Kind:     "ssh_config",
				Label:    "ssh:" + hostLabel,
				HostID:   host.ID,
				PQCReady: sshPQC,
				Metadata: sshMD,
			})
			addEdge(hostNodeID, "configures_ssh", sshID)
		}
		if ev := snap.Facts.CryptoAssets; ev != nil {
			for _, lib := range ev.LoadedLibs {
				libID := cgLoadedLibHash(host.ID, lib)
				label := strings.TrimSpace(lib.Path)
				if label == "" {
					label = lib.Library
				}
				md := map[string]any{
					"library":       lib.Library,
					"path":          lib.Path,
					"version":       lib.Version,
					"provenance":    lib.Provenance,
					"process_count": lib.ProcessCount,
					"deleted":       lib.Deleted,
					"kind":          "runtime",
				}
				if lib.Device != "" {
					md["device"] = lib.Device
				}
				if lib.Inode != 0 {
					md["inode"] = lib.Inode
				}
				if lib.NamespaceID != "" {
					md["namespace_id"] = lib.NamespaceID
				}
				if len(lib.SamplePIDs) > 0 {
					md["sample_pids"] = append([]int(nil), lib.SamplePIDs...)
				}
				if len(lib.SampleComms) > 0 {
					md["sample_comms"] = append([]string(nil), lib.SampleComms...)
				}
				var libPQC *bool
				if cryptoAssetsAuth {
					libPQC = cgLoadedLibPQCReady(lib)
				}
				addNode(CryptoGraphNode{
					ID:       libID,
					Kind:     "crypto_lib",
					Label:    label,
					HostID:   host.ID,
					PQCReady: libPQC,
					Metadata: md,
				})
				addEdge(hostNodeID, "loads_lib", libID)
			}
			for _, anchor := range ev.TrustAnchors {
				sha := strings.ToLower(strings.TrimSpace(anchor.SHA256))
				if existing, ok := anchors[sha]; !ok || cgAnchorKey(anchor) < cgAnchorKey(existing) {
					anchors[sha] = anchor
				}
				addEdge(hostNodeID, "trusts_ca", "ca:"+sha)
			}
		}
		for _, pkg := range snap.Facts.Packages {
			if !cgIsCryptoPackage(pkg.Name) {
				continue
			}
			libID := cgPackageHash(host.ID, pkg)
			md := map[string]any{
				"package":   pkg.Name,
				"version":   pkg.Version,
				"arch":      pkg.Arch,
				"manager":   pkg.Manager,
				"ecosystem": pkg.Ecosystem,
				"kind":      "installed",
			}
			if pkg.Source != "" {
				md["source"] = pkg.Source
			}
			if pkg.Origin != "" {
				md["origin"] = pkg.Origin
			}
			var pkgPQC *bool
			if pkgAuth {
				pkgPQC = cgPackagePQCReady(pkg)
			}
			addNode(CryptoGraphNode{
				ID:       libID,
				Kind:     "crypto_lib",
				Label:    pkg.Name,
				HostID:   host.ID,
				PQCReady: pkgPQC,
				Metadata: md,
			})
			addEdge(hostNodeID, "installs_lib", libID)
		}
	}

	for sha, anchor := range anchors {
		label := strings.TrimSpace(anchor.Subject)
		if label == "" {
			label = sha
		}
		addNode(CryptoGraphNode{
			ID:       "ca:" + sha,
			Kind:     "ca_trust_anchor",
			Label:    label,
			Metadata: cgAnchorMetadata(anchor, now),
		})
	}

	for _, node := range nodeByID {
		graph.Nodes = append(graph.Nodes, node)
	}
	sort.Slice(graph.Nodes, func(i, j int) bool {
		return graph.Nodes[i].ID < graph.Nodes[j].ID
	})
	for _, node := range nodeByID {
		graph.NodeCounts[node.Kind]++
	}
	for edge := range edgeSet {
		graph.Edges = append(graph.Edges, edge)
	}
	sort.Slice(graph.Edges, func(i, j int) bool {
		left, right := graph.Edges[i], graph.Edges[j]
		if left.From != right.From {
			return left.From < right.From
		}
		if left.Relation != right.Relation {
			return left.Relation < right.Relation
		}
		return left.To < right.To
	})
	finalizePQCMetric(&graph.KEXReady)
	finalizePQCMetric(&graph.SignatureReady)
	finalizePQCMetric(&graph.LibraryReady)
	finalizePQCMetric(&graph.ProtocolReady)
	return graph
}

func cgPolicies() []CryptoPolicyInfo {
	return []CryptoPolicyInfo{
		{
			ID:       CryptoPolicyCNSA20,
			Name:     "NSA CNSA 2.0",
			Version:  "2.0",
			Timeline: "2025-2033 phased NSS transition (software/firmware 2025, TLS/SSH transition 2025-2030, exclusive 2033)",
			Description: "NSA Commercial National Security Algorithm Suite 2.0 with NSA-authored IETF TLS and SSH profiles. " +
				"Vulnfrog's current TLS probe offers post-quantum hybrid key exchange and cannot negotiate pure ML-KEM-1024, " +
				"so hybrid PQ TLS key exchange is reported as a profile mismatch rather than a demonstrated classical HNDL vulnerability.",
		},
		{
			ID:       CryptoPolicyNISTIR8547,
			Name:     "NIST IR 8547",
			Version:  "Final",
			Timeline: "Deprecated after 2030; disallowed after 2035 (accelerated federal timelines may apply)",
			Description: "NIST IR 8547 transition guidance for migrating cryptographic algorithms to post-quantum standards. " +
				"Legacy algorithms such as TLS 1.0/1.1, RSA below 2048 bits, ECDSA below 256 bits, and SHA-1/MD5 are disallowed now.",
		},
		{
			ID:       CryptoPolicyEUDORA,
			Name:     "EU DORA",
			Version:  "Regulation (EU) 2022/2554",
			Timeline: "In force since 2025-01-17 (Articles 8, 9, and 10)",
			Description: "EU Digital Operational Resilience Act ICT risk management requirements. " +
				"Article 8 covers ICT asset inventory, Article 9 covers protection and cryptography, and Article 10 covers detection. " +
				"Host crypto inventory alone cannot certify tested Article 10 detection capabilities.",
		},
	}
}

func ValidCryptoPolicyID(id string) bool {
	switch id {
	case CryptoPolicyCNSA20, CryptoPolicyNISTIR8547, CryptoPolicyEUDORA:
		return true
	default:
		return false
	}
}

func ListCryptoPolicies() []CryptoPolicyInfo {
	out := cgPolicies()
	return append([]CryptoPolicyInfo(nil), out...)
}

func cgPolicyInfo(id string) CryptoPolicyInfo {
	for _, info := range cgPolicies() {
		if info.ID == id {
			return info
		}
	}
	return CryptoPolicyInfo{}
}

type cgPolicyEvidenceState struct {
	Observed   bool
	Incomplete bool
}

func cgPolicyEvidence(snap *models.Snapshot, now time.Time) cgPolicyEvidenceState {
	var state cgPolicyEvidenceState
	if snap == nil {
		return state
	}
	tlsAuth := cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew)
	compAuth := cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew)
	if !tlsAuth || !compAuth {
		state.Incomplete = true
	}
	if tlsAuth {
		for _, cert := range snap.Facts.TLSCerts {
			if cert.Error != "" {
				state.Incomplete = true
				continue
			}
			if cgIsFileSourcedCert(cert) {
				if cgCertHasTLSMetadata(cert) {
					state.Incomplete = true
				}
				continue
			}
			if !isLiveTLSEndpoint(cert) {
				continue
			}
			if normalizedTLSVersion(cert.TLSVersion) == "" ||
				strings.TrimSpace(cert.CipherSuite) == "" ||
				strings.TrimSpace(cert.KeyExchange) == "" ||
				strings.TrimSpace(cert.PublicKeyAlgo) == "" ||
				strings.TrimSpace(cert.SignatureAlgo) == "" ||
				cgClassifyTLSKEX(cert.KeyExchange) == cgKEXUnknown ||
				cgClassifyCipherSuite(cert.CipherSuite) == cgCipherUnknown ||
				classifySignatureAlgo(cert.PublicKeyAlgo) == algoUnknown ||
				classifySignatureAlgo(cert.SignatureAlgo) == algoUnknown {
				state.Incomplete = true
				continue
			}
			state.Observed = true
		}
	}
	if c := snap.Facts.Compliance; c != nil &&
		(c.SSHCryptoObserved || len(c.WeakSSHCrypto) > 0) &&
		!cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		state.Incomplete = true
	}
	if hostHasSSH(snap) {
		if !cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew) || !compAuth {
			state.Incomplete = true
		} else {
			c := snap.Facts.Compliance
			if c == nil || len(c.SSHKexAlgorithms) == 0 || !c.SSHCryptoObserved {
				state.Incomplete = true
			} else {
				known := true
				for _, alg := range c.SSHKexAlgorithms {
					if cgClassifySSHKEX(alg) == cgSSHKEXUnknown {
						known = false
						break
					}
				}
				if known {
					state.Observed = true
				} else {
					state.Incomplete = true
				}
			}
		}
	}
	return state
}

func cgGapHNDLRelevant(gap CryptoPolicyGap) bool {
	if !gap.HNDLRelevant {
		return false
	}
	switch gap.Dimension {
	case "kex":
		switch gap.Code {
		case "cnsa2_tls_kex_classical", "cnsa2_ssh_kex_classical", "nist_8547_kex_deprecated_2030":
			return true
		}
	case "protocol":
		switch gap.Code {
		case "cnsa2_protocol_legacy_tls", "cnsa2_protocol_tls13_required",
			"cnsa2_protocol_cipher_not_cnsa", "cnsa2_protocol_ssh_weak",
			"nist_8547_disallowed_now", "dora_art9_legacy_tls",
			"dora_art9_tls12_non_aead", "dora_art9_weak_ssh_crypto":
			return true
		}
	}
	return false
}

func cgAddGap(gaps *[]CryptoPolicyGap, gap CryptoPolicyGap) {
	*gaps = append(*gaps, gap)
}

func cgEvalCNSA20(snap *models.Snapshot, now time.Time) ([]CryptoPolicyGap, *bool) {
	if snap == nil {
		return nil, nil
	}
	var gaps []CryptoPolicyGap
	failure := false
	add := func(gap CryptoPolicyGap) {
		cgAddGap(&gaps, gap)
		failure = true
	}
	tlsAuth := cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew)
	compAuth := cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew)
	sshAuth := cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew)
	pkgAuth := cgStrictCollectorAuthoritative(snap, "packages", now, cgMaxFreshnessAge, cgMaxClockSkew)
	cryptoAssetsAuth := cgStrictCollectorAuthoritative(snap, "crypto_assets", now, cgMaxFreshnessAge, cgMaxClockSkew)
	sshPresent := hostHasSSH(snap)
	sshEvidence := sshPresent
	if c := snap.Facts.Compliance; c != nil && (c.SSHCryptoObserved || len(c.WeakSSHCrypto) > 0) {
		sshEvidence = true
	}
	incomplete := !tlsAuth || !compAuth || !pkgAuth
	if sshEvidence && !sshAuth {
		incomplete = true
	}
	if snap.Facts.CryptoAssets != nil && len(snap.Facts.CryptoAssets.LoadedLibs) > 0 && !cryptoAssetsAuth {
		incomplete = true
	}
	if tlsAuth {
		for _, cert := range snap.Facts.TLSCerts {
			if cert.Error != "" {
				continue
			}
			asset := cgCertAsset(cert)
			if cgIsNegotiatedTLSEndpoint(cert) {
				switch cgClassifyCertTLSKEX(cert) {
				case cgKEXPureMLKEM1024:
				case cgKEXNISTPQ:
					add(CryptoPolicyGap{
						Dimension:    "kex",
						Severity:     "high",
						Asset:        asset,
						Code:         "cnsa2_tls_kex_hybrid_not_pure",
						HNDLRelevant: false,
						Requirement:  "Pure ML-KEM-1024 TLS key exchange (CNSA 2.0)",
						Observed:     cert.KeyExchange,
					})
				case cgKEXClassical:
					observed := cert.KeyExchange
					if observed == "" {
						observed = normalizedTLSVersion(cert.TLSVersion)
						if observed == "" {
							observed = cert.TLSVersion
						}
					}
					add(CryptoPolicyGap{
						Dimension:    "kex",
						Severity:     "critical",
						Asset:        asset,
						Code:         "cnsa2_tls_kex_classical",
						HNDLRelevant: true,
						Requirement:  "Pure ML-KEM-1024 TLS key exchange (CNSA 2.0)",
						Observed:     observed,
					})
				}
			}
			if cgIsNegotiatedTLSEndpoint(cert) {
				ver := normalizedTLSVersion(cert.TLSVersion)
				switch ver {
				case "TLS 1.0", "TLS 1.1":
					add(CryptoPolicyGap{
						Dimension:    "protocol",
						Severity:     "critical",
						Asset:        asset,
						Code:         "cnsa2_protocol_legacy_tls",
						HNDLRelevant: true,
						Requirement:  "TLS 1.3 with TLS_AES_256_GCM_SHA384 (CNSA 2.0)",
						Observed:     ver,
					})
				case "TLS 1.2":
					add(CryptoPolicyGap{
						Dimension:    "protocol",
						Severity:     "high",
						Asset:        asset,
						Code:         "cnsa2_protocol_tls13_required",
						HNDLRelevant: true,
						Requirement:  "TLS 1.3 with TLS_AES_256_GCM_SHA384 (CNSA 2.0)",
						Observed:     ver,
					})
				}
				if strings.TrimSpace(cert.CipherSuite) != "" {
					switch cgClassifyCipherSuite(cert.CipherSuite) {
					case cgCipherUnknown:
					case cgCipherCompliant:
					default:
						weak := cgClassifyCipherSuite(cert.CipherSuite) == cgCipherRecognizedWeak
						severity := "high"
						if weak {
							severity = "critical"
						}
						add(CryptoPolicyGap{
							Dimension:    "protocol",
							Severity:     severity,
							Asset:        asset,
							Code:         "cnsa2_protocol_cipher_not_cnsa",
							HNDLRelevant: weak,
							Requirement:  "TLS_AES_256_GCM_SHA384 (CNSA 2.0)",
							Observed:     cert.CipherSuite,
						})
					}
				}
			}
			var bad []string
			if cert.PublicKeyAlgo != "" && !cgIsMLDSA87(cert.PublicKeyAlgo) {
				bad = append(bad, "public_key="+cert.PublicKeyAlgo)
			}
			if cert.SignatureAlgo != "" && !cgIsMLDSA87(cert.SignatureAlgo) {
				bad = append(bad, "signature="+cert.SignatureAlgo)
			}
			if len(bad) > 0 {
				add(CryptoPolicyGap{
					Dimension:    "signature",
					Severity:     "high",
					Asset:        asset,
					Code:         "cnsa2_signature_not_mldsa87",
					HNDLRelevant: false,
					Requirement:  "ML-DSA-87 certificate public key and signature algorithms (CNSA 2.0)",
					Observed:     strings.Join(bad, ","),
				})
			}
			if cgCertNotYetValid(cert, now) {
				add(CryptoPolicyGap{
					Dimension:   "certificate",
					Severity:    "critical",
					Asset:       asset,
					Code:        "cnsa2_certificate_not_yet_valid",
					Requirement: "Certificate validity period includes the evaluation time (CNSA 2.0)",
					Observed:    fmt.Sprintf("not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339)),
				})
			}
			if cgCertExpired(cert, now) {
				observed := "certificate marked expired"
				if !cert.NotAfter.IsZero() {
					observed = fmt.Sprintf("expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
				}
				add(CryptoPolicyGap{
					Dimension:   "certificate",
					Severity:    "critical",
					Asset:       asset,
					Code:        "cnsa2_cert_expired",
					Requirement: "Unexpired certificate (CNSA 2.0)",
					Observed:    observed,
				})
			}
		}
	}
	if compAuth && sshAuth {
		c := snap.Facts.Compliance
		if c != nil && len(c.SSHKexAlgorithms) > 0 {
			hasHybrid := false
			hasClassical := false
			for _, alg := range c.SSHKexAlgorithms {
				switch cgClassifySSHKEX(alg) {
				case cgSSHKEXClassical:
					hasClassical = true
				case cgSSHKEXPureMLKEM1024:
				case cgSSHKEXNISTPQ, cgSSHKEXSNTRUP:
					hasHybrid = true
				}
			}
			if hasClassical {
				add(CryptoPolicyGap{
					Dimension:    "kex",
					Severity:     "critical",
					Asset:        "ssh",
					Code:         "cnsa2_ssh_kex_classical",
					HNDLRelevant: true,
					Requirement:  "mlkem1024-sha384 SSH key exchange (CNSA 2.0)",
					Observed:     strings.Join(c.SSHKexAlgorithms, ","),
				})
			} else if hasHybrid {
				add(CryptoPolicyGap{
					Dimension:    "kex",
					Severity:     "high",
					Asset:        "ssh",
					Code:         "cnsa2_ssh_kex_hybrid_not_pure",
					HNDLRelevant: false,
					Requirement:  "mlkem1024-sha384 SSH key exchange (CNSA 2.0)",
					Observed:     strings.Join(c.SSHKexAlgorithms, ","),
				})
			}
		}
		if c != nil && len(c.WeakSSHCrypto) > 0 {
			add(CryptoPolicyGap{
				Dimension:    "protocol",
				Severity:     "critical",
				Asset:        "ssh",
				Code:         "cnsa2_protocol_ssh_weak",
				HNDLRelevant: true,
				Requirement:  "Strong SSH ciphers, MACs, and key exchange (CNSA 2.0)",
				Observed:     strings.Join(c.WeakSSHCrypto, ","),
			})
		}
	}
	if pkgAuth {
		for _, pkg := range snap.Facts.Packages {
			name := strings.ToLower(strings.TrimSpace(pkg.Name))
			if opensslLibraryNames[name] {
				meets, ok := versionAtLeast(pkg.Version, 3, 5, true)
				if ok && !meets {
					add(CryptoPolicyGap{
						Dimension:   "library",
						Severity:    "medium",
						Asset:       "openssl",
						Code:        "cnsa2_library_capability",
						Heuristic:   true,
						Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local post-quantum capability",
						Observed:    "openssl " + pkg.Version,
					})
				}
			}
			if goLibraryNames[name] || isVersionedGoPackage(name) {
				meets, ok := versionAtLeast(pkg.Version, 1, 24, false)
				if ok && !meets {
					add(CryptoPolicyGap{
						Dimension:   "library",
						Severity:    "medium",
						Asset:       "go",
						Code:        "cnsa2_library_capability",
						Heuristic:   true,
						Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local post-quantum capability",
						Observed:    "go " + pkg.Version,
					})
				}
			}
		}
	}
	gaps = cgNormalizeGaps(gaps)
	evidence := cgPolicyEvidence(snap, now)
	var compliant *bool
	switch {
	case failure:
		compliant = cgBoolPtr(false)
	case sshPresent || incomplete || evidence.Incomplete:
		compliant = nil
	case evidence.Observed:
		compliant = cgBoolPtr(true)
	}
	return gaps, compliant
}

func cgEvalNISTIR8547(snap *models.Snapshot, now time.Time) ([]CryptoPolicyGap, *bool) {
	if snap == nil {
		return nil, nil
	}
	var gaps []CryptoPolicyGap
	failure := false
	addFailure := func(gap CryptoPolicyGap) {
		cgAddGap(&gaps, gap)
		failure = true
	}
	addAdvisory := func(gap CryptoPolicyGap) {
		cgAddGap(&gaps, gap)
	}
	tlsAuth := cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew)
	compAuth := cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew)
	sshAuth := cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew)
	pkgAuth := cgStrictCollectorAuthoritative(snap, "packages", now, cgMaxFreshnessAge, cgMaxClockSkew)
	cryptoAssetsAuth := cgStrictCollectorAuthoritative(snap, "crypto_assets", now, cgMaxFreshnessAge, cgMaxClockSkew)
	sshPresent := hostHasSSH(snap)
	sshEvidence := sshPresent
	if c := snap.Facts.Compliance; c != nil && (c.SSHCryptoObserved || len(c.WeakSSHCrypto) > 0) {
		sshEvidence = true
	}
	incomplete := !tlsAuth || !compAuth || !pkgAuth
	if sshEvidence && !sshAuth {
		incomplete = true
	}
	if snap.Facts.CryptoAssets != nil && len(snap.Facts.CryptoAssets.LoadedLibs) > 0 && !cryptoAssetsAuth {
		incomplete = true
	}
	if tlsAuth {
		for _, cert := range snap.Facts.TLSCerts {
			if cert.Error != "" {
				continue
			}
			asset := cgCertAsset(cert)
			ver := normalizedTLSVersion(cert.TLSVersion)
			if !cgIsFileSourcedCert(cert) && cert.TLSVersion != "" && (ver == "TLS 1.0" || ver == "TLS 1.1" || isLegacyTLS(cert.TLSVersion)) {
				addFailure(CryptoPolicyGap{
					Dimension:   "protocol",
					Severity:    "critical",
					Asset:       asset,
					Code:        "nist_8547_disallowed_now",
					Requirement: "TLS 1.2 or newer (TLS 1.0 and 1.1 disallowed now)",
					Observed:    cert.TLSVersion,
				})
			}
			weakKey := cgCertWeakKey(cert)
			weakSig := cgIsWeakSignatureAlgo(cert.SignatureAlgo)
			if weakKey {
				addFailure(CryptoPolicyGap{
					Dimension:   "certificate",
					Severity:    "critical",
					Asset:       asset,
					Code:        "nist_8547_disallowed_now",
					Requirement: "RSA >= 2048 bits and ECDSA >= 256 bits",
					Observed:    cgCertKeyObservation(cert),
				})
			}
			if weakSig {
				addFailure(CryptoPolicyGap{
					Dimension:   "signature",
					Severity:    "critical",
					Asset:       asset,
					Code:        "nist_8547_disallowed_now",
					Requirement: "SHA-2 or stronger certificate signatures (SHA-1 and MD5 disallowed now)",
					Observed:    cert.SignatureAlgo,
				})
			}
			leafClass := classifySignatureAlgo(cert.PublicKeyAlgo)
			sigClass := classifySignatureAlgo(cert.SignatureAlgo)
			if cert.PublicKeyAlgo == "" || leafClass == algoUnknown {
				incomplete = true
			}
			if cert.SignatureAlgo == "" || sigClass == algoUnknown {
				incomplete = true
			}
			if !weakKey && !weakSig {
				var classical []string
				if leafClass == algoClassical {
					classical = append(classical, "public_key="+cert.PublicKeyAlgo)
				}
				if sigClass == algoClassical {
					classical = append(classical, "signature="+cert.SignatureAlgo)
				}
				if len(classical) > 0 {
					addFailure(CryptoPolicyGap{
						Dimension:    "signature",
						Severity:     "medium",
						Asset:        asset,
						Code:         "nist_8547_signature_deprecated_2030",
						HNDLRelevant: false,
						Requirement:  "ML-DSA or SLH-DSA signatures (classical signatures deprecated after 2030)",
						Observed:     strings.Join(classical, ","),
					})
				}
			}
			if cgCertNotYetValid(cert, now) {
				addFailure(CryptoPolicyGap{
					Dimension:   "certificate",
					Severity:    "critical",
					Asset:       asset,
					Code:        "nist_8547_certificate_not_yet_valid",
					Requirement: "Certificate validity period includes the evaluation time (NIST IR 8547)",
					Observed:    fmt.Sprintf("not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339)),
				})
			}
			if cgCertExpired(cert, now) {
				observed := "certificate marked expired"
				if !cert.NotAfter.IsZero() {
					observed = fmt.Sprintf("expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
				}
				addFailure(CryptoPolicyGap{
					Dimension:   "certificate",
					Severity:    "critical",
					Asset:       asset,
					Code:        "nist_8547_cert_expired",
					Requirement: "Unexpired certificate (NIST IR 8547)",
					Observed:    observed,
				})
			}
			if cgIsFileSourcedCert(cert) {
				continue
			}
			if !isLiveTLSEndpoint(cert) && strings.TrimSpace(cert.KeyExchange) == "" {
				continue
			}
			if strings.TrimSpace(cert.KeyExchange) != "" {
				switch cgClassifyTLSKEX(cert.KeyExchange) {
				case cgKEXPureMLKEM1024:
				case cgKEXNISTPQ:
					if cgNormalizeTLSKEX(cert.KeyExchange) == "MLKEM512" {
						addAdvisory(CryptoPolicyGap{
							Dimension:   "kex",
							Severity:    "low",
							Asset:       asset,
							Code:        "nist_8547_kex_mlkem512_advisory",
							Requirement: "ML-KEM-768 is the recommended default parameter set",
							Observed:    cert.KeyExchange,
						})
					}
				case cgKEXClassical:
					addFailure(CryptoPolicyGap{
						Dimension:    "kex",
						Severity:     "high",
						Asset:        asset,
						Code:         "nist_8547_kex_deprecated_2030",
						HNDLRelevant: true,
						Requirement:  "ML-KEM-512, ML-KEM-768, or ML-KEM-1024 key exchange (classical deprecated after 2030)",
						Observed:     cert.KeyExchange,
					})
				}
			} else if isLiveTLSEndpoint(cert) && ver != "" {
				switch ver {
				case "TLS 1.0", "TLS 1.1", "TLS 1.2":
					addFailure(CryptoPolicyGap{
						Dimension:    "kex",
						Severity:     "high",
						Asset:        asset,
						Code:         "nist_8547_kex_deprecated_2030",
						HNDLRelevant: true,
						Requirement:  "ML-KEM-512, ML-KEM-768, or ML-KEM-1024 key exchange (classical deprecated after 2030)",
						Observed:     "classical key exchange with " + ver,
					})
				}
			}
		}
	}
	if compAuth && sshAuth {
		c := snap.Facts.Compliance
		if c != nil && len(c.SSHKexAlgorithms) > 0 {
			hasClassical := false
			var nonNIST []string
			for _, alg := range c.SSHKexAlgorithms {
				switch cgClassifySSHKEX(alg) {
				case cgSSHKEXClassical:
					hasClassical = true
				case cgSSHKEXSNTRUP:
					nonNIST = append(nonNIST, alg)
				}
			}
			if hasClassical {
				addFailure(CryptoPolicyGap{
					Dimension:    "kex",
					Severity:     "high",
					Asset:        "ssh",
					Code:         "nist_8547_kex_deprecated_2030",
					HNDLRelevant: true,
					Requirement:  "ML-KEM key exchange (classical SSH key exchange deprecated after 2030)",
					Observed:     strings.Join(c.SSHKexAlgorithms, ","),
				})
			}
			if len(nonNIST) > 0 {
				addFailure(CryptoPolicyGap{
					Dimension:    "kex",
					Severity:     "medium",
					Asset:        "ssh",
					Code:         "nist_8547_ssh_kex_non_nist_pq",
					HNDLRelevant: false,
					Requirement:  "NIST-approved ML-KEM SSH key exchange",
					Observed:     strings.Join(nonNIST, ","),
				})
			}
		}
	}
	if pkgAuth {
		for _, pkg := range snap.Facts.Packages {
			name := strings.ToLower(strings.TrimSpace(pkg.Name))
			if opensslLibraryNames[name] {
				meets, ok := versionAtLeast(pkg.Version, 3, 5, true)
				if ok && !meets {
					addFailure(CryptoPolicyGap{
						Dimension:   "library",
						Severity:    "medium",
						Asset:       "openssl",
						Code:        "nist_8547_library_capability",
						Heuristic:   true,
						Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local post-quantum capability",
						Observed:    "openssl " + pkg.Version,
					})
				}
			}
			if goLibraryNames[name] || isVersionedGoPackage(name) {
				meets, ok := versionAtLeast(pkg.Version, 1, 24, false)
				if ok && !meets {
					addFailure(CryptoPolicyGap{
						Dimension:   "library",
						Severity:    "medium",
						Asset:       "go",
						Code:        "nist_8547_library_capability",
						Heuristic:   true,
						Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local post-quantum capability",
						Observed:    "go " + pkg.Version,
					})
				}
			}
		}
	}
	gaps = cgNormalizeGaps(gaps)
	evidence := cgPolicyEvidence(snap, now)
	var compliant *bool
	switch {
	case failure:
		compliant = cgBoolPtr(false)
	case incomplete || evidence.Incomplete:
		compliant = nil
	case evidence.Observed:
		compliant = cgBoolPtr(true)
	}
	return gaps, compliant
}

func cgEvalEUDORA(snap *models.Snapshot, now time.Time) ([]CryptoPolicyGap, *bool) {
	var gaps []CryptoPolicyGap
	failure := false
	addFailure := func(gap CryptoPolicyGap) {
		cgAddGap(&gaps, gap)
		failure = true
	}
	addAdvisory := func(gap CryptoPolicyGap) {
		cgAddGap(&gaps, gap)
	}
	tlsAuth := cgStrictCollectorAuthoritative(snap, "tls", now, cgMaxFreshnessAge, cgMaxClockSkew)
	compAuth := cgStrictCollectorAuthoritative(snap, "compliance", now, cgMaxFreshnessAge, cgMaxClockSkew)
	sshAuth := cgStrictCollectorAuthoritative(snap, "ssh", now, cgMaxFreshnessAge, cgMaxClockSkew)
	pkgAuth := cgStrictCollectorAuthoritative(snap, "packages", now, cgMaxFreshnessAge, cgMaxClockSkew)
	cryptoAssetsAuth := cgStrictCollectorAuthoritative(snap, "crypto_assets", now, cgMaxFreshnessAge, cgMaxClockSkew)
	for _, collector := range []string{"tls", "ssh", "compliance", "packages"} {
		if !cgStrictCollectorAuthoritative(snap, collector, now, cgMaxFreshnessAge, cgMaxClockSkew) {
			addFailure(CryptoPolicyGap{
				Dimension:   "inventory",
				Severity:    "medium",
				Asset:       collector,
				Code:        "dora_art8_inventory_gap",
				Requirement: "Strict authoritative inventory evidence for tls, ssh, compliance, and packages (DORA Article 8)",
				Observed:    "missing authoritative " + collector + " collector report",
			})
		}
	}
	if snap != nil && snap.Facts.CryptoAssets != nil && len(snap.Facts.CryptoAssets.LoadedLibs) > 0 && !cryptoAssetsAuth {
		addFailure(CryptoPolicyGap{
			Dimension:   "inventory",
			Severity:    "medium",
			Asset:       "crypto_assets",
			Code:        "dora_art8_inventory_gap",
			Requirement: "Strict authoritative inventory evidence for tls, ssh, compliance, and packages (DORA Article 8)",
			Observed:    "missing authoritative crypto_assets collector report",
		})
	}
	if snap != nil {
		if tlsAuth {
			for _, cert := range snap.Facts.TLSCerts {
				if cert.Error != "" {
					continue
				}
				asset := cgCertAsset(cert)
				ver := normalizedTLSVersion(cert.TLSVersion)
				if !cgIsFileSourcedCert(cert) && cert.TLSVersion != "" && (ver == "TLS 1.0" || ver == "TLS 1.1" || isLegacyTLS(cert.TLSVersion)) {
					addFailure(CryptoPolicyGap{
						Dimension:    "protocol",
						Severity:     "critical",
						Asset:        asset,
						Code:         "dora_art9_legacy_tls",
						HNDLRelevant: true,
						Requirement:  "TLS 1.2 or newer with AEAD cipher suites (DORA Article 9)",
						Observed:     cert.TLSVersion,
					})
				} else if !cgIsFileSourcedCert(cert) && ver == "TLS 1.2" && cgClassifyCipherSuite(cert.CipherSuite) == cgCipherRecognizedWeak {
					addFailure(CryptoPolicyGap{
						Dimension:    "protocol",
						Severity:     "high",
						Asset:        asset,
						Code:         "dora_art9_tls12_non_aead",
						HNDLRelevant: true,
						Requirement:  "AEAD cipher suites with TLS 1.2 (DORA Article 9)",
						Observed:     cert.CipherSuite,
					})
				}
				if isWeakKey(cert) {
					addFailure(CryptoPolicyGap{
						Dimension:   "certificate",
						Severity:    "critical",
						Asset:       asset,
						Code:        "dora_art9_weak_certificate",
						Requirement: "RSA >= 2048 bits, ECDSA >= 256 bits, and SHA-2 or stronger signatures (DORA Article 9)",
						Observed:    analyzer.WeakKeyReason(cert),
					})
				}
				days, expired := cgCertDays(cert, now)
				notYetValid := cgCertNotYetValid(cert, now)
				switch {
				case expired:
					observed := "certificate marked expired"
					if !cert.NotAfter.IsZero() {
						observed = fmt.Sprintf("expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
					}
					addFailure(CryptoPolicyGap{
						Dimension:   "certificate",
						Severity:    "critical",
						Asset:       asset,
						Code:        "dora_art9_expired_certificate",
						Requirement: "Unexpired certificate (DORA Article 9)",
						Observed:    observed,
					})
				case notYetValid:
					addFailure(CryptoPolicyGap{
						Dimension:   "certificate",
						Severity:    "critical",
						Asset:       asset,
						Code:        "dora_art9_not_yet_valid_certificate",
						Requirement: "Certificate validity period includes the evaluation time (DORA Article 9)",
						Observed:    fmt.Sprintf("not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339)),
					})
				case (!cert.NotAfter.IsZero() && days <= 30) || (cert.NotAfter.IsZero() && cert.DaysRemaining > 0 && cert.DaysRemaining <= 30):
					addAdvisory(CryptoPolicyGap{
						Dimension:   "certificate",
						Severity:    "high",
						Asset:       asset,
						Code:        "dora_art9_expiring_certificate",
						Heuristic:   true,
						Requirement: "Certificate renewed before the 30-day expiry window (DORA Article 9)",
						Observed:    fmt.Sprintf("%d days remaining", days),
					})
				}
				if cgIsNegotiatedTLSEndpoint(cert) {
					if cert.SelfSigned || cert.TrustError != "" || (cert.TrustVerified != nil && !*cert.TrustVerified) {
						observed := "self-signed certificate"
						if !cert.SelfSigned {
							observed = "untrusted certificate"
							if cert.TrustError != "" {
								observed = cert.TrustError
							}
						}
						addFailure(CryptoPolicyGap{
							Dimension:   "certificate",
							Severity:    "medium",
							Asset:       asset,
							Code:        "dora_art9_untrusted_certificate",
							Requirement: "Live TLS certificate trusted by a public CA (DORA Article 9)",
							Observed:    observed,
						})
					}
				}
			}
		}
		if compAuth && sshAuth {
			c := snap.Facts.Compliance
			if c != nil && len(c.WeakSSHCrypto) > 0 {
				addFailure(CryptoPolicyGap{
					Dimension:    "protocol",
					Severity:     "critical",
					Asset:        "ssh",
					Code:         "dora_art9_weak_ssh_crypto",
					HNDLRelevant: true,
					Requirement:  "Strong SSH ciphers, MACs, and key exchange (DORA Article 9)",
					Observed:     strings.Join(c.WeakSSHCrypto, ","),
				})
			}
		}
		if tlsAuth {
			liveObserved := false
			pqcObserved := false
			firstLiveAsset := ""
			for _, cert := range snap.Facts.TLSCerts {
				if cert.Error != "" || !cgIsNegotiatedTLSEndpoint(cert) {
					continue
				}
				if strings.TrimSpace(cert.KeyExchange) == "" && normalizedTLSVersion(cert.TLSVersion) == "" {
					continue
				}
				class := cgClassifyCertTLSKEX(cert)
				if class != cgKEXPureMLKEM1024 && class != cgKEXNISTPQ && class != cgKEXClassical {
					continue
				}
				liveObserved = true
				if firstLiveAsset == "" {
					firstLiveAsset = cgCertAsset(cert)
				}
				if class == cgKEXPureMLKEM1024 || class == cgKEXNISTPQ {
					pqcObserved = true
				}
			}
			if liveObserved && !pqcObserved {
				addAdvisory(CryptoPolicyGap{
					Dimension:   "kex",
					Severity:    "medium",
					Asset:       firstLiveAsset,
					Code:        "dora_art9_pqc_kex_missing",
					Heuristic:   true,
					Requirement: "Post-quantum key exchange capability (local crypto-agility heuristic, not a statutory DORA algorithm mandate)",
					Observed:    "no post-quantum TLS key exchange negotiated",
				})
			}
		}
		if pkgAuth {
			for _, pkg := range snap.Facts.Packages {
				name := strings.ToLower(strings.TrimSpace(pkg.Name))
				if opensslLibraryNames[name] {
					meets, ok := versionAtLeast(pkg.Version, 3, 5, true)
					if ok && !meets {
						addAdvisory(CryptoPolicyGap{
							Dimension:   "library",
							Severity:    "medium",
							Asset:       "openssl",
							Code:        "dora_art9_library_capability",
							Heuristic:   true,
							Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local crypto-agility capability (heuristic)",
							Observed:    "openssl " + pkg.Version,
						})
					}
				}
				if goLibraryNames[name] || isVersionedGoPackage(name) {
					meets, ok := versionAtLeast(pkg.Version, 1, 24, false)
					if ok && !meets {
						addAdvisory(CryptoPolicyGap{
							Dimension:   "library",
							Severity:    "medium",
							Asset:       "go",
							Code:        "dora_art9_library_capability",
							Heuristic:   true,
							Requirement: "OpenSSL >= 3.5 or Go >= 1.24 local crypto-agility capability (heuristic)",
							Observed:    "go " + pkg.Version,
						})
					}
				}
			}
		}
	}
	gaps = cgNormalizeGaps(gaps)
	var compliant *bool
	if failure {
		compliant = cgBoolPtr(false)
	}
	return gaps, compliant
}

func cgNormalizeGaps(gaps []CryptoPolicyGap) []CryptoPolicyGap {
	if len(gaps) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]CryptoPolicyGap, 0, len(gaps))
	for _, gap := range gaps {
		key := strings.Join([]string{gap.Dimension, gap.Severity, gap.Asset, gap.Code, gap.Requirement, gap.Observed, strconv.FormatBool(gap.Heuristic), strconv.FormatBool(gap.HNDLRelevant)}, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, gap)
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, right := out[i], out[j]
		if cgDimensionRank(left.Dimension) != cgDimensionRank(right.Dimension) {
			return cgDimensionRank(left.Dimension) < cgDimensionRank(right.Dimension)
		}
		if cgSeverityRank(left.Severity) != cgSeverityRank(right.Severity) {
			return cgSeverityRank(left.Severity) > cgSeverityRank(right.Severity)
		}
		if left.Code != right.Code {
			return left.Code < right.Code
		}
		if left.Asset != right.Asset {
			return left.Asset < right.Asset
		}
		return left.Observed < right.Observed
	})
	return out
}

func cgDimensionRank(dim string) int {
	switch dim {
	case "inventory":
		return 1
	case "kex":
		return 2
	case "protocol":
		return 3
	case "certificate":
		return 4
	case "signature":
		return 5
	case "library":
		return 6
	default:
		return 7
	}
}

func cgSeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func cgExposureState(host models.Host, snap *models.Snapshot, now time.Time) string {
	if !cgStrictCollectorAuthoritative(snap, "ports", now, cgMaxFreshnessAge, cgMaxClockSkew) ||
		!cgStrictCollectorAuthoritative(snap, "firewall", now, cgMaxFreshnessAge, cgMaxClockSkew) {
		return ExposureUnknown
	}
	entries := analyzer.ComputeAttackSurface(host, *snap, nil)
	hasWildcardExposed := false
	hasPublicHostIP := false
	for _, ip := range host.IPs {
		if netutil.IsPublicIP(ip) {
			hasPublicHostIP = true
			break
		}
	}
	if !hasPublicHostIP {
		for _, ip := range snap.Facts.Host.IPs {
			if netutil.IsPublicIP(ip) {
				hasPublicHostIP = true
				break
			}
		}
	}
	for _, entry := range entries {
		if entry.FirewallStatus != analyzer.FirewallStatusExposed {
			continue
		}
		bind := strings.TrimSpace(entry.BindAddress)
		if netutil.IsPublicIP(bind) {
			return ExposureConfirmedPublic
		}
		if cgIsWildcardBind(bind) {
			hasWildcardExposed = true
			if hasPublicHostIP {
				return ExposureConfirmedPublic
			}
		}
	}
	if hasWildcardExposed {
		return ExposureInferredPublic
	}
	return ExposureInternal
}

func cgIsWildcardBind(bind string) bool {
	switch strings.TrimSpace(bind) {
	case "0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0":
		return true
	default:
		return false
	}
}

func cgDataSensitivity(tags map[string]string) string {
	value := strings.ToLower(strings.TrimSpace(tags["data"]))
	switch value {
	case "classified", "secret", "top_secret":
		return "classified"
	case "pii", "pci", "phi", "financial", "regulated":
		return "regulated"
	default:
		return ""
	}
}

func cgUrgencyTier(tags map[string]string) bool {
	tier := strings.ToLower(strings.TrimSpace(tags["tier"]))
	if tier == "critical" || tier == "prod" {
		return true
	}
	env := strings.ToLower(strings.TrimSpace(tags["env"]))
	return env == "prod" || env == "production"
}

func cgGapPoints(dimension, severity string) int {
	table := map[string]map[string]int{
		"kex":         {"critical": 20, "high": 12, "medium": 6, "low": 3},
		"protocol":    {"critical": 20, "high": 12, "medium": 6, "low": 3},
		"certificate": {"critical": 18, "high": 8, "medium": 4, "low": 2},
		"signature":   {"critical": 18, "high": 10, "medium": 6, "low": 2},
		"library":     {"critical": 12, "high": 10, "medium": 8, "low": 4},
		"inventory":   {"critical": 12, "high": 8, "medium": 6, "low": 3},
	}
	return table[dimension][severity]
}

func cgScoreAndRemediate(item *HostMigrationPlanItem, tags map[string]string) {
	if len(item.Gaps) == 0 {
		item.UrgencyScore = 0
		if item.PolicyCompliant != nil && *item.PolicyCompliant {
			item.Urgency = "compliant"
		} else {
			item.Urgency = "unknown"
		}
		return
	}
	score := 0
	hasHNDL := false
	for _, gap := range item.Gaps {
		if cgGapHNDLRelevant(gap) {
			hasHNDL = true
			break
		}
	}
	if hasHNDL {
		switch item.ExposureState {
		case ExposureConfirmedPublic:
			score += 25
			item.HNDLFactors = append(item.HNDLFactors, "exposure:confirmed_public")
		case ExposureInferredPublic:
			score += 15
			item.HNDLFactors = append(item.HNDLFactors, "exposure:inferred_public")
		case ExposureUnknown:
			score += 5
			item.HNDLFactors = append(item.HNDLFactors, "exposure:unknown")
		}
		switch item.DataSensitivity {
		case "classified":
			score += 30
			item.HNDLFactors = append(item.HNDLFactors, "data:classified")
		case "regulated":
			score += 20
			item.HNDLFactors = append(item.HNDLFactors, "data:regulated")
		}
		if cgUrgencyTier(tags) {
			score += 15
			item.HNDLFactors = append(item.HNDLFactors, "tier:prod_critical")
		}
	}
	bestSeverity := map[string]string{}
	for _, gap := range item.Gaps {
		current, exists := bestSeverity[gap.Dimension]
		if !exists || cgSeverityRank(gap.Severity) > cgSeverityRank(current) {
			bestSeverity[gap.Dimension] = gap.Severity
		}
	}
	for dim, severity := range bestSeverity {
		score += cgGapPoints(dim, severity)
	}
	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	item.UrgencyScore = score
	switch {
	case score >= 75:
		item.Urgency = "critical"
	case score >= 50:
		item.Urgency = "high"
	case score >= 25:
		item.Urgency = "medium"
	case score > 0:
		item.Urgency = "low"
	default:
		if item.PolicyCompliant != nil && *item.PolicyCompliant {
			item.Urgency = "compliant"
		} else {
			item.Urgency = "unknown"
		}
	}
	seen := map[string]struct{}{}
	for _, gap := range item.Gaps {
		step := cgRemediationStep(gap)
		if step == "" {
			continue
		}
		if _, ok := seen[step]; ok {
			continue
		}
		seen[step] = struct{}{}
		item.RemediationSteps = append(item.RemediationSteps, step)
	}
}

func cgRemediationStep(gap CryptoPolicyGap) string {
	switch gap.Dimension {
	case "kex":
		switch gap.Code {
		case "cnsa2_ssh_kex_classical":
			return "Restrict SSH key exchange to mlkem1024-sha384."
		case "cnsa2_ssh_kex_hybrid_not_pure", "cnsa2_tls_kex_hybrid_not_pure":
			return "Configure pure ML-KEM-1024 key exchange instead of hybrid post-quantum groups."
		case "dora_art9_pqc_kex_missing":
			return "Enable post-quantum key exchange (ML-KEM-768 or ML-KEM-1024) on internet-facing TLS endpoints."
		default:
			return "Enable post-quantum key exchange (ML-KEM-1024 for CNSA 2.0 or ML-KEM-768 default for NIST IR 8547)."
		}
	case "protocol":
		switch gap.Code {
		case "cnsa2_protocol_cipher_not_cnsa":
			return "Configure TLS 1.3 with the TLS_AES_256_GCM_SHA384 cipher suite."
		case "cnsa2_protocol_ssh_weak", "dora_art9_weak_ssh_crypto":
			return "Disable weak SSH ciphers, MACs, and key exchange algorithms."
		case "dora_art9_tls12_non_aead":
			return "Replace non-AEAD TLS 1.2 cipher suites with AEAD suites."
		default:
			return "Disable legacy TLS versions and require TLS 1.2 or TLS 1.3 with strong cipher suites."
		}
	case "certificate":
		switch gap.Code {
		case "cnsa2_cert_expired", "nist_8547_cert_expired", "dora_art9_expired_certificate":
			return "Replace the expired TLS certificate immediately."
		case "cnsa2_certificate_not_yet_valid", "nist_8547_certificate_not_yet_valid", "dora_art9_not_yet_valid_certificate":
			return "Replace or correct the TLS certificate whose NotBefore timestamp is in the future."
		case "dora_art9_expiring_certificate":
			return "Renew the TLS certificate before it expires within 30 days."
		case "dora_art9_untrusted_certificate":
			return "Install a certificate trusted by a public CA instead of a self-signed or untrusted certificate."
		default:
			return "Replace weak certificate keys with RSA >= 2048 bit or ECDSA >= 256 bit keys and SHA-2 signatures."
		}
	case "signature":
		if gap.Code == "cnsa2_signature_not_mldsa87" {
			return "Migrate certificate public keys and signatures to ML-DSA-87."
		}
		if gap.Code == "nist_8547_disallowed_now" {
			return "Replace SHA-1 or MD5 certificate signatures with SHA-2 or post-quantum signatures."
		}
		return "Plan migration from classical certificate signatures to ML-DSA or SLH-DSA."
	case "library":
		if gap.Code == "dora_art9_library_capability" {
			return "Upgrade OpenSSL to >= 3.5 or Go to >= 1.24 to support post-quantum crypto agility."
		}
		return "Upgrade OpenSSL to >= 3.5 or Go to >= 1.24 for post-quantum capability."
	case "inventory":
		return "Ensure tls, ssh, and packages collectors complete with authoritative, untruncated reports."
	default:
		return "Remediate the reported cryptographic policy gap."
	}
}

// BuildCryptoMigrationPlan builds a deterministic HNDL migration plan for a policy.
func BuildCryptoMigrationPlan(policyID string, hosts []models.Host, snapshots map[string]*models.Snapshot, now time.Time) (CryptoMigrationPlan, error) {
	policyID = strings.TrimSpace(policyID)
	if policyID == "" {
		policyID = CryptoPolicyCNSA20
	}
	if !ValidCryptoPolicyID(policyID) {
		return CryptoMigrationPlan{}, fmt.Errorf("unknown crypto policy %q", policyID)
	}
	info := cgPolicyInfo(policyID)
	plan := CryptoMigrationPlan{
		Policy:      info,
		GeneratedAt: now,
		TotalHosts:  len(hosts),
		Hosts:       []HostMigrationPlanItem{},
	}
	included := selectSortedCryptoHosts(hosts, "")
	items := make([]HostMigrationPlanItem, 0, len(included))
	for _, host := range included {
		snap := snapshots[host.ID]
		var gaps []CryptoPolicyGap
		var compliant *bool
		switch policyID {
		case CryptoPolicyCNSA20:
			gaps, compliant = cgEvalCNSA20(snap, now)
		case CryptoPolicyNISTIR8547:
			gaps, compliant = cgEvalNISTIR8547(snap, now)
		case CryptoPolicyEUDORA:
			gaps, compliant = cgEvalEUDORA(snap, now)
		}
		exposure := cgExposureState(host, snap, now)
		sensitivity := cgDataSensitivity(host.Tags)
		item := HostMigrationPlanItem{
			HostID:          host.ID,
			Hostname:        host.Hostname,
			Tags:            cgCloneTags(host.Tags),
			ExposureState:   exposure,
			DataSensitivity: sensitivity,
			PolicyCompliant: compliant,
			Gaps:            gaps,
		}
		cgScoreAndRemediate(&item, host.Tags)
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].UrgencyScore != items[j].UrgencyScore {
			return items[i].UrgencyScore > items[j].UrgencyScore
		}
		left, right := strings.ToLower(items[i].Hostname), strings.ToLower(items[j].Hostname)
		if left != right {
			return left < right
		}
		return items[i].HostID < items[j].HostID
	})
	for i := range items {
		items[i].Rank = i + 1
		switch {
		case items[i].PolicyCompliant == nil:
			plan.UnknownHosts++
		case *items[i].PolicyCompliant:
			plan.CompliantHosts++
		default:
			plan.NonCompliant++
		}
		switch items[i].Urgency {
		case "critical":
			plan.CriticalCount++
		case "high":
			plan.HighCount++
		case "medium":
			plan.MediumCount++
		case "low":
			plan.LowCount++
		}
	}
	plan.Hosts = items
	return plan, nil
}
