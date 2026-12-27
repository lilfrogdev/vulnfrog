package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const CBOMMediaType = "application/vnd.cyclonedx+json"

var (
	cbomSerialRe        = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cbomPrivateKeyPEMRe = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY[^-]*-----.*?(?:-----END [^-]*-----|$)`)
)

const cbomTextMaxRunes = 512

func scrubCBOMText(value string) string {
	scrubbed := collectors.ScrubSecrets(value)
	if strings.Contains(scrubbed, "PRIVATE KEY") {
		scrubbed = cbomPrivateKeyPEMRe.ReplaceAllString(scrubbed, collectors.RedactedValue)
		scrubbed = strings.ReplaceAll(scrubbed, "PRIVATE KEY", collectors.RedactedValue)
	}
	return boundedText(scrubbed, cbomTextMaxRunes)
}

type CBOMOptions struct {
	HostFilter   string
	Timestamp    time.Time
	ToolVersion  string
	SerialNumber string
}

type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CBOMAlgorithmProperties struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
}

type CBOMCertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type CBOMCipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type CBOMProtocolProperties struct {
	Type           string            `json:"type"`
	Version        string            `json:"version,omitempty"`
	CipherSuites   []CBOMCipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string          `json:"cryptoRefArray,omitempty"`
}

type CBOMRelatedCryptoMaterialProperties struct {
	Type         string `json:"type"`
	Size         int    `json:"size,omitempty"`
	AlgorithmRef string `json:"algorithmRef"`
}

type CBOMCryptoProperties struct {
	AssetType                       string                               `json:"assetType"`
	AlgorithmProperties             *CBOMAlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CBOMCertificateProperties           `json:"certificateProperties,omitempty"`
	ProtocolProperties              *CBOMProtocolProperties              `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProperties *CBOMRelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
}

type CBOMComponent struct {
	Type             string                `json:"type"`
	BOMRef           string                `json:"bom-ref"`
	Name             string                `json:"name"`
	Version          string                `json:"version,omitempty"`
	Properties       []CBOMProperty        `json:"properties,omitempty"`
	CryptoProperties *CBOMCryptoProperties `json:"cryptoProperties,omitempty"`
}

type CBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type CBOMToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CBOMTools struct {
	Components []CBOMToolComponent `json:"components"`
}

type CBOMMetadata struct {
	Timestamp  string         `json:"timestamp"`
	Tools      CBOMTools      `json:"tools"`
	Properties []CBOMProperty `json:"properties,omitempty"`
}

type CBOMDocument struct {
	BOMFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	SerialNumber string           `json:"serialNumber"`
	Version      int              `json:"version"`
	Metadata     CBOMMetadata     `json:"metadata"`
	Components   []CBOMComponent  `json:"components"`
	Dependencies []CBOMDependency `json:"dependencies"`
}

type cbomProps map[string]string

func (p cbomProps) add(name, value string) {
	if name == "" {
		return
	}
	value = scrubCBOMText(value)
	if value == "" {
		return
	}
	p[name] = value
}

func (p cbomProps) merge(other cbomProps) {
	for k, v := range other {
		p.add(k, v)
	}
}

func (p cbomProps) slice() []CBOMProperty {
	if len(p) == 0 {
		return nil
	}
	names := make([]string, 0, len(p))
	for name := range p {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]CBOMProperty, 0, len(names))
	for _, name := range names {
		out = append(out, CBOMProperty{Name: name, Value: p[name]})
	}
	return out
}

type cbomBuilder struct {
	components map[string]*CBOMComponent
	deps       map[string]map[string]struct{}
}

func newCBOMBuilder() *cbomBuilder {
	return &cbomBuilder{
		components: make(map[string]*CBOMComponent),
		deps:       make(map[string]map[string]struct{}),
	}
}

func (b *cbomBuilder) addComponent(comp CBOMComponent) string {
	if _, ok := b.components[comp.BOMRef]; ok {
		return comp.BOMRef
	}
	cp := comp
	b.components[cp.BOMRef] = &cp
	return cp.BOMRef
}

func (b *cbomBuilder) addDependency(ref string, dependsOn ...string) {
	if _, ok := b.components[ref]; !ok {
		return
	}
	set := b.deps[ref]
	if set == nil {
		set = make(map[string]struct{})
		b.deps[ref] = set
	}
	for _, dep := range dependsOn {
		if dep == "" || dep == ref {
			continue
		}
		if _, ok := b.components[dep]; !ok {
			continue
		}
		set[dep] = struct{}{}
	}
}

func cbomStableRef(prefix string, parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return prefix + hex.EncodeToString(h.Sum(nil))[:20]
}

func boolState(v *bool) string {
	if v == nil {
		return "unknown"
	}
	return strconv.FormatBool(*v)
}

func boundedText(value string, maxRunes int) string {
	trimmed := strings.TrimSpace(value)
	if maxRunes <= 0 || len([]rune(trimmed)) <= maxRunes {
		return trimmed
	}
	runes := []rune(trimmed)
	return string(runes[:maxRunes])
}

func valueOrUnknown(value string) string {
	if v := strings.TrimSpace(value); v != "" {
		return v
	}
	return "unknown"
}

func cbomHostProps(host models.Host, summary models.HostCryptoSummary, snap *models.Snapshot, failedProbes int) cbomProps {
	props := cbomProps{}
	props.add("vulnfrog:host_id", host.ID)
	props.add("vulnfrog:hostname", host.Hostname)
	props.add("vulnfrog:kex_ready", boolState(summary.KEXReady))
	if v := strings.TrimSpace(summary.KEXBasis); v != "" {
		props.add("vulnfrog:kex_basis", v)
	}
	props.add("vulnfrog:signature_ready", boolState(summary.SignatureReady))
	if v := strings.TrimSpace(summary.SignatureBasis); v != "" {
		props.add("vulnfrog:signature_basis", v)
	}
	props.add("vulnfrog:library_ready", boolState(summary.LibraryReady))
	if v := strings.TrimSpace(summary.LibraryBasis); v != "" {
		props.add("vulnfrog:library_basis", v)
	}
	if snap != nil && snap.Facts.Compliance != nil {
		c := snap.Facts.Compliance
		props.add("vulnfrog:fips_enabled", strconv.FormatBool(c.FIPSEnabled))
		if v := strings.TrimSpace(c.CryptoPolicy); v != "" {
			props.add("vulnfrog:crypto_policy", v)
		}
		props.add("vulnfrog:ssh_pqc_kex", strconv.FormatBool(c.SSHPQCKex))
	}
	if failedProbes > 0 {
		props.add("vulnfrog:failed_probe_count", strconv.Itoa(failedProbes))
		props.add("vulnfrog:coverage_note", fmt.Sprintf("%d failed TLS probe(s); no certificate or protocol asset emitted", failedProbes))
	}
	return props
}

var (
	cbomOIDRe              = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)+$`)
	cbomMLKEMNameRe        = regexp.MustCompile(`^(?:x25519)?(?:mlkem|ml-kem|kyber)(1024|768|512)(?:x25519)?(?:-sha(?:256|384|512))?$`)
	cbomSNTrupNameRe       = regexp.MustCompile(`^sntrup(761|857)(?:x25519)?(?:-sha(?:256|384|512))?$`)
	cbomCurveNameRe        = regexp.MustCompile(`^curve(?:25519|448)-sha(?:256|384|512)$`)
	cbomX25519NameRe       = regexp.MustCompile(`^x(?:25519|448)(?:-sha(?:256|384|512))?$`)
	cbomECDHNameRe         = regexp.MustCompile(`^ecdh-sha2-(?:nistp256|nistp384|nistp521|curve25519)$`)
	cbomDHGroupRe          = regexp.MustCompile(`^(?:diffie-hellman-)?group(?:14|16|18)(?:-sha(?:1|224|256|384|512))?$`)
	cbomDHExchangeRe       = regexp.MustCompile(`^diffie-hellman-group-exchange-sha(?:1|224|256|384|512)$`)
	cbomSigWithRSANameRe   = regexp.MustCompile(`^(?:sha(?:1|224|256|384|512)|md5)(?:with)?rsa(?:encryption)?$`)
	cbomECDSASigNameRe     = regexp.MustCompile(`^ecdsa(?:withsha(?:1|224|256|384|512))?$`)
	cbomSignatureTokenMask = regexp.MustCompile(`^(?:sha(?:1|224|256|384|512)|sha3(?:224|256|384|512)|md5|rsa|rsassa|ecdsa|ed25519|ed448|dsa|pss|pkcs1|v15|mgf1|with|encryption|signature|and|x509|pkcs)$`)
)

var cbomKEMOIDParams = map[string]string{
	"2.16.840.1.101.3.4.4.1": "512",
	"2.16.840.1.101.3.4.4.2": "768",
	"2.16.840.1.101.3.4.4.3": "1024",
}

var cbomSignatureOIDParams = map[string]string{
	"2.16.840.1.101.3.4.3.17": "44",
	"2.16.840.1.101.3.4.3.18": "65",
	"2.16.840.1.101.3.4.3.19": "87",
	"1.2.840.113549.1.1.1":    "",
	"1.2.840.113549.1.1.5":    "",
	"1.2.840.113549.1.1.10":   "",
	"1.2.840.113549.1.1.11":   "",
	"1.2.840.113549.1.1.12":   "",
	"1.2.840.113549.1.1.13":   "",
	"1.2.840.10045.4.1":       "",
	"1.2.840.10045.4.3.1":     "",
	"1.2.840.10045.4.3.2":     "",
	"1.2.840.10045.4.3.3":     "",
	"1.2.840.10045.4.3.4":     "",
	"1.2.840.10040.4.1":       "",
	"1.2.840.10040.4.3":       "",
	"1.3.101.112":             "",
	"1.3.101.113":             "",
}

func normalizeAlgorithmName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func stripSSHAlgorithmSuffix(lower string) string {
	for _, suffix := range []string{"@openssh.com", "@libssh.org"} {
		lower = strings.TrimSuffix(lower, suffix)
	}
	return lower
}

func classifyKeyExchange(name string) (string, string) {
	lower := normalizeAlgorithmName(name)
	if lower == "" {
		return "unknown", ""
	}
	if cbomOIDRe.MatchString(lower) {
		if p, ok := cbomKEMOIDParams[lower]; ok {
			return "kem", p
		}
		return "unknown", ""
	}
	switch lower {
	case "mlkem", "ml-kem", "kyber":
		return "kem", ""
	case "mlkem512", "ml-kem-512", "kyber512":
		return "kem", "512"
	case "mlkem768", "ml-kem-768", "kyber768", "x25519mlkem768", "secp256r1mlkem768":
		return "kem", "768"
	case "mlkem1024", "ml-kem-1024", "kyber1024", "secp384r1mlkem1024":
		return "kem", "1024"
	case "ecdh", "ecdhe", "dhe", "dh", "x25519", "x448", "curve25519", "curve448",
		"diffie-hellman", "group14", "group16", "group18":
		return "key-agree", ""
	}
	base := stripSSHAlgorithmSuffix(lower)
	if m := cbomMLKEMNameRe.FindStringSubmatch(base); m != nil {
		return "kem", m[1]
	}
	if m := cbomSNTrupNameRe.FindStringSubmatch(base); m != nil {
		return "kem", m[1]
	}
	if cbomCurveNameRe.MatchString(base) || cbomX25519NameRe.MatchString(base) || cbomECDHNameRe.MatchString(base) ||
		cbomDHGroupRe.MatchString(base) || cbomDHExchangeRe.MatchString(base) {
		return "key-agree", ""
	}
	return "unknown", ""
}

func classifySignature(name string) (string, string) {
	lower := normalizeAlgorithmName(name)
	if lower == "" {
		return "unknown", ""
	}
	if cbomOIDRe.MatchString(lower) {
		if p, ok := cbomSignatureOIDParams[lower]; ok {
			return "signature", p
		}
		return "unknown", ""
	}
	switch lower {
	case "rsa", "rsassa-pkcs1-v1_5", "rsassa-pss", "pss", "rsa-pss", "ecdsa", "ed25519", "ed448", "dsa":
		return "signature", ""
	case "ml-dsa-44", "mldsa44", "dilithium2":
		return "signature", "44"
	case "ml-dsa-65", "mldsa65", "dilithium3":
		return "signature", "65"
	case "ml-dsa-87", "mldsa87", "dilithium5":
		return "signature", "87"
	case "ml-dsa", "mldsa", "dilithium":
		return "signature", ""
	}
	if cbomSigWithRSANameRe.MatchString(lower) || cbomECDSASigNameRe.MatchString(lower) {
		return "signature", ""
	}
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	if len(tokens) == 0 {
		return "unknown", ""
	}
	hasSigToken := false
	for _, token := range tokens {
		if !cbomSignatureTokenMask.MatchString(token) {
			return "unknown", ""
		}
		switch token {
		case "rsa", "rsassa", "ecdsa", "ed25519", "ed448", "dsa", "pss":
			hasSigToken = true
		}
	}
	if !hasSigToken {
		return "unknown", ""
	}
	return "signature", ""
}

func classifyPublicKeyAlgorithm(name string) (string, string) {
	if primitive, param := classifyKeyExchange(name); primitive != "unknown" {
		return primitive, param
	}
	return classifySignature(name)
}

func tlsProtocolVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	upper = strings.TrimSpace(strings.TrimPrefix(upper, "TLS"))
	upper = strings.ReplaceAll(upper, " ", "")
	return upper
}

func uniqueNonEmpty(values ...string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func (b *cbomBuilder) addAlgorithm(host models.Host, hostProps cbomProps, name, primitive, param, basis string) string {
	display := scrubCBOMText(name)
	if display == "" {
		return ""
	}
	norm := strings.ToLower(display)
	ref := cbomStableRef("crypto-alg-", "host", host.ID, "primitive", primitive, "param", param, "name", norm, "basis", basis)
	props := cbomProps{}
	props.merge(hostProps)
	if basis != "" {
		props.add("vulnfrog:observation_basis", basis)
	}
	b.addComponent(CBOMComponent{
		Type:       "cryptographic-asset",
		BOMRef:     ref,
		Name:       display,
		Properties: props.slice(),
		CryptoProperties: &CBOMCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &CBOMAlgorithmProperties{
				Primitive:              primitive,
				ParameterSetIdentifier: param,
			},
		},
	})
	return ref
}

func (b *cbomBuilder) addTLSCertificate(host models.Host, hostProps cbomProps, cert models.TLSCertInfo) (string, string, string) {
	source := scrubCBOMText(cert.Source)
	target := scrubCBOMText(cert.Target)
	subject := scrubCBOMText(cert.Subject)
	issuer := scrubCBOMText(cert.Issuer)

	sigName := strings.TrimSpace(scrubCBOMText(cert.SignatureAlgo))
	sigRef := ""
	if sigName != "" {
		sigPrimitive, sigParam := classifySignature(sigName)
		sigRef = b.addAlgorithm(host, hostProps, sigName, sigPrimitive, sigParam, "observed")
	}

	pubAlgName := strings.TrimSpace(scrubCBOMText(cert.PublicKeyAlgo))
	pubAlgRef := ""
	pubRef := ""
	if pubAlgName != "" {
		pubPrimitive, pubParam := classifyPublicKeyAlgorithm(pubAlgName)
		pubAlgRef = b.addAlgorithm(host, hostProps, pubAlgName, pubPrimitive, pubParam, "observed")
		pubRef = cbomStableRef("crypto-pubkey-", "host", host.ID, "source", source, "target", target,
			"subject", subject, "issuer", issuer, "algo", pubAlgName, "bits", strconv.Itoa(cert.PublicKeyBits))
		pubProps := cbomProps{}
		pubProps.merge(hostProps)
		pubProps.add("vulnfrog:source", source)
		pubProps.add("vulnfrog:target", target)
		pubProps.add("vulnfrog:public_key_algo", pubAlgName)
		if cert.PublicKeyBits > 0 {
			pubProps.add("vulnfrog:public_key_bits", strconv.Itoa(cert.PublicKeyBits))
		}
		b.addComponent(CBOMComponent{
			Type:       "cryptographic-asset",
			BOMRef:     pubRef,
			Name:       pubAlgName + " public key",
			Properties: pubProps.slice(),
			CryptoProperties: &CBOMCryptoProperties{
				AssetType: "related-crypto-material",
				RelatedCryptoMaterialProperties: &CBOMRelatedCryptoMaterialProperties{
					Type:         "public-key",
					Size:         cert.PublicKeyBits,
					AlgorithmRef: pubAlgRef,
				},
			},
		})
		b.addDependency(pubRef, pubAlgRef)
	}

	notBefore := ""
	if !cert.NotBefore.IsZero() {
		notBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	}
	notAfter := ""
	if !cert.NotAfter.IsZero() {
		notAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	}
	certRef := ""
	if subject != "" || issuer != "" || notBefore != "" || notAfter != "" {
		certRef = cbomStableRef("crypto-cert-", "host", host.ID, "source", source, "target", target,
			"subject", subject, "issuer", issuer, "not_before", notBefore, "not_after", notAfter,
			"sig", sigName, "pub", pubAlgName, "bits", strconv.Itoa(cert.PublicKeyBits))
		certProps := cbomProps{}
		certProps.merge(hostProps)
		certProps.add("vulnfrog:source", source)
		certProps.add("vulnfrog:target", target)
		if cert.TrustVerified != nil {
			certProps.add("vulnfrog:trust_verified", strconv.FormatBool(*cert.TrustVerified))
		}
		if v := boundedText(scrubCBOMText(cert.TrustError), 256); v != "" {
			certProps.add("vulnfrog:trust_error", v)
		}
		b.addComponent(CBOMComponent{
			Type:       "cryptographic-asset",
			BOMRef:     certRef,
			Name:       "Observed TLS certificate",
			Properties: certProps.slice(),
			CryptoProperties: &CBOMCryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &CBOMCertificateProperties{
					SubjectName:           subject,
					IssuerName:            issuer,
					NotValidBefore:        notBefore,
					NotValidAfter:         notAfter,
					SignatureAlgorithmRef: sigRef,
					SubjectPublicKeyRef:   pubRef,
				},
			},
		})
		b.addDependency(certRef, sigRef, pubRef)
	}
	return certRef, sigRef, pubRef
}

func (b *cbomBuilder) addTLSProtocol(host models.Host, hostProps cbomProps, cert models.TLSCertInfo, certRef, sigRef, pubRef string) {
	version := tlsProtocolVersion(scrubCBOMText(cert.TLSVersion))
	if version == "" {
		return
	}
	var kexRef string
	if kexName := strings.TrimSpace(scrubCBOMText(cert.KeyExchange)); kexName != "" {
		primitive, param := classifyKeyExchange(kexName)
		kexRef = b.addAlgorithm(host, hostProps, kexName, primitive, param, "negotiated")
	}
	suites := make([]CBOMCipherSuite, 0, 1)
	if suite := strings.TrimSpace(scrubCBOMText(cert.CipherSuite)); suite != "" {
		// TLS 1.3 suite names bundle AEAD+hash; do not attach certificate or KEX refs here.
		suites = append(suites, CBOMCipherSuite{Name: suite})
	}
	source := scrubCBOMText(cert.Source)
	target := scrubCBOMText(cert.Target)
	ref := cbomStableRef("crypto-proto-", "tls", host.ID, source, target, version)
	refs := uniqueNonEmpty(certRef, kexRef, sigRef, pubRef)
	props := cbomProps{}
	props.merge(hostProps)
	props.add("vulnfrog:observation_basis", "observed")
	props.add("vulnfrog:source", source)
	props.add("vulnfrog:target", target)
	props.add("vulnfrog:tls_version", cert.TLSVersion)
	props.add("vulnfrog:pqc_key_exchange", strconv.FormatBool(cert.PQCKeyExchange))
	props.add("vulnfrog:legacy_tls", strconv.FormatBool(isLegacyTLS(cert.TLSVersion)))
	props.add("vulnfrog:weak_key", strconv.FormatBool(isWeakKey(cert)))
	b.addComponent(CBOMComponent{
		Type:       "cryptographic-asset",
		BOMRef:     ref,
		Name:       "TLS " + version,
		Properties: props.slice(),
		CryptoProperties: &CBOMCryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &CBOMProtocolProperties{
				Type:           "tls",
				Version:        version,
				CipherSuites:   suites,
				CryptoRefArray: refs,
			},
		},
	})
	b.addDependency(ref, refs...)
}

func (b *cbomBuilder) addSSHProtocol(host models.Host, hostProps cbomProps, algorithms []string) {
	refs := make([]string, 0, len(algorithms))
	seen := make(map[string]struct{}, len(algorithms))
	for _, raw := range algorithms {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		norm := strings.ToLower(name)
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		primitive, param := classifyKeyExchange(name)
		refs = append(refs, b.addAlgorithm(host, hostProps, name, primitive, param, "configured"))
	}
	if len(refs) == 0 {
		return
	}
	sort.Strings(refs)
	ref := cbomStableRef("crypto-proto-", "ssh", host.ID)
	props := cbomProps{}
	props.merge(hostProps)
	props.add("vulnfrog:observation_basis", "configured")
	b.addComponent(CBOMComponent{
		Type:       "cryptographic-asset",
		BOMRef:     ref,
		Name:       "SSH",
		Properties: props.slice(),
		CryptoProperties: &CBOMCryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &CBOMProtocolProperties{
				Type:           "ssh",
				CryptoRefArray: refs,
			},
		},
	})
	b.addDependency(ref, refs...)
}

func isCryptoLibraryName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if opensslLibraryNames[lower] || goLibraryNames[lower] || isVersionedGoPackage(lower) {
		return true
	}
	base := lower
	if idx := strings.Index(base, ".so"); idx >= 0 {
		base = base[:idx]
	}
	for _, root := range []string{
		"openssl", "libssl", "libcrypto", "libressl", "boringssl",
		"gnutls", "libgnutls", "nss", "libnss", "wolfssl", "libwolfssl",
		"mbedtls", "libmbedtls", "mbedcrypto", "libmbedcrypto", "mbedx509", "libmbedx509",
		"sodium", "libsodium", "gcrypt", "libgcrypt", "nettle", "libnettle",
		"botan", "libbotan", "liboqs", "oqs",
	} {
		if base == root {
			return true
		}
		if rest, ok := strings.CutPrefix(base, root); ok && rest != "" {
			if rest[0] >= '0' && rest[0] <= '9' {
				return true
			}
			if (root == "botan" || root == "libbotan") && rest[0] == '-' {
				return true
			}
		}
	}
	return false
}

type cbomLoadedLibrary struct {
	name        string
	version     string
	arch        string
	manager     string
	ecosystem   string
	evidence    string
	pids        map[int]struct{}
	sonames     map[string]struct{}
	buildIDs    map[string]struct{}
	provenances map[string]struct{}
	deleted     bool
}

var cbomVerifiedOwnershipProvenances = map[string]struct{}{
	"elf_build_id+dpkg_owner": {},
	"dpkg_owner":              {},
	"verified_package_owner":  {},
}

func verifiedLoadedOwnership(lib models.LoadedLibrary) bool {
	if lib.Deleted {
		return false
	}
	if strings.TrimSpace(lib.PackageName) == "" || strings.TrimSpace(lib.Version) == "" || strings.TrimSpace(lib.Architecture) == "" {
		return false
	}
	provenance := strings.ToLower(strings.TrimSpace(lib.Provenance))
	_, ok := cbomVerifiedOwnershipProvenances[provenance]
	return ok
}

type cbomOwnershipKey struct {
	name    string
	version string
	arch    string
}

type cbomOwnershipEntry struct {
	manager   string
	ecosystem string
	pairKey   string
	ambiguous bool
}

func cbomFoldCaseKey(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		minRune := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minRune {
				minRune = f
			}
		}
		b.WriteRune(minRune)
	}
	return b.String()
}

func cbomOwnershipLookupKey(name, version, arch string) cbomOwnershipKey {
	return cbomOwnershipKey{
		name:    cbomFoldCaseKey(name),
		version: version,
		arch:    cbomFoldCaseKey(arch),
	}
}

func cbomLoadedLibraryDisplay(pkgName, soname string) string {
	if isCryptoLibraryName(pkgName) {
		return pkgName
	}
	if isCryptoLibraryName(soname) {
		return soname
	}
	return ""
}

func cbomNeedsOwnershipIndex(libs []models.LoadedLibrary) bool {
	for _, lib := range libs {
		if !verifiedLoadedOwnership(lib) {
			continue
		}
		pkgName := strings.TrimSpace(scrubCBOMText(lib.PackageName))
		soname := strings.TrimSpace(scrubCBOMText(lib.SONAME))
		if cbomLoadedLibraryDisplay(pkgName, soname) == "" {
			continue
		}
		return true
	}
	return false
}

func addOwnershipEntry(index map[cbomOwnershipKey]cbomOwnershipEntry, name, version, arch, manager, ecosystem string) {
	key := cbomOwnershipLookupKey(name, version, arch)
	pairKey := strings.ToLower(manager) + "\x00" + strings.ToLower(ecosystem)
	entry, ok := index[key]
	if !ok {
		index[key] = cbomOwnershipEntry{manager: manager, ecosystem: ecosystem, pairKey: pairKey}
		return
	}
	if !entry.ambiguous && entry.pairKey != pairKey {
		entry.ambiguous = true
		index[key] = entry
	}
}

func (b *cbomBuilder) addLibraries(host models.Host, hostProps cbomProps, snap *models.Snapshot) {
	if snap == nil {
		return
	}
	var ownershipIndex map[cbomOwnershipKey]cbomOwnershipEntry
	if cbomNeedsOwnershipIndex(snap.Facts.LoadedLibraries) {
		ownershipIndex = make(map[cbomOwnershipKey]cbomOwnershipEntry, len(snap.Facts.Packages))
	}
	for _, pkg := range snap.Facts.Packages {
		name := strings.TrimSpace(scrubCBOMText(pkg.Name))
		if name == "" {
			continue
		}
		version := strings.TrimSpace(scrubCBOMText(pkg.Version))
		arch := strings.TrimSpace(scrubCBOMText(pkg.Arch))
		manager := strings.TrimSpace(scrubCBOMText(pkg.Manager))
		ecosystem := strings.TrimSpace(scrubCBOMText(pkg.Ecosystem))
		if ownershipIndex != nil {
			addOwnershipEntry(ownershipIndex, name, version, arch, manager, ecosystem)
		}
		if !isCryptoLibraryName(name) {
			continue
		}
		lower := strings.ToLower(name)
		ref := cbomStableRef("lib-", "installed", host.ID, ecosystem, manager, lower, version, arch)
		props := cbomProps{}
		props.merge(hostProps)
		props.add("vulnfrog:evidence_basis", "installed")
		props.add("vulnfrog:package_manager", valueOrUnknown(manager))
		props.add("vulnfrog:ecosystem", valueOrUnknown(ecosystem))
		if arch != "" {
			props.add("vulnfrog:arch", arch)
		}
		b.addComponent(CBOMComponent{
			Type:       "library",
			BOMRef:     ref,
			Name:       name,
			Version:    version,
			Properties: props.slice(),
		})
	}

	loaded := make(map[string]*cbomLoadedLibrary)
	for _, lib := range snap.Facts.LoadedLibraries {
		pkgName := strings.TrimSpace(scrubCBOMText(lib.PackageName))
		soname := strings.TrimSpace(scrubCBOMText(lib.SONAME))
		buildID := strings.TrimSpace(scrubCBOMText(lib.BuildID))
		display := cbomLoadedLibraryDisplay(pkgName, soname)
		if display == "" {
			continue
		}
		version := strings.TrimSpace(scrubCBOMText(lib.Version))
		arch := strings.TrimSpace(scrubCBOMText(lib.Architecture))
		evidence := "loaded_unverified"
		manager, ecosystem := "", ""
		if verifiedLoadedOwnership(lib) {
			if entry, ok := ownershipIndex[cbomOwnershipLookupKey(pkgName, version, arch)]; ok && !entry.ambiguous {
				manager, ecosystem = entry.manager, entry.ecosystem
				evidence = "loaded"
			}
		}
		key := evidence + "\x00" + strings.ToLower(ecosystem) + "\x00" + strings.ToLower(manager) + "\x00" +
			strings.ToLower(display) + "\x00" + version + "\x00" + arch
		agg := loaded[key]
		if agg == nil {
			agg = &cbomLoadedLibrary{
				name:        display,
				version:     version,
				arch:        arch,
				manager:     manager,
				ecosystem:   ecosystem,
				evidence:    evidence,
				pids:        make(map[int]struct{}),
				sonames:     make(map[string]struct{}),
				buildIDs:    make(map[string]struct{}),
				provenances: make(map[string]struct{}),
			}
			loaded[key] = agg
		}
		if lib.PID > 0 {
			agg.pids[lib.PID] = struct{}{}
		}
		if soname != "" {
			agg.sonames[soname] = struct{}{}
		}
		if buildID != "" {
			agg.buildIDs[buildID] = struct{}{}
		}
		if provenance := strings.TrimSpace(scrubCBOMText(lib.Provenance)); provenance != "" {
			agg.provenances[provenance] = struct{}{}
		}
		if lib.Deleted {
			agg.deleted = true
		}
	}
	keys := make([]string, 0, len(loaded))
	for key := range loaded {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		agg := loaded[key]
		ref := cbomStableRef("lib-", agg.evidence, host.ID, strings.ToLower(agg.ecosystem), strings.ToLower(agg.manager),
			strings.ToLower(agg.name), agg.version, agg.arch)
		props := cbomProps{}
		props.merge(hostProps)
		props.add("vulnfrog:evidence_basis", agg.evidence)
		props.add("vulnfrog:package_manager", valueOrUnknown(agg.manager))
		props.add("vulnfrog:ecosystem", valueOrUnknown(agg.ecosystem))
		if agg.arch != "" {
			props.add("vulnfrog:arch", agg.arch)
		}
		props.add("vulnfrog:loaded_process_count", strconv.Itoa(len(agg.pids)))
		if len(agg.sonames) > 0 {
			names := make([]string, 0, len(agg.sonames))
			for soname := range agg.sonames {
				names = append(names, soname)
			}
			sort.Strings(names)
			props.add("vulnfrog:soname", boundedText(strings.Join(names, ", "), 256))
		}
		if len(agg.buildIDs) > 0 {
			buildIDs := make([]string, 0, len(agg.buildIDs))
			for buildID := range agg.buildIDs {
				buildIDs = append(buildIDs, buildID)
			}
			sort.Strings(buildIDs)
			props.add("vulnfrog:build_id", boundedText(strings.Join(buildIDs, ", "), 256))
		}
		if len(agg.provenances) > 0 {
			provenances := make([]string, 0, len(agg.provenances))
			for provenance := range agg.provenances {
				provenances = append(provenances, provenance)
			}
			sort.Strings(provenances)
			props.add("vulnfrog:provenance", boundedText(strings.Join(provenances, ", "), 256))
		}
		if agg.deleted {
			props.add("vulnfrog:deleted_library", "true")
		}
		b.addComponent(CBOMComponent{
			Type:       "library",
			BOMRef:     ref,
			Name:       agg.name,
			Version:    agg.version,
			Properties: props.slice(),
		})
	}
}

func formatCBOMFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func formatCBOMMetric(m models.PQCMetric) string {
	pct := "null"
	if m.Pct != nil {
		pct = formatCBOMFloat(*m.Pct)
	}
	return fmt.Sprintf("ready=%d,assessed=%d,unknown=%d,pct=%s", m.Ready, m.Assessed, m.Unknown, pct)
}

func hashCBOMJSONSlice[T any](w io.Writer, items []T) error {
	if items == nil {
		_, err := w.Write([]byte("null"))
		return err
	}
	if _, err := w.Write([]byte{'['}); err != nil {
		return err
	}
	for i := range items {
		if i > 0 {
			if _, err := w.Write([]byte{','}); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(items[i])
		if err != nil {
			return err
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte{']'})
	return err
}

func BuildCBOM(hosts []models.Host, snapshots map[string]*models.Snapshot, opts CBOMOptions) (*CBOMDocument, error) {
	timestamp := opts.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	} else {
		timestamp = timestamp.UTC()
	}
	toolVersion := strings.TrimSpace(opts.ToolVersion)
	if toolVersion == "" {
		toolVersion = version.Version
	}
	filter := strings.TrimSpace(opts.HostFilter)
	included := selectSortedCryptoHosts(hosts, opts.HostFilter)
	posture := buildCryptoPosture(included, snapshots, false)
	hostSummaries := make(map[string]models.HostCryptoSummary, len(posture.Hosts))
	for _, summary := range posture.Hosts {
		hostSummaries[summary.HostID] = summary
	}

	b := newCBOMBuilder()
	totalFailed := 0
	for _, host := range included {
		snap := snapshots[host.ID]
		summary := hostSummaries[host.ID]
		failedProbes := 0
		if snap != nil {
			for _, cert := range snap.Facts.TLSCerts {
				if strings.TrimSpace(cert.Error) != "" {
					failedProbes++
				}
			}
		}
		totalFailed += failedProbes
		hostProps := cbomHostProps(host, summary, snap, failedProbes)
		if snap == nil {
			continue
		}
		if snap.Facts.Compliance != nil {
			b.addSSHProtocol(host, hostProps, snap.Facts.Compliance.SSHKexAlgorithms)
		}
		for _, cert := range snap.Facts.TLSCerts {
			if strings.TrimSpace(cert.Error) != "" {
				continue
			}
			certRef, sigRef, pubRef := b.addTLSCertificate(host, hostProps, cert)
			b.addTLSProtocol(host, hostProps, cert, certRef, sigRef, pubRef)
		}
		b.addLibraries(host, hostProps, snap)
	}

	components := make([]CBOMComponent, 0, len(b.components))
	refs := make([]string, 0, len(b.components))
	for ref := range b.components {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		components = append(components, *b.components[ref])
	}
	dependencies := make([]CBOMDependency, 0, len(refs))
	for _, ref := range refs {
		set := b.deps[ref]
		dependsOn := make([]string, 0, len(set))
		for dep := range set {
			if dep == ref {
				continue
			}
			if _, ok := b.components[dep]; !ok {
				continue
			}
			dependsOn = append(dependsOn, dep)
		}
		sort.Strings(dependsOn)
		dependencies = append(dependencies, CBOMDependency{Ref: ref, DependsOn: dependsOn})
	}

	metaProps := cbomProps{}
	metaProps.add("vulnfrog:pqc_readiness_pct", formatCBOMFloat(posture.PQCReadinessPct))
	metaProps.add("vulnfrog:kex_ready", formatCBOMMetric(posture.KEXReady))
	metaProps.add("vulnfrog:signature_ready", formatCBOMMetric(posture.SignatureReady))
	metaProps.add("vulnfrog:library_ready", formatCBOMMetric(posture.LibraryReady))
	metaProps.add("vulnfrog:hosts_total", strconv.Itoa(len(included)))
	metaProps.add("vulnfrog:tls_endpoints_total", strconv.Itoa(posture.TLSEndpointsTotal))
	metaProps.add("vulnfrog:tls_pqc_enabled", strconv.Itoa(posture.TLSPQCEnabled))
	metaProps.add("vulnfrog:tls_legacy_count", strconv.Itoa(posture.TLSLegacyCount))
	metaProps.add("vulnfrog:weak_cert_count", strconv.Itoa(posture.WeakCertCount))
	metaProps.add("vulnfrog:ssh_pqc_hosts", strconv.Itoa(posture.SSHPQCHosts))
	metaProps.add("vulnfrog:ssh_total_hosts", strconv.Itoa(posture.SSHTotalHosts))
	metaProps.add("vulnfrog:tls_failed_probes", strconv.Itoa(totalFailed))
	metaProps.add("vulnfrog:failed_probe_count", strconv.Itoa(totalFailed))
	if totalFailed > 0 {
		metaProps.add("vulnfrog:coverage_note", fmt.Sprintf("%d failed TLS probe(s); failed probes excluded from certificate and protocol assets", totalFailed))
	} else {
		metaProps.add("vulnfrog:coverage_note", "no failed TLS probes observed")
	}
	if filter != "" {
		metaProps.add("vulnfrog:host_filter", filter)
	}
	metaProps.add("vulnfrog:components_total", strconv.Itoa(len(components)))

	serial := strings.TrimSpace(opts.SerialNumber)
	if serial != "" {
		if !cbomSerialRe.MatchString(serial) {
			return nil, fmt.Errorf("invalid CBOM serial number %q", serial)
		}
	}
	if serial == "" {
		h := sha256.New()
		for _, part := range []string{
			timestamp.Format(time.RFC3339Nano),
			filter,
			toolVersion,
		} {
			_, _ = h.Write([]byte(part))
			_, _ = h.Write([]byte{0})
		}
		if err := hashCBOMJSONSlice(h, components); err != nil {
			return nil, err
		}
		_, _ = h.Write([]byte{0})
		if err := hashCBOMJSONSlice(h, dependencies); err != nil {
			return nil, err
		}
		var digest [sha256.Size]byte
		serial = "urn:uuid:" + deterministicUUIDFromDigest(h.Sum(digest[:0]))
	}

	doc := &CBOMDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial,
		Version:      1,
		Metadata: CBOMMetadata{
			Timestamp: timestamp.Format(time.RFC3339),
			Tools: CBOMTools{
				Components: []CBOMToolComponent{{
					Type:    "application",
					Name:    "vulnfrog",
					Version: toolVersion,
				}},
			},
			Properties: metaProps.slice(),
		},
		Components:   components,
		Dependencies: dependencies,
	}
	return doc, nil
}
