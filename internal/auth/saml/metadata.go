package saml

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	bindingURIHTTPRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindingURIHTTPPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	defaultNameIDFormat    = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	maxRelayStateBytes     = 80
)

type BuiltAuthnRequest struct {
	RequestID       string
	RelayState      string
	Binding         string
	IssueInstant    time.Time
	SAMLRequest     string
	DeflatedRequest string
	RedirectURL     string
	PostURL         string
	PostFields      map[string]string
}

type ParsedIDPMetadata struct {
	EntityID        string
	SSOURL          string
	Binding         string
	RedirectURL     string
	PostURL         string
	CertificatesPEM string
	NameIDFormat    string
	IDPSSOURL       string
	IDPCertsPEM     string
	SSOBinding      string
}

func normalizeSAMLBinding(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", "redirect", "HTTP-Redirect", bindingURIHTTPRedirect:
		return "redirect", nil
	case "post", "HTTP-POST", bindingURIHTTPPost:
		return "post", nil
	default:
		return "", fmt.Errorf("%w: unsupported sso binding", ErrSAMLInvalidConfig)
	}
}

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	_ = writeCanonicalText(&buf, s)
	return buf.String()
}

func escapeXMLAttr(s string) string {
	var buf bytes.Buffer
	_ = writeCanonicalAttrValue(&buf, s)
	return buf.String()
}

func validateHTTPURL(raw string) (*url.URL, error) {
	u, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("url must not contain a fragment")
	}
	return u, nil
}

func BuildAuthnRequest(provider models.SAMLProvider, acsURL, relayState string) (*BuiltAuthnRequest, error) {
	return BuildAuthnRequestAt(provider, acsURL, relayState, time.Now().UTC())
}

func BuildAuthnRequestAt(provider models.SAMLProvider, acsURL, relayState string, now time.Time) (*BuiltAuthnRequest, error) {
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	return buildAuthnRequest("_vf_"+hex.EncodeToString(idBytes[:]), provider, acsURL, relayState, now)
}

func BuildAuthnRequestWithID(requestID string, provider models.SAMLProvider, acsURL, relayState string, now time.Time) (*BuiltAuthnRequest, error) {
	if requestID == "" {
		return nil, fmt.Errorf("%w: request id required", ErrSAMLAuthnRequest)
	}
	if len(requestID) > 128 || hasControlChars(requestID) || strings.ContainsAny(requestID, " \t\r\n") {
		return nil, fmt.Errorf("%w: invalid request id", ErrSAMLAuthnRequest)
	}
	return buildAuthnRequest(requestID, provider, acsURL, relayState, now)
}

func buildAuthnRequest(requestID string, provider models.SAMLProvider, acsURL, relayState string, now time.Time) (*BuiltAuthnRequest, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	spEntityID := strings.TrimSpace(provider.SPEntityID)
	idpEntityID := strings.TrimSpace(provider.IDPEntityID)
	if spEntityID == "" || idpEntityID == "" {
		return nil, fmt.Errorf("%w: sp and idp entity ids are required", ErrSAMLAuthnRequest)
	}
	ssoURL := strings.TrimSpace(provider.IDPSSOURL)
	parsedSSO, err := validateHTTPURL(ssoURL)
	if err != nil {
		return nil, fmt.Errorf("%w: idp sso url: %v", ErrSAMLAuthnRequest, err)
	}
	binding, err := normalizeSAMLBinding(provider.IDPSSOBinding)
	if err != nil {
		return nil, err
	}
	parsedACS, err := validateHTTPURL(acsURL)
	if err != nil {
		return nil, fmt.Errorf("%w: acs url: %v", ErrSAMLAuthnRequest, err)
	}
	acsURL = parsedACS.String()
	if len(relayState) > maxRelayStateBytes {
		return nil, fmt.Errorf("%w: relay state exceeds %d bytes", ErrSAMLAuthnRequest, maxRelayStateBytes)
	}
	nameIDFormat := strings.TrimSpace(provider.NameIDFormat)
	if nameIDFormat == "" {
		nameIDFormat = defaultNameIDFormat
	}
	var xmlBuf bytes.Buffer
	xmlBuf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	xmlBuf.WriteString(`<samlp:AuthnRequest xmlns:samlp="`)
	xmlBuf.WriteString(nsSAMLProtocol)
	xmlBuf.WriteString(`" xmlns:saml="`)
	xmlBuf.WriteString(nsSAMLAssertion)
	xmlBuf.WriteString(`" ID="`)
	xmlBuf.WriteString(escapeXMLAttr(requestID))
	xmlBuf.WriteString(`" Version="2.0" IssueInstant="`)
	xmlBuf.WriteString(escapeXMLAttr(now.Format(time.RFC3339)))
	xmlBuf.WriteString(`" Destination="`)
	xmlBuf.WriteString(escapeXMLAttr(strings.TrimSpace(parsedSSO.String())))
	xmlBuf.WriteString(`" ProtocolBinding="`)
	xmlBuf.WriteString(bindingURIHTTPPost)
	xmlBuf.WriteString(`" AssertionConsumerServiceURL="`)
	xmlBuf.WriteString(escapeXMLAttr(acsURL))
	xmlBuf.WriteString(`"><saml:Issuer>`)
	xmlBuf.WriteString(escapeXMLText(spEntityID))
	xmlBuf.WriteString(`</saml:Issuer><samlp:NameIDPolicy Format="`)
	xmlBuf.WriteString(escapeXMLAttr(nameIDFormat))
	xmlBuf.WriteString(`" AllowCreate="true"/></samlp:AuthnRequest>`)
	xmlBytes := xmlBuf.Bytes()
	postB64 := base64.StdEncoding.EncodeToString(xmlBytes)
	var deflated bytes.Buffer
	zw, err := flate.NewWriter(&deflated, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(xmlBytes); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	redirectB64 := base64.StdEncoding.EncodeToString(deflated.Bytes())
	redirectURL := *parsedSSO
	query := redirectURL.Query()
	query.Set("SAMLRequest", redirectB64)
	if relayState != "" {
		query.Set("RelayState", relayState)
	}
	redirectURL.RawQuery = query.Encode()
	postFields := map[string]string{"SAMLRequest": postB64}
	if relayState != "" {
		postFields["RelayState"] = relayState
	}
	return &BuiltAuthnRequest{
		RequestID:       requestID,
		RelayState:      relayState,
		Binding:         binding,
		IssueInstant:    now,
		SAMLRequest:     postB64,
		DeflatedRequest: redirectB64,
		RedirectURL:     redirectURL.String(),
		PostURL:         ssoURL,
		PostFields:      postFields,
	}, nil
}

func BuildSPMetadata(spEntityID, acsURL, nameIDFormat string) ([]byte, error) {
	spEntityID = strings.TrimSpace(spEntityID)
	if spEntityID == "" {
		return nil, fmt.Errorf("%w: sp entity id is required", ErrSAMLInvalidConfig)
	}
	parsedACS, err := validateHTTPURL(acsURL)
	if err != nil {
		return nil, fmt.Errorf("%w: acs url: %v", ErrSAMLInvalidConfig, err)
	}
	acsURL = parsedACS.String()
	nameIDFormat = strings.TrimSpace(nameIDFormat)
	if nameIDFormat == "" {
		nameIDFormat = defaultNameIDFormat
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	buf.WriteString(`<md:EntityDescriptor xmlns:md="`)
	buf.WriteString(nsSAMLMetadata)
	buf.WriteString(`" entityID="`)
	buf.WriteString(escapeXMLAttr(spEntityID))
	buf.WriteString(`"><md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="`)
	buf.WriteString(nsSAMLProtocol)
	buf.WriteString(`"><md:NameIDFormat>`)
	buf.WriteString(escapeXMLText(nameIDFormat))
	buf.WriteString(`</md:NameIDFormat><md:AssertionConsumerService Binding="`)
	buf.WriteString(bindingURIHTTPPost)
	buf.WriteString(`" Location="`)
	buf.WriteString(escapeXMLAttr(acsURL))
	buf.WriteString(`" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>`)
	return buf.Bytes(), nil
}

func ParseIDPMetadata(xmlData []byte) (*ParsedIDPMetadata, error) {
	root, err := parseXML(xmlData, true)
	if err != nil {
		return nil, err
	}
	if root.ns != nsSAMLMetadata || root.local != "EntityDescriptor" {
		return nil, fmt.Errorf("%w: root must be EntityDescriptor", ErrSAMLMetadata)
	}
	entityID, ok := root.attr("entityID")
	if !ok || strings.TrimSpace(entityID) == "" {
		return nil, fmt.Errorf("%w: missing entityID", ErrSAMLMetadata)
	}
	entityID = strings.TrimSpace(entityID)
	idpNodes := childElements(root, nsSAMLMetadata, "IDPSSODescriptor")
	if len(idpNodes) != 1 {
		return nil, fmt.Errorf("%w: expected one IDPSSODescriptor", ErrSAMLMetadata)
	}
	idp := idpNodes[0]
	redirectURL := ""
	postURL := ""
	for _, svc := range childElements(idp, nsSAMLMetadata, "SingleSignOnService") {
		bindingRaw, _ := svc.attr("Binding")
		location, _ := svc.attr("Location")
		location = strings.TrimSpace(location)
		if location == "" {
			return nil, fmt.Errorf("%w: missing sso location", ErrSAMLMetadata)
		}
		parsed, err := validateHTTPURL(location)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sso url: %v", ErrSAMLMetadata, err)
		}
		switch strings.TrimSpace(bindingRaw) {
		case bindingURIHTTPRedirect:
			if redirectURL == "" {
				redirectURL = parsed.String()
			}
		case bindingURIHTTPPost:
			if postURL == "" {
				postURL = parsed.String()
			}
		}
	}
	if redirectURL == "" && postURL == "" {
		return nil, fmt.Errorf("%w: no supported single sign on service", ErrSAMLMetadata)
	}
	var certPEMs []string
	for _, kd := range childElements(idp, nsSAMLMetadata, "KeyDescriptor") {
		use, _ := kd.attr("use")
		use = strings.TrimSpace(use)
		if use == "encryption" {
			continue
		}
		if use != "" && use != "signing" {
			continue
		}
		keyInfos := childElements(kd, nsDSig, "KeyInfo")
		if len(keyInfos) == 0 {
			return nil, fmt.Errorf("%w: signing key descriptor missing keyinfo", ErrSAMLMetadata)
		}
		for _, ki := range keyInfos {
			for _, xd := range childElements(ki, nsDSig, "X509Data") {
				for _, xc := range childElements(xd, nsDSig, "X509Certificate") {
					text, err := xc.textOnly()
					if err != nil {
						return nil, fmt.Errorf("%w: invalid certificate element", ErrSAMLMetadata)
					}
					compact := strings.Map(func(r rune) rune {
						switch r {
						case ' ', '\t', '\r', '\n':
							return -1
						default:
							return r
						}
					}, text)
					der, err := base64.StdEncoding.Strict().DecodeString(compact)
					if err != nil || len(der) == 0 {
						return nil, fmt.Errorf("%w: invalid certificate encoding", ErrSAMLMetadata)
					}
					cert, err := x509.ParseCertificate(der)
					if err != nil {
						return nil, fmt.Errorf("%w: invalid certificate", ErrSAMLMetadata)
					}
					if err := validateCertPublicKey(cert.PublicKey); err != nil {
						return nil, fmt.Errorf("%w: %v", ErrSAMLMetadata, err)
					}
					certPEMs = append(certPEMs, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
				}
			}
		}
	}
	if len(certPEMs) == 0 {
		return nil, fmt.Errorf("%w: no signing certificates", ErrSAMLMetadata)
	}
	nameIDFormat := ""
	if nf := childElements(idp, nsSAMLMetadata, "NameIDFormat"); len(nf) > 0 {
		if text, err := nf[0].textOnly(); err == nil {
			nameIDFormat = strings.TrimSpace(text)
		}
	}
	ssoURL := redirectURL
	binding := "redirect"
	if ssoURL == "" {
		ssoURL = postURL
		binding = "post"
	}
	certsPEM := strings.Join(certPEMs, "")
	return &ParsedIDPMetadata{
		EntityID:        entityID,
		SSOURL:          ssoURL,
		Binding:         binding,
		RedirectURL:     redirectURL,
		PostURL:         postURL,
		CertificatesPEM: certsPEM,
		NameIDFormat:    nameIDFormat,
		IDPSSOURL:       ssoURL,
		IDPCertsPEM:     certsPEM,
		SSOBinding:      binding,
	}, nil
}

func ValidateProviderConfig(p models.SAMLProvider) error {
	spEntityID := strings.TrimSpace(p.SPEntityID)
	if spEntityID == "" || hasControlChars(spEntityID) || len(spEntityID) > 2048 {
		return fmt.Errorf("%w: invalid sp entity id", ErrSAMLInvalidConfig)
	}
	idpEntityID := strings.TrimSpace(p.IDPEntityID)
	if idpEntityID == "" || hasControlChars(idpEntityID) || len(idpEntityID) > 2048 {
		return fmt.Errorf("%w: invalid idp entity id", ErrSAMLInvalidConfig)
	}
	if _, err := validateHTTPURL(strings.TrimSpace(p.IDPSSOURL)); err != nil {
		return fmt.Errorf("%w: idp sso url: %v", ErrSAMLInvalidConfig, err)
	}
	if _, err := normalizeSAMLBinding(p.IDPSSOBinding); err != nil {
		return err
	}
	if _, err := parsePinnedPublicKeys(p.IDPCertsPEM); err != nil {
		return err
	}
	if strings.ContainsAny(p.NameIDFormat, "\r\n\t") || len(p.NameIDFormat) > 512 {
		return fmt.Errorf("%w: invalid nameid format", ErrSAMLInvalidConfig)
	}
	if hasControlChars(p.GroupAttribute) || hasControlChars(p.EmailAttribute) {
		return fmt.Errorf("%w: invalid attribute name", ErrSAMLInvalidConfig)
	}
	for group, role := range p.RoleMappings {
		if strings.TrimSpace(group) == "" || hasControlChars(group) {
			return fmt.Errorf("%w: invalid role mapping group", ErrSAMLInvalidConfig)
		}
		if _, _, ok := canonicalSAMLRole(role); !ok {
			return fmt.Errorf("%w: invalid role mapping target", ErrSAMLInvalidConfig)
		}
	}
	if strings.TrimSpace(p.DefaultRole) != "" {
		if _, _, ok := canonicalSAMLRole(p.DefaultRole); !ok {
			return fmt.Errorf("%w: invalid default role", ErrSAMLInvalidConfig)
		}
	}
	for _, rule := range p.AllowedDomains {
		if !validAllowedDomainRule(rule) {
			return fmt.Errorf("%w: invalid allowed domain", ErrSAMLInvalidConfig)
		}
	}
	if p.ClockSkewSeconds < 0 || p.ClockSkewSeconds > 300 {
		return fmt.Errorf("%w: clock skew out of range", ErrSAMLInvalidConfig)
	}
	return nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validAllowedDomainRule(rule string) bool {
	rule = strings.ToLower(strings.TrimSpace(rule))
	if strings.HasPrefix(rule, ".") {
		rule = rule[1:]
	}
	if rule == "" || len(rule) > 253 || strings.ContainsAny(rule, "@/\\: ") {
		return false
	}
	labels := strings.Split(rule, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}
