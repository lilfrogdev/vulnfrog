package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	testRequestID   = "_req_1234567890abcdef"
	testACSURL      = "https://sp.example.com/auth/saml/prov1/acs"
	testSPEntityID  = "https://sp.example.com"
	testIDPEntityID = "https://idp.example.com"
	testIDPSSOURL   = "https://idp.example.com/sso"
)

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type testSigner struct {
	key     crypto.Signer
	certPEM []byte
}

func newTestSigner(key crypto.Signer) (*testSigner, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-idp"},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &testSigner{key: key, certPEM: certPEM}, nil
}

func makeTestSigner(t *testing.T, key crypto.Signer) *testSigner {
	t.Helper()
	signer, err := newTestSigner(key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return signer
}

var rsaSigner = sync.OnceValues(func() (*testSigner, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return newTestSigner(key)
})

var ecdsaSigner = sync.OnceValues(func() (*testSigner, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newTestSigner(key)
})

func getRSASigner(t *testing.T) *testSigner {
	t.Helper()
	signer, err := rsaSigner()
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return signer
}

func getECDSASigner(t *testing.T) *testSigner {
	t.Helper()
	signer, err := ecdsaSigner()
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return signer
}

func newProvider(signer *testSigner) models.SAMLProvider {
	return models.SAMLProvider{
		ID:               "prov1",
		WorkspaceID:      "ws1",
		Name:             "Test IdP",
		Enabled:          true,
		SPEntityID:       testSPEntityID,
		IDPEntityID:      testIDPEntityID,
		IDPSSOURL:        testIDPSSOURL,
		IDPSSOBinding:    "redirect",
		IDPCertsPEM:      string(signer.certPEM),
		NameIDFormat:     defaultNameIDFormat,
		GroupAttribute:   "groups",
		EmailAttribute:   "email",
		RoleMappings:     map[string]string{"admins": "admin", "members": "member", "viewers": "viewer"},
		DefaultRole:      "viewer",
		AutoProvision:    true,
		AllowedDomains:   []string{"corp.example.com"},
		ClockSkewSeconds: 120,
	}
}

func newAuthnReq() models.SAMLAuthnRequest {
	return models.SAMLAuthnRequest{RequestID: testRequestID, ACSURL: testACSURL, WorkspaceID: "ws1", ProviderID: "prov1"}
}

func baseTimes(now time.Time) (string, string, string, string, string) {
	issue := now.Add(-30 * time.Second).UTC().Format(time.RFC3339)
	condNB := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	condNOA := now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	subjNOA := now.Add(12 * time.Minute).UTC().Format(time.RFC3339)
	authn := now.Add(-20 * time.Second).UTC().Format(time.RFC3339)
	return issue, condNB, condNOA, subjNOA, authn
}

func baseResponseXML(now time.Time) string {
	issue, condNB, condNOA, subjNOA, authn := baseTimes(now)
	return fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert1" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="%s">alice@corp.example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="%s" Recipient="%s" InResponseTo="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="%s" SessionIndex="_sess1"/><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>alice@corp.example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>members</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		issue, testACSURL, testRequestID, testIDPEntityID, issue, testIDPEntityID, defaultNameIDFormat, subjNOA, testACSURL, testRequestID, condNB, condNOA, testSPEntityID, authn)
}

func signRaw(t *testing.T, raw, targetID string, signer *testSigner, alg string) string {
	t.Helper()
	out, err := SignXML([]byte(raw), targetID, signer.key, alg, signer.certPEM)
	if err != nil {
		t.Fatalf("SignXML(%s): %v", targetID, err)
	}
	return string(out)
}

func mustVerify(t *testing.T, raw string, provider models.SAMLProvider) *VerifiedAssertion {
	t.Helper()
	got, err := VerifySAMLResponse([]byte(raw), provider, newAuthnReq(), testNow)
	if err != nil {
		t.Fatalf("VerifySAMLResponse: %v", err)
	}
	return got
}

func mustVerifyErr(t *testing.T, raw string, provider models.SAMLProvider, want error) {
	t.Helper()
	_, err := VerifySAMLResponse([]byte(raw), provider, newAuthnReq(), testNow)
	if err == nil {
		t.Fatalf("expected error %v, got nil", want)
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("expected error %v, got %v", want, err)
	}
}

func canonicalString(t *testing.T, raw, inclusive string) string {
	t.Helper()
	root, err := parseXML([]byte(raw), false)
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	out, err := CanonicalizeNode(root, inclusive, nil)
	if err != nil {
		t.Fatalf("CanonicalizeNode: %v", err)
	}
	return string(out)
}

func TestExclusiveC14NGoldenVectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		xml       string
		inclusive string
		want      string
	}{
		{
			name: "default namespace and sorted attrs",
			xml:  `<e xmlns="urn:z" b="2" a="1" />`,
			want: `<e xmlns="urn:z" a="1" b="2"></e>`,
		},
		{
			name: "empty element expanded",
			xml:  `<e/>`,
			want: `<e></e>`,
		},
		{
			name: "xml lang and no xmlns xml",
			xml:  `<p:e xmlns:p="urn:p" xml:lang="en" b="2" a="1"/>`,
			want: `<p:e xmlns:p="urn:p" a="1" b="2" xml:lang="en"></p:e>`,
		},
		{
			name:      "selective inclusive prefix",
			xml:       `<a xmlns:u="urn:u" xmlns:v="urn:v"><b/></a>`,
			inclusive: "u",
			want:      `<a xmlns:u="urn:u"><b></b></a>`,
		},
		{
			name: "default reset on child",
			xml:  `<root xmlns="urn:d"><child xmlns=""><x/></child></root>`,
			want: `<root xmlns="urn:d"><child xmlns=""><x></x></child></root>`,
		},
		{
			name: "escaping text and attrs",
			xml:  `<e a="&lt;&amp;&quot;">&lt;&amp;&gt;</e>`,
			want: `<e a="&lt;&amp;&quot;">&lt;&amp;&gt;</e>`,
		},
		{
			name: "attribute char refs and whitespace",
			xml:  "<e a=\"x&#x9;y&#xA;z&#xD;w&#9;&#10;&#13;\" b=\"line1&#xD;&#xA;line2\" c=\"a&#x20;b\" d=\"literal\ttab\nnewline\">t&#xD;ext\nline</e>",
			want: "<e a=\"x&#x9;y&#xA;z&#xD;w&#x9;&#xA;&#xD;\" b=\"line1&#xD;&#xA;line2\" c=\"a b\" d=\"literal tab newline\">t&#xD;ext\nline</e>",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := canonicalString(t, tc.xml, tc.inclusive); got != tc.want {
				t.Fatalf("canonical mismatch\n got: %s\nwant: %s", got, tc.want)
			}
		})
	}
}

func TestExclusiveC14NInheritedInclusiveDefault(t *testing.T) {
	t.Parallel()
	root, err := parseXML([]byte(`<root xmlns="urn:default" xmlns:p="urn:p"><p:child><inner/></p:child></root>`), false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	child := childElements(root, "urn:p", "child")
	if len(child) != 1 {
		t.Fatalf("expected child")
	}
	got, err := CanonicalizeNode(child[0], "#default", nil)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	want := `<p:child xmlns="urn:default" xmlns:p="urn:p"><inner></inner></p:child>`
	if string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestExclusiveC14NExcludeExactNode(t *testing.T) {
	t.Parallel()
	root, err := parseXML([]byte(`<root><sig id="1"></sig><sig id="2"></sig></root>`), false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	sigs := childElements(root, "", "sig")
	if len(sigs) != 2 {
		t.Fatalf("expected 2 sigs")
	}
	got, err := CanonicalizeNode(root, "", sigs[0])
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	want := `<root><sig id="2"></sig></root>`
	if string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestXMLParserHardening(t *testing.T) {
	t.Parallel()
	valid := []struct {
		name          string
		xml           string
		allowComments bool
	}{
		{name: "xmldecl", xml: `<?xml version="1.0" encoding="UTF-8"?><a/>`, allowComments: false},
		{name: "predefined entities", xml: `<a x="&lt;&gt;&amp;&quot;&apos;">&lt;&amp;&gt;</a>`, allowComments: false},
		{name: "xml prefix", xml: `<a xml:lang="en"/>`, allowComments: false},
		{name: "comment allowed", xml: `<a><!-- comment --><b/></a>`, allowComments: true},
		{name: "pi-like text", xml: `<a>?xml</a>`, allowComments: false},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseXML([]byte(tc.xml), tc.allowComments); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	invalid := []struct {
		name          string
		xml           []byte
		allowComments bool
	}{
		{name: "empty", xml: nil},
		{name: "invalid utf8", xml: []byte{0xff, 0xfe}},
		{name: "nul", xml: []byte("<a>\x00</a>")},
		{name: "doctype", xml: []byte(`<!DOCTYPE a><a/>`)},
		{name: "doctype internal", xml: []byte(`<!DOCTYPE a [<!ENTITY x "y">]><a/>`)},
		{name: "entity decl", xml: []byte(`<a><!ENTITY x "y"></a>`)},
		{name: "element decl", xml: []byte(`<a><!ELEMENT x ANY></a>`)},
		{name: "attlist decl", xml: []byte(`<a><!ATTLIST x y CDATA #IMPLIED></a>`)},
		{name: "notation decl", xml: []byte(`<a><!NOTATION x SYSTEM "y"></a>`)},
		{name: "comment rejected", xml: []byte(`<a><!-- x --></a>`)},
		{name: "comment split nameid", xml: []byte(`<a>al<!-- x -->ice</a>`)},
		{name: "pi in body", xml: []byte(`<a><?pi x?></a>`)},
		{name: "xml stylesheet pi", xml: []byte(`<?xml-stylesheet href="x"?><a/>`)},
		{name: "xml decl not byte zero", xml: []byte(` <?xml version="1.0"?><a/>`)},
		{name: "second xml decl", xml: []byte(`<?xml version="1.0"?><?xml version="1.0"?><a/>`)},
		{name: "dup attr", xml: []byte(`<a x="1" x="2"/>`)},
		{name: "dup expanded attr", xml: []byte(`<a xmlns:p="urn:x" xmlns:q="urn:x" p:x="1" q:x="2"/>`)},
		{name: "unbound element prefix", xml: []byte(`<p:a/>`)},
		{name: "unbound attr prefix", xml: []byte(`<a p:x="1"/>`)},
		{name: "mismatched tags", xml: []byte(`<a></b>`)},
		{name: "trailing content", xml: []byte(`<a/>x`)},
		{name: "trailing element", xml: []byte(`<a/><b/>`)},
		{name: "unknown entity", xml: []byte(`<a>&bogus;</a>`)},
		{name: "unknown entity attr", xml: []byte(`<a x="&bogus;"/>`)},
		{name: "invalid char ref", xml: []byte(`<a>&#0;</a>`)},
		{name: "invalid char ref surrogate", xml: []byte(`<a>&#xD800;</a>`)},
		{name: "less than in attr", xml: []byte(`<a x="<"/>`)},
		{name: "cdata end in text", xml: []byte(`<a>]]></a>`)},
		{name: "missing attr value", xml: []byte(`<a x/>`)},
		{name: "missing attr equals", xml: []byte(`<a x "1"/>`)},
		{name: "unterminated comment allowed", xml: []byte(`<a><!-- x</a>`), allowComments: true},
		{name: "double hyphen comment", xml: []byte(`<a><!-- x -- y --></a>`), allowComments: true},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseXML(tc.xml, tc.allowComments); err == nil {
				t.Fatalf("expected error for %q", tc.name)
			}
		})
	}

	deep := strings.Repeat("<a>", MaxXMLDepth+1) + strings.Repeat("</a>", MaxXMLDepth+1)
	if _, err := parseXML([]byte(deep), false); err == nil {
		t.Fatalf("expected depth rejection")
	}
	var many strings.Builder
	many.WriteString("<r>")
	for i := 0; i < MaxXMLElements; i++ {
		many.WriteString("<a/>")
	}
	many.WriteString("</r>")
	if _, err := parseXML([]byte(many.String()), false); err == nil {
		t.Fatalf("expected element cap rejection")
	}
	var manyAttrs strings.Builder
	manyAttrs.WriteString("<r")
	for i := 0; i <= MaxXMLAttrs; i++ {
		fmt.Fprintf(&manyAttrs, ` a%d="1"`, i)
	}
	manyAttrs.WriteString("/>")
	if _, err := parseXML([]byte(manyAttrs.String()), false); err == nil {
		t.Fatalf("expected attr cap rejection")
	}
	oversized := append([]byte("<a>"), bytes.Repeat([]byte("x"), MaxXMLBytes)...)
	oversized = append(oversized, []byte("</a>")...)
	if _, err := parseXML(oversized, false); err == nil {
		t.Fatalf("expected size cap rejection")
	}
}

func TestXMLParserAttributeNormalization(t *testing.T) {
	t.Parallel()
	root, err := parseXML([]byte("<e a=\"line&#xD;&#xA;&#x9;tab&#x9;end\" b=\"lit&#x20;eral&#10;ref&#9;\" c=\"x\ttab\nline\r\nend\"/>"), false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := map[string]string{}
	for _, a := range root.attrs {
		got[a.Local] = a.Value
	}
	if got["a"] != "line\r\n\ttab\tend" {
		t.Fatalf("attr a normalization wrong: %q", got["a"])
	}
	if got["b"] != "lit eral\nref\t" {
		t.Fatalf("attr b normalization wrong: %q", got["b"])
	}
	if got["c"] != "x tab line end" {
		t.Fatalf("attr c normalization wrong: %q", got["c"])
	}
	textRoot, err := parseXML([]byte("<e>line1\r\nline2\rline3&#xD;</e>"), false)
	if err != nil {
		t.Fatalf("parse text: %v", err)
	}
	text, err := textRoot.textOnly()
	if err != nil {
		t.Fatalf("textOnly: %v", err)
	}
	if text != "line1\nline2\nline3\r" {
		t.Fatalf("text normalization wrong: %q", text)
	}
}

func TestDecodeAndInflateCaps(t *testing.T) {
	t.Parallel()
	if _, err := DecodeSAMLResponseBase64(strings.Repeat("A", MaxBase64Bytes+4)); err == nil {
		t.Fatalf("expected base64 cap rejection")
	}
	if _, err := DecodeSAMLResponseBase64("!!!"); err == nil {
		t.Fatalf("expected invalid base64 rejection")
	}
	valid := base64.StdEncoding.EncodeToString([]byte("<a/>"))
	raw, err := DecodeSAMLResponseBase64(valid)
	if err != nil || string(raw) != "<a/>" {
		t.Fatalf("unexpected decode: %v %q", err, raw)
	}
	var bomb bytes.Buffer
	zw, err := flate.NewWriter(&bomb, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate writer: %v", err)
	}
	if _, err := zw.Write(bytes.Repeat([]byte("a"), MaxInflatedBytes+1024)); err != nil {
		t.Fatalf("write bomb: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close bomb: %v", err)
	}
	if _, err := InflateSAMLMessage(bomb.Bytes()); err == nil {
		t.Fatalf("expected inflate cap rejection")
	}
	var okBuf bytes.Buffer
	zw2, _ := flate.NewWriter(&okBuf, flate.DefaultCompression)
	_, _ = zw2.Write([]byte("<a/>"))
	_ = zw2.Close()
	if out, err := InflateSAMLMessage(okBuf.Bytes()); err != nil || string(out) != "<a/>" {
		t.Fatalf("unexpected inflate: %v %q", err, out)
	}
}

func TestSigningInteropFlows(t *testing.T) {
	t.Parallel()
	rsaSigner := getRSASigner(t)
	ecdsaSigner := getECDSASigner(t)
	base := baseResponseXML(testNow)
	_, _, _, subjNOA, _ := baseTimes(testNow)
	subjTime, _ := parseSAMLTime(subjNOA)

	t.Run("rsa response signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_resp1", rsaSigner, "rsa-sha256")
		got := mustVerify(t, raw, newProvider(rsaSigner))
		if !got.ResponseSigned || got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
		if got.Subject != "alice@corp.example.com" || got.Email != "alice@corp.example.com" {
			t.Fatalf("unexpected subject/email: %q %q", got.Subject, got.Email)
		}
		if len(got.Groups) != 1 || got.Groups[0] != "members" || got.Role != models.SystemRoleMember {
			t.Fatalf("unexpected groups/role: %v %q", got.Groups, got.Role)
		}
		if got.Issuer != testIDPEntityID || got.AssertionID != "_assert1" || got.ResponseID != "_resp1" {
			t.Fatalf("unexpected ids: %+v", got)
		}
		if !got.ReplayExpiresAt.Equal(subjTime.Add(120 * time.Second)) {
			t.Fatalf("unexpected replay expiry: %v", got.ReplayExpiresAt)
		}
	})

	t.Run("rsa assertion signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		got := mustVerify(t, raw, newProvider(rsaSigner))
		if got.ResponseSigned || !got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
	})

	t.Run("rsa both signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		raw = signRaw(t, raw, "_resp1", rsaSigner, "rsa-sha256")
		got := mustVerify(t, raw, newProvider(rsaSigner))
		if !got.ResponseSigned || !got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
	})

	t.Run("ecdsa response signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_resp1", ecdsaSigner, "ecdsa-sha256")
		got := mustVerify(t, raw, newProvider(ecdsaSigner))
		if !got.ResponseSigned || got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
	})

	t.Run("ecdsa assertion signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", ecdsaSigner, "ecdsa-sha256")
		got := mustVerify(t, raw, newProvider(ecdsaSigner))
		if got.ResponseSigned || !got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
	})

	t.Run("ecdsa both signed", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", ecdsaSigner, "ecdsa-sha256")
		raw = signRaw(t, raw, "_resp1", ecdsaSigner, "ecdsa-sha256")
		got := mustVerify(t, raw, newProvider(ecdsaSigner))
		if !got.ResponseSigned || !got.AssertionSigned {
			t.Fatalf("unexpected signature flags: %v %v", got.ResponseSigned, got.AssertionSigned)
		}
	})

	t.Run("all signature algorithms", func(t *testing.T) {
		t.Parallel()
		for _, alg := range []string{"rsa-sha256", "rsa-sha384", "rsa-sha512"} {
			raw := signRaw(t, base, "_assert1", rsaSigner, alg)
			mustVerify(t, raw, newProvider(rsaSigner))
		}
		for _, alg := range []string{"ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512"} {
			raw := signRaw(t, base, "_assert1", ecdsaSigner, alg)
			mustVerify(t, raw, newProvider(ecdsaSigner))
		}
	})

	t.Run("additional fips ecdsa curves", func(t *testing.T) {
		t.Parallel()
		for _, curve := range []elliptic.Curve{elliptic.P384(), elliptic.P521()} {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate curve key: %v", err)
			}
			signer := makeTestSigner(t, key)
			raw := signRaw(t, base, "_assert1", signer, "ecdsa-sha256")
			mustVerify(t, raw, newProvider(signer))
		}
	})

	t.Run("pinned multiple certificate rotation", func(t *testing.T) {
		t.Parallel()
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		other := makeTestSigner(t, otherKey)
		p := newProvider(rsaSigner)
		p.IDPCertsPEM = string(other.certPEM) + string(rsaSigner.certPEM)
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		mustVerify(t, raw, p)
	})
}

func TestAntiWrappingRejections(t *testing.T) {
	t.Parallel()
	rsaSigner := getRSASigner(t)
	prov := newProvider(rsaSigner)
	base := baseResponseXML(testNow)
	issue, condNB, condNOA, subjNOA, authn := baseTimes(testNow)

	t.Run("unsigned", func(t *testing.T) {
		t.Parallel()
		mustVerifyErr(t, base, prov, ErrSAMLUnsigned)
	})

	t.Run("comment splitting in nameid and attribute", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `>alice@corp.example.com</saml:NameID>`, `>alice@<!--x-->corp.example.com</saml:NameID>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidXML)
		raw = strings.Replace(base, `<saml:AttributeValue>alice@corp.example.com</saml:AttributeValue>`, `<saml:AttributeValue>alice@<!--x-->corp.example.com</saml:AttributeValue>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidXML)
	})

	t.Run("duplicate sibling assertion", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<saml:Assertion ID="_assert2" Version="2.0" IssueInstant="`+issue+`"/></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("assertion wrapped in extensions", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "<saml:Assertion", "<samlp:Extensions><saml:Assertion", 1)
		raw = strings.Replace(raw, "</saml:Assertion>", "</saml:Assertion></samlp:Extensions>", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("nested assertion in advice", func(t *testing.T) {
		t.Parallel()
		outer := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="` + issue + `" Destination="` + testACSURL + `" InResponseTo="` + testRequestID + `"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_outer" Version="2.0" IssueInstant="` + issue + `"><saml:Advice><saml:Assertion ID="_assert1" Version="2.0" IssueInstant="` + issue + `"/></saml:Advice></saml:Assertion></samlp:Response>`
		mustVerifyErr(t, outer, prov, ErrSAMLWrappingDetected)
	})

	t.Run("duplicate id uppercase", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions ID="_assert1"/></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("duplicate id xml id", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions xml:id="_assert1"/></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("duplicate id id case", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions Id="_resp1"/></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("encrypted assertion anywhere", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<saml:EncryptedAssertion/></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("signature in extensions", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></samlp:Extensions></samlp:Response>`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("wrong root", func(t *testing.T) {
		t.Parallel()
		mustVerifyErr(t, `<saml:Foo xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`, prov, ErrSAMLWrappingDetected)
	})

	t.Run("empty response id", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `ID="_resp1"`, `ID=""`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLWrappingDetected)
	})

	t.Run("reference uri mismatch", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		raw = strings.Replace(raw, `URI="#_assert1"`, `URI="#_other"`, 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("unpinned keyinfo cert swap", func(t *testing.T) {
		t.Parallel()
		attackerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate attacker key: %v", err)
		}
		attacker := makeTestSigner(t, attackerKey)
		raw := signRaw(t, base, "_assert1", attacker, "ecdsa-sha256")
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("both signed tampered response", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		raw = signRaw(t, raw, "_resp1", rsaSigner, "rsa-sha256")
		raw = strings.Replace(raw, `NotBefore="`+condNB+`"`, `NotBefore="`+testNow.Add(-4*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		_, err := VerifySAMLResponse([]byte(raw), prov, newAuthnReq(), testNow)
		if err == nil {
			t.Fatalf("expected tampered response rejection")
		}
	})

	t.Run("tampered signature value", func(t *testing.T) {
		t.Parallel()
		raw := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")
		idx := strings.Index(raw, "<ds:SignatureValue>")
		if idx < 0 {
			t.Fatalf("missing signature value")
		}
		start := idx + len("<ds:SignatureValue>")
		b := []byte(raw)
		if b[start] == 'A' {
			b[start] = 'B'
		} else {
			b[start] = 'A'
		}
		mustVerifyErr(t, string(b), prov, ErrSAMLInvalidSignature)
	})

	_ = condNOA
	_ = subjNOA
	_ = authn
}

func TestSignatureHardening(t *testing.T) {
	t.Parallel()
	rsaSigner := getRSASigner(t)
	prov := newProvider(rsaSigner)
	base := baseResponseXML(testNow)
	signed := signRaw(t, base, "_assert1", rsaSigner, "rsa-sha256")

	t.Run("sha1 signature algorithm", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(signed, "rsa-sha256", "rsa-sha1", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("sha1 digest algorithm", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(signed, algDigestSHA256, "http://www.w3.org/2000/09/xmldsig#sha1", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("rejected signature algorithms", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"http://www.w3.org/2000/09/xmldsig#dsa-sha1",
			"http://www.w3.org/2000/09/xmldsig#hmac-sha1",
			"http://www.w3.org/2001/04/xmldsig-more#md5",
			"http://www.w3.org/2000/09/xmldsig#rsa-sha1",
		} {
			raw := strings.Replace(signed, algRSASHA256, bad, 1)
			mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
		}
	})

	t.Run("rejected digest algorithms", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"http://www.w3.org/2000/09/xmldsig#md5",
			algDigestSHA384,
			"urn:example:unknown",
		} {
			raw := strings.Replace(signed, algDigestSHA256, bad, 1)
			mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
		}
	})

	t.Run("wrong canonicalization method", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(signed, nsExcC14N, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("omitted c14n transform", func(t *testing.T) {
		t.Parallel()
		second := fmt.Sprintf(`<ds:Transform Algorithm="%s"></ds:Transform>`, nsExcC14N)
		if !strings.Contains(signed, second) {
			t.Fatalf("fixture missing c14n transform: %s", signed)
		}
		raw := strings.Replace(signed, second, "", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})

	t.Run("xpath transform", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(signed, nsExcC14N, "http://www.w3.org/TR/1999/REC-xpath-19991116", 1)
		mustVerifyErr(t, raw, prov, ErrSAMLInvalidSignature)
	})
}

func TestClaimValidation(t *testing.T) {
	t.Parallel()
	rsaSigner := getRSASigner(t)
	prov := newProvider(rsaSigner)
	base := baseResponseXML(testNow)
	issue, condNB, condNOA, subjNOA, authn := baseTimes(testNow)

	verifySignedAssertion := func(t *testing.T, raw string, provider models.SAMLProvider) *VerifiedAssertion {
		t.Helper()
		signed := signRaw(t, raw, "_assert1", rsaSigner, "rsa-sha256")
		got, err := VerifySAMLResponse([]byte(signed), provider, newAuthnReq(), testNow)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return got
	}
	verifySignedAssertionErr := func(t *testing.T, raw string, provider models.SAMLProvider, want error) {
		t.Helper()
		signed := signRaw(t, raw, "_assert1", rsaSigner, "rsa-sha256")
		mustVerifyErr(t, signed, provider, want)
	}

	t.Run("response issuer optional", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "<saml:Issuer>"+testIDPEntityID+"</saml:Issuer>", "", 1)
		verifySignedAssertion(t, raw, prov)
	})

	t.Run("response issuer wrong", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "<saml:Issuer>"+testIDPEntityID+"</saml:Issuer>", "<saml:Issuer>https://evil.example.com</saml:Issuer>", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidIssuer)
	})

	t.Run("assertion issuer wrong", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, "<saml:Issuer>"+testIDPEntityID+"</saml:Issuer>", "", 1)
		raw = strings.Replace(raw, "<saml:Issuer>"+testIDPEntityID+"</saml:Issuer>", "<saml:Issuer>https://evil.example.com</saml:Issuer>", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidIssuer)
	})

	t.Run("response destination mismatch", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `Destination="`+testACSURL+`"`, `Destination="https://evil.example.com/acs"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLDestinationMismatch)
	})

	t.Run("response inresponseTo mismatch", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `InResponseTo="`+testRequestID+`"`, `InResponseTo="_other"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInResponseToMismatch)
	})

	t.Run("response unsolicited empty inresponseTo", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `InResponseTo="`+testRequestID+`"`, `InResponseTo=""`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInResponseToMismatch)
	})

	t.Run("subject recipient mismatch", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `Recipient="`+testACSURL+`"`, `Recipient="https://evil.example.com/acs"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLRecipientMismatch)
	})

	t.Run("subject inresponseTo mismatch", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `Recipient="`+testACSURL+`" InResponseTo="`+testRequestID+`"`, `Recipient="`+testACSURL+`" InResponseTo="_other"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInResponseToMismatch)
	})

	t.Run("status not success", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, statusSuccess, "urn:oasis:names:tc:SAML:2.0:status:Requester", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidStatus)
	})

	t.Run("duplicate status code", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<samlp:StatusCode Value="`+statusSuccess+`"/>`, `<samlp:StatusCode Value="`+statusSuccess+`"/><samlp:StatusCode Value="`+statusSuccess+`"/>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidStatus)
	})

	t.Run("expired conditions", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `NotOnOrAfter="`+condNOA+`"`, `NotOnOrAfter="`+testNow.Add(-5*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLExpired)
	})

	t.Run("expired subject confirmation", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `NotOnOrAfter="`+subjNOA+`"`, `NotOnOrAfter="`+testNow.Add(-5*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLExpired)
	})

	t.Run("future conditions notbefore", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `NotBefore="`+condNB+`"`, `NotBefore="`+testNow.Add(10*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLNotYetValid)
	})

	t.Run("future issue instant", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+issue+`"`, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+testNow.Add(10*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLNotYetValid)
	})

	t.Run("future authn instant", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:AuthnStatement AuthnInstant="`+authn+`"`, `<saml:AuthnStatement AuthnInstant="`+testNow.Add(10*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLNotYetValid)
	})

	t.Run("total lifetime over 24h conditions", func(t *testing.T) {
		t.Parallel()
		oldIssue := issue
		newIssue := testNow.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
		newNOA := testNow.Add(23 * time.Hour).UTC().Format(time.RFC3339)
		raw := strings.Replace(base, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+oldIssue+`"`, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+newIssue+`"`, 1)
		raw = strings.Replace(raw, `NotOnOrAfter="`+condNOA+`"`, `NotOnOrAfter="`+newNOA+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidLifetime)
	})

	t.Run("remaining lifetime over 24h conditions", func(t *testing.T) {
		t.Parallel()
		oldIssue := issue
		newIssue := testNow.Add(60 * time.Second).UTC().Format(time.RFC3339)
		newNOA := testNow.Add(24*time.Hour + 60*time.Second).UTC().Format(time.RFC3339)
		raw := strings.Replace(base, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+oldIssue+`"`, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+newIssue+`"`, 1)
		raw = strings.Replace(raw, `NotOnOrAfter="`+condNOA+`"`, `NotOnOrAfter="`+newNOA+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidLifetime)
	})

	t.Run("total lifetime over 24h subject", func(t *testing.T) {
		t.Parallel()
		oldIssue := issue
		newIssue := testNow.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
		newSubj := testNow.Add(23 * time.Hour).UTC().Format(time.RFC3339)
		raw := strings.Replace(base, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+oldIssue+`"`, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+newIssue+`"`, 1)
		raw = strings.Replace(raw, `NotOnOrAfter="`+subjNOA+`"`, `NotOnOrAfter="`+newSubj+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidLifetime)
	})

	t.Run("remaining lifetime subject", func(t *testing.T) {
		t.Parallel()
		oldIssue := issue
		newIssue := testNow.Add(60 * time.Second).UTC().Format(time.RFC3339)
		newSubj := testNow.Add(24*time.Hour + 60*time.Second).UTC().Format(time.RFC3339)
		raw := strings.Replace(base, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+oldIssue+`"`, `<saml:Assertion ID="_assert1" Version="2.0" IssueInstant="`+newIssue+`"`, 1)
		raw = strings.Replace(raw, `NotOnOrAfter="`+subjNOA+`"`, `NotOnOrAfter="`+newSubj+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidLifetime)
	})

	t.Run("missing authn statement", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:AuthnStatement AuthnInstant="`+authn+`" SessionIndex="_sess1"/>`, "", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLNoAuthnStatement)
	})

	t.Run("expired session", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `SessionIndex="_sess1"`, `SessionIndex="_sess1" SessionNotOnOrAfter="`+testNow.Add(-5*time.Minute).UTC().Format(time.RFC3339)+`"`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLExpired)
	})

	t.Run("missing nameid", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:NameID Format="`+defaultNameIDFormat+`">alice@corp.example.com</saml:NameID>`, "", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidNameID)
	})

	t.Run("duplicate nameid", func(t *testing.T) {
		t.Parallel()
		nameID := `<saml:NameID Format="` + defaultNameIDFormat + `">alice@corp.example.com</saml:NameID>`
		raw := strings.Replace(base, nameID, nameID+nameID, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidNameID)
	})

	t.Run("whitespace nameid", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `>alice@corp.example.com</saml:NameID>`, `>   </saml:NameID>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidNameID)
	})

	t.Run("non bearer confirmation", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, confirmBearer, "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidAssertion)
	})

	t.Run("missing conditions", func(t *testing.T) {
		t.Parallel()
		start := strings.Index(base, "<saml:Conditions")
		end := strings.Index(base, "</saml:Conditions>")
		if start < 0 || end < 0 {
			t.Fatalf("fixture missing conditions")
		}
		raw := base[:start] + base[end+len("</saml:Conditions>"):]
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidAssertion)
	})

	t.Run("audience mismatch", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:Audience>`+testSPEntityID+`</saml:Audience>`, `<saml:Audience>https://evil.example.com</saml:Audience>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidAudience)
	})

	t.Run("missing audience restriction", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:AudienceRestriction><saml:Audience>`+testSPEntityID+`</saml:Audience></saml:AudienceRestriction>`, "", 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidAudience)
	})

	t.Run("multi audience restriction and failure", func(t *testing.T) {
		t.Parallel()
		extra := `<saml:AudienceRestriction><saml:Audience>https://other.example.com</saml:Audience></saml:AudienceRestriction>`
		raw := strings.Replace(base, `</saml:Conditions>`, extra+`</saml:Conditions>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidAudience)
	})

	t.Run("multi audience restriction all match", func(t *testing.T) {
		t.Parallel()
		extra := `<saml:AudienceRestriction><saml:Audience>` + testSPEntityID + `</saml:Audience></saml:AudienceRestriction>`
		raw := strings.Replace(base, `</saml:Conditions>`, extra+`</saml:Conditions>`, 1)
		verifySignedAssertion(t, raw, prov)
	})

	t.Run("conflicting email attributes", func(t *testing.T) {
		t.Parallel()
		extra := `<saml:Attribute Name="email"><saml:AttributeValue>bob@corp.example.com</saml:AttributeValue></saml:Attribute>`
		raw := strings.Replace(base, `</saml:AttributeStatement>`, extra+`</saml:AttributeStatement>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLConflictEmail)
	})

	t.Run("duplicate identical email attributes", func(t *testing.T) {
		t.Parallel()
		extra := `<saml:Attribute Name="email"><saml:AttributeValue>alice@corp.example.com</saml:AttributeValue></saml:Attribute>`
		raw := strings.Replace(base, `</saml:AttributeStatement>`, extra+`</saml:AttributeStatement>`, 1)
		verifySignedAssertion(t, raw, prov)
	})

	t.Run("conflicting nameid email", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:NameID Format="`+defaultNameIDFormat+`">alice@corp.example.com</saml:NameID>`, `<saml:NameID Format="`+defaultNameIDFormat+`">bob@corp.example.com</saml:NameID>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLConflictEmail)
	})

	t.Run("missing email", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:Attribute Name="email"><saml:AttributeValue>alice@corp.example.com</saml:AttributeValue></saml:Attribute>`, "", 1)
		raw = strings.Replace(raw, `>alice@corp.example.com</saml:NameID>`, `>alice-opaque</saml:NameID>`, 1)
		verifySignedAssertionErr(t, raw, prov, ErrSAMLInvalidEmail)
	})

	t.Run("role precedence admin over viewer", func(t *testing.T) {
		t.Parallel()
		raw := strings.Replace(base, `<saml:AttributeValue>members</saml:AttributeValue></saml:Attribute>`, `<saml:AttributeValue>viewers</saml:AttributeValue><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute>`, 1)
		got := verifySignedAssertion(t, raw, prov)
		if got.Role != models.SystemRoleAdmin {
			t.Fatalf("expected admin, got %q", got.Role)
		}
	})

	t.Run("role owner mapping rejected", func(t *testing.T) {
		t.Parallel()
		p := prov
		p.RoleMappings = map[string]string{"members": "owner"}
		p.DefaultRole = ""
		verifySignedAssertionErr(t, base, p, ErrSAMLRoleDenied)
	})

	t.Run("role owner mapping falls back to default", func(t *testing.T) {
		t.Parallel()
		p := prov
		p.RoleMappings = map[string]string{"members": "owner"}
		p.DefaultRole = "viewer"
		got := verifySignedAssertion(t, base, p)
		if got.Role != models.SystemRoleViewer {
			t.Fatalf("expected viewer fallback, got %q", got.Role)
		}
	})

	t.Run("default role fallback", func(t *testing.T) {
		t.Parallel()
		p := prov
		p.RoleMappings = map[string]string{"admins": "admin"}
		p.DefaultRole = "viewer"
		got := verifySignedAssertion(t, base, p)
		if got.Role != models.SystemRoleViewer {
			t.Fatalf("expected viewer, got %q", got.Role)
		}
	})

	t.Run("domain matching", func(t *testing.T) {
		t.Parallel()
		p := prov
		p.AllowedDomains = []string{"corp.example.com"}
		rawSub := strings.ReplaceAll(base, "alice@corp.example.com", "alice@sub.corp.example.com")
		verifySignedAssertionErr(t, rawSub, p, ErrSAMLDomainNotAllowed)
		p.AllowedDomains = []string{".corp.example.com"}
		verifySignedAssertion(t, rawSub, p)
		rawEvil := strings.ReplaceAll(base, "alice@corp.example.com", "alice@evilcorp.com")
		p.AllowedDomains = []string{"corp.com"}
		verifySignedAssertionErr(t, rawEvil, p, ErrSAMLDomainNotAllowed)
		p.AllowedDomains = []string{".corp.com"}
		verifySignedAssertionErr(t, rawEvil, p, ErrSAMLDomainNotAllowed)
		p.AllowedDomains = nil
		verifySignedAssertion(t, rawEvil, p)
	})
}

func TestEmailDomainAllowed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		email   string
		allowed []string
		want    bool
	}{
		{"alice@corp.com", []string{"corp.com"}, true},
		{"alice@sub.corp.com", []string{"corp.com"}, false},
		{"alice@sub.corp.com", []string{".corp.com"}, true},
		{"alice@a.b.corp.com", []string{".corp.com"}, true},
		{"alice@evilcorp.com", []string{"corp.com"}, false},
		{"alice@evilcorp.com", []string{".corp.com"}, false},
		{"alice@corp.com", nil, true},
		{"not-an-email", []string{"corp.com"}, false},
	}
	for _, tc := range cases {
		if got := EmailDomainAllowed(tc.email, tc.allowed); got != tc.want {
			t.Fatalf("EmailDomainAllowed(%q, %v) = %v want %v", tc.email, tc.allowed, got, tc.want)
		}
	}
}

func TestAuthnRequestAndMetadata(t *testing.T) {
	t.Parallel()
	rsaSigner := getRSASigner(t)
	prov := newProvider(rsaSigner)

	t.Run("authn request redirect binding", func(t *testing.T) {
		built, err := BuildAuthnRequestAt(prov, testACSURL, "relay-state-1", testNow)
		if err != nil {
			t.Fatalf("BuildAuthnRequest: %v", err)
		}
		if !strings.HasPrefix(built.RequestID, "_vf_") || len(built.RequestID) != len("_vf_")+32 {
			t.Fatalf("unexpected request id %q", built.RequestID)
		}
		for _, c := range built.RequestID[4:] {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Fatalf("request id not hex: %q", built.RequestID)
			}
		}
		if built.Binding != "redirect" || built.RelayState != "relay-state-1" {
			t.Fatalf("unexpected build result: %+v", built)
		}
		u, err := url.Parse(built.RedirectURL)
		if err != nil {
			t.Fatalf("parse redirect url: %v", err)
		}
		q := u.Query()
		if q.Get("SAMLRequest") == "" || q.Get("RelayState") != "relay-state-1" {
			t.Fatalf("missing query params: %s", built.RedirectURL)
		}
		deflated, err := DecodeSAMLRequestRedirect(q.Get("SAMLRequest"))
		if err != nil {
			t.Fatalf("decode redirect request: %v", err)
		}
		root, err := parseXML(deflated, false)
		if err != nil {
			t.Fatalf("parse authn request: %v", err)
		}
		if root.ns != nsSAMLProtocol || root.local != "AuthnRequest" {
			t.Fatalf("unexpected root %s:%s", root.ns, root.local)
		}
		id, _ := root.attr("ID")
		if id != built.RequestID {
			t.Fatalf("id mismatch %q %q", id, built.RequestID)
		}
		dest, _ := root.attr("Destination")
		if dest != testIDPSSOURL {
			t.Fatalf("destination mismatch %q", dest)
		}
		acs, _ := root.attr("AssertionConsumerServiceURL")
		if acs != testACSURL {
			t.Fatalf("acs mismatch %q", acs)
		}
		issuer := childElements(root, nsSAMLAssertion, "Issuer")
		if len(issuer) != 1 {
			t.Fatalf("missing issuer")
		}
		issuerText, _ := issuer[0].textOnly()
		if issuerText != testSPEntityID {
			t.Fatalf("issuer mismatch %q", issuerText)
		}
		rawPost, err := base64.StdEncoding.DecodeString(built.SAMLRequest)
		if err != nil || string(rawPost) != string(deflated) {
			t.Fatalf("post form xml mismatch")
		}
	})

	t.Run("authn request post binding", func(t *testing.T) {
		p := prov
		p.IDPSSOBinding = "post"
		built, err := BuildAuthnRequestAt(p, testACSURL, "state", testNow)
		if err != nil {
			t.Fatalf("BuildAuthnRequestAt: %v", err)
		}
		if built.Binding != "post" || built.PostURL != testIDPSSOURL {
			t.Fatalf("unexpected binding %+v", built)
		}
		if built.PostFields["SAMLRequest"] != built.SAMLRequest || built.PostFields["RelayState"] != "state" {
			t.Fatalf("unexpected post fields %v", built.PostFields)
		}
		raw, err := base64.StdEncoding.DecodeString(built.PostFields["SAMLRequest"])
		if err != nil {
			t.Fatalf("decode post: %v", err)
		}
		if _, err := parseXML(raw, false); err != nil {
			t.Fatalf("parse post xml: %v", err)
		}
	})

	t.Run("authn request relay state limit", func(t *testing.T) {
		if _, err := BuildAuthnRequestAt(prov, testACSURL, strings.Repeat("x", 81), testNow); !errors.Is(err, ErrSAMLAuthnRequest) {
			t.Fatalf("expected relay state error, got %v", err)
		}
		if _, err := BuildAuthnRequestAt(prov, testACSURL, strings.Repeat("x", 80), testNow); err != nil {
			t.Fatalf("expected 80 byte relay state allowed: %v", err)
		}
	})

	t.Run("build sp metadata", func(t *testing.T) {
		meta, err := BuildSPMetadata(testSPEntityID, testACSURL, "")
		if err != nil {
			t.Fatalf("BuildSPMetadata: %v", err)
		}
		root, err := parseXML(meta, false)
		if err != nil {
			t.Fatalf("parse sp metadata: %v", err)
		}
		if root.ns != nsSAMLMetadata || root.local != "EntityDescriptor" {
			t.Fatalf("unexpected metadata root")
		}
		entityID, _ := root.attr("entityID")
		if entityID != testSPEntityID {
			t.Fatalf("entityID mismatch %q", entityID)
		}
		spNodes := childElements(root, nsSAMLMetadata, "SPSSODescriptor")
		if len(spNodes) != 1 {
			t.Fatalf("missing sp descriptor")
		}
		acs := childElements(spNodes[0], nsSAMLMetadata, "AssertionConsumerService")
		if len(acs) != 1 {
			t.Fatalf("missing acs")
		}
		loc, _ := acs[0].attr("Location")
		binding, _ := acs[0].attr("Binding")
		if loc != testACSURL || binding != bindingURIHTTPPost {
			t.Fatalf("unexpected acs %q %q", loc, binding)
		}
		nf := childElements(spNodes[0], nsSAMLMetadata, "NameIDFormat")
		if len(nf) != 1 {
			t.Fatalf("missing nameid format")
		}
		nfText, _ := nf[0].textOnly()
		if nfText != defaultNameIDFormat {
			t.Fatalf("unexpected nameid format %q", nfText)
		}
		if _, err := BuildSPMetadata("", testACSURL, ""); !errors.Is(err, ErrSAMLInvalidConfig) {
			t.Fatalf("expected empty entity id rejection, got %v", err)
		}
		if _, err := BuildSPMetadata(testSPEntityID, "ftp://bad/acs", ""); err == nil {
			t.Fatalf("expected invalid acs url rejection")
		}
	})

	t.Run("parse idp metadata", func(t *testing.T) {
		block, _ := pem.Decode(rsaSigner.certPEM)
		certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
		meta := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s"><!-- comment allowed --><md:IDPSSODescriptor protocolSupportEnumeration="%s"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>invalid</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>%s</md:NameIDFormat><md:SingleSignOnService Binding="%s" Location="https://idp.example.com/sso"/><md:SingleSignOnService Binding="%s" Location="https://idp.example.com/sso-post"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
			nsSAMLMetadata, nsDSig, testIDPEntityID, nsSAMLProtocol, certB64, defaultNameIDFormat, bindingURIHTTPRedirect, bindingURIHTTPPost)
		parsed, err := ParseIDPMetadata([]byte(meta))
		if err != nil {
			t.Fatalf("ParseIDPMetadata: %v", err)
		}
		if parsed.EntityID != testIDPEntityID || parsed.SSOURL != "https://idp.example.com/sso" || parsed.Binding != "redirect" {
			t.Fatalf("unexpected parsed metadata %+v", parsed)
		}
		if parsed.RedirectURL != "https://idp.example.com/sso" || parsed.PostURL != "https://idp.example.com/sso-post" {
			t.Fatalf("unexpected binding urls %+v", parsed)
		}
		if parsed.IDPSSOURL != parsed.SSOURL || parsed.IDPCertsPEM != parsed.CertificatesPEM || parsed.SSOBinding != "redirect" {
			t.Fatalf("alias mismatch %+v", parsed)
		}
		if _, err := parsePinnedPublicKeys(parsed.CertificatesPEM); err != nil {
			t.Fatalf("parsed certs invalid: %v", err)
		}
		if parsed.NameIDFormat != defaultNameIDFormat {
			t.Fatalf("unexpected nameid format %q", parsed.NameIDFormat)
		}
	})

	t.Run("parse idp metadata post only", func(t *testing.T) {
		block, _ := pem.Decode(rsaSigner.certPEM)
		certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
		meta := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s"><md:IDPSSODescriptor><md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="%s" Location="https://idp.example.com/sso-post"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
			nsSAMLMetadata, nsDSig, testIDPEntityID, certB64, bindingURIHTTPPost)
		parsed, err := ParseIDPMetadata([]byte(meta))
		if err != nil {
			t.Fatalf("ParseIDPMetadata: %v", err)
		}
		if parsed.Binding != "post" || parsed.SSOURL != "https://idp.example.com/sso-post" {
			t.Fatalf("unexpected metadata %+v", parsed)
		}
	})

	t.Run("parse idp metadata rejects dangerous inputs", func(t *testing.T) {
		block, _ := pem.Decode(rsaSigner.certPEM)
		certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
		template := func(url string, cert string, decl string) string {
			return decl + fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s"><md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="%s" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
				nsSAMLMetadata, nsDSig, testIDPEntityID, cert, bindingURIHTTPRedirect, url)
		}
		if _, err := ParseIDPMetadata([]byte(template("https://idp.example.com/sso", certB64, `<!DOCTYPE x>`))); err == nil {
			t.Fatalf("expected doctype rejection")
		}
		if _, err := ParseIDPMetadata([]byte(template("ftp://idp.example.com/sso", certB64, ""))); err == nil {
			t.Fatalf("expected ftp sso rejection")
		}
		if _, err := ParseIDPMetadata([]byte(template("http://169.254.169.254/latest", certB64, ""))); err == nil {
			t.Fatalf("expected metadata ip sso rejection")
		}
		if _, err := ParseIDPMetadata([]byte(template("https://idp.example.com/sso", "not-base64!!", ""))); err == nil {
			t.Fatalf("expected invalid cert rejection")
		}
		if _, err := ParseIDPMetadata([]byte(template("https://idp.example.com/sso", base64.StdEncoding.EncodeToString([]byte("not-der")), ""))); err == nil {
			t.Fatalf("expected invalid der rejection")
		}
		noCert := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" entityID="%s"><md:IDPSSODescriptor><md:SingleSignOnService Binding="%s" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`, nsSAMLMetadata, testIDPEntityID, bindingURIHTTPRedirect)
		if _, err := ParseIDPMetadata([]byte(noCert)); err == nil {
			t.Fatalf("expected missing cert rejection")
		}
	})

	t.Run("validate provider and metadata round trip", func(t *testing.T) {
		if err := ValidateProviderConfig(prov); err != nil {
			t.Fatalf("valid provider rejected: %v", err)
		}
		block, _ := pem.Decode(rsaSigner.certPEM)
		certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
		meta := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s"><md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>%s</md:NameIDFormat><md:SingleSignOnService Binding="%s" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
			nsSAMLMetadata, nsDSig, testIDPEntityID, certB64, defaultNameIDFormat, bindingURIHTTPRedirect, testIDPSSOURL)
		parsed, err := ParseIDPMetadata([]byte(meta))
		if err != nil {
			t.Fatalf("parse metadata: %v", err)
		}
		roundTrip := prov
		roundTrip.IDPEntityID = parsed.EntityID
		roundTrip.IDPSSOURL = parsed.SSOURL
		roundTrip.IDPSSOBinding = parsed.Binding
		roundTrip.IDPCertsPEM = parsed.CertificatesPEM
		roundTrip.NameIDFormat = parsed.NameIDFormat
		if err := ValidateProviderConfig(roundTrip); err != nil {
			t.Fatalf("round trip provider invalid: %v", err)
		}
		if _, err := BuildAuthnRequestAt(roundTrip, testACSURL, "", testNow); err != nil {
			t.Fatalf("round trip authn request failed: %v", err)
		}
	})

	t.Run("validate provider rejects invalid configs", func(t *testing.T) {
		bad := []struct {
			name string
			edit func(*models.SAMLProvider)
		}{
			{"empty sp", func(p *models.SAMLProvider) { p.SPEntityID = "" }},
			{"empty idp", func(p *models.SAMLProvider) { p.IDPEntityID = "" }},
			{"bad sso scheme", func(p *models.SAMLProvider) { p.IDPSSOURL = "ftp://idp.example.com/sso" }},
			{"userinfo sso", func(p *models.SAMLProvider) { p.IDPSSOURL = "https://user@idp.example.com/sso" }},
			{"metadata sso", func(p *models.SAMLProvider) { p.IDPSSOURL = "http://169.254.169.254/latest" }},
			{"bad binding", func(p *models.SAMLProvider) { p.IDPSSOBinding = "artifact" }},
			{"bad cert", func(p *models.SAMLProvider) { p.IDPCertsPEM = "not a pem" }},
			{"owner role mapping", func(p *models.SAMLProvider) { p.RoleMappings = map[string]string{"admins": "owner"} }},
			{"bad role mapping", func(p *models.SAMLProvider) { p.RoleMappings = map[string]string{"admins": "superuser"} }},
			{"owner default role", func(p *models.SAMLProvider) { p.DefaultRole = "owner" }},
			{"bad domain rule", func(p *models.SAMLProvider) { p.AllowedDomains = []string{"a@b.com"} }},
			{"negative skew", func(p *models.SAMLProvider) { p.ClockSkewSeconds = -1 }},
			{"large skew", func(p *models.SAMLProvider) { p.ClockSkewSeconds = 301 }},
		}
		for _, tc := range bad {
			p := prov
			tc.edit(&p)
			if err := ValidateProviderConfig(p); err == nil {
				t.Fatalf("expected invalid config rejection for %s", tc.name)
			}
		}
	})
}

func TestClockSkewExplicitZeroAndDefaults(t *testing.T) {
	t.Parallel()
	if got := clockSkewDuration(models.SAMLProvider{ClockSkewSeconds: 0}); got != 0 {
		t.Fatalf("explicit zero skew = %v, want 0", got)
	}
	if got := clockSkewDuration(models.SAMLProvider{ClockSkewSeconds: -5}); got != 120*time.Second {
		t.Fatalf("negative skew = %v, want 120s default", got)
	}
	if got := clockSkewDuration(models.SAMLProvider{ClockSkewSeconds: 301}); got != 300*time.Second {
		t.Fatalf("large skew = %v, want 300s clamp", got)
	}

	rsaSigner := getRSASigner(t)
	base := baseResponseXML(testNow)
	_, condNB, _, _, _ := baseTimes(testNow)
	raw := strings.Replace(base, `NotBefore="`+condNB+`"`, `NotBefore="`+testNow.Add(time.Second).UTC().Format(time.RFC3339)+`"`, 1)
	signed := signRaw(t, raw, "_assert1", rsaSigner, "rsa-sha256")

	zero := newProvider(rsaSigner)
	zero.ClockSkewSeconds = 0
	mustVerifyErr(t, signed, zero, ErrSAMLNotYetValid)

	defaulted := newProvider(rsaSigner)
	defaulted.ClockSkewSeconds = 120
	mustVerify(t, signed, defaulted)

	negative := newProvider(rsaSigner)
	negative.ClockSkewSeconds = -1
	mustVerify(t, signed, negative)

	clamped := newProvider(rsaSigner)
	clamped.ClockSkewSeconds = 500
	mustVerify(t, signed, clamped)
}

func TestC14NBudgetCaps(t *testing.T) {
	t.Parallel()
	root, err := parseXML([]byte(`<a/>`), false)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	var prefixes strings.Builder
	for i := 0; i < MaxInclusivePrefixes; i++ {
		if i > 0 {
			prefixes.WriteByte(' ')
		}
		fmt.Fprintf(&prefixes, "p%d", i)
	}
	if _, err := CanonicalizeNode(root, prefixes.String(), nil); err != nil {
		t.Fatalf("inclusive prefixes at cap rejected: %v", err)
	}
	tooMany := prefixes.String() + " p64"
	if _, err := CanonicalizeNode(root, tooMany, nil); err == nil {
		t.Fatal("expected inclusive prefix cap rejection")
	}

	largeXML := "<r><![CDATA[" + strings.Repeat("<", 300000) + "]]></r>"
	bigRoot, err := parseXML([]byte(largeXML), false)
	if err != nil {
		t.Fatalf("parse large root: %v", err)
	}
	if _, err := CanonicalizeNode(bigRoot, "", nil); err == nil {
		t.Fatal("expected canonical output byte cap rejection")
	}
}
