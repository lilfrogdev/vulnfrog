package saml

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	fuzzIdPSignerOnce sync.Once
	fuzzIdPSigner     *testSigner
	fuzzIdPSignerErr  error
)

func fuzzECDSASigner(tb testing.TB) *testSigner {
	tb.Helper()
	fuzzIdPSignerOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			fuzzIdPSignerErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "fuzz-idp"},
			NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			fuzzIdPSignerErr = err
			return
		}
		fuzzIdPSigner = &testSigner{
			key:     key,
			certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		}
	})
	if fuzzIdPSignerErr != nil {
		tb.Fatalf("fuzz ECDSA signer: %v", fuzzIdPSignerErr)
	}
	return fuzzIdPSigner
}

func FuzzSAMLXMLDOM(f *testing.F) {
	signer := fuzzECDSASigner(f)
	provider := newProvider(signer)
	req := newAuthnReq()
	now := testNow
	base := baseResponseXML(now)
	signedAssertion, err := SignXML([]byte(base), "_assert1", signer.key, "ecdsa-sha256", signer.certPEM)
	if err != nil {
		f.Fatalf("SignXML assertion: %v", err)
	}
	signedBoth, err := SignXML(signedAssertion, "_resp1", signer.key, "ecdsa-sha256", signer.certPEM)
	if err != nil {
		f.Fatalf("SignXML response: %v", err)
	}
	if _, err := VerifySAMLResponse(signedAssertion, provider, req, now); err != nil {
		f.Fatalf("signed assertion fixture invalid: %v", err)
	}
	if _, err := VerifySAMLResponse(signedBoth, provider, req, now); err != nil {
		f.Fatalf("signed response fixture invalid: %v", err)
	}

	deep := strings.Repeat("<a>", MaxXMLDepth+1) + strings.Repeat("</a>", MaxXMLDepth+1)
	var manyElements strings.Builder
	manyElements.WriteString("<r>")
	for i := 0; i < MaxXMLElements; i++ {
		manyElements.WriteString("<a/>")
	}
	manyElements.WriteString("</r>")
	var manyAttrs strings.Builder
	manyAttrs.WriteString("<r")
	for i := 0; i <= MaxXMLAttrs; i++ {
		fmt.Fprintf(&manyAttrs, ` a%d="1"`, i)
	}
	manyAttrs.WriteString("/>")

	commentNameID := strings.Replace(base, ">alice@corp.example.com</saml:NameID>", ">alice@<!--x-->corp.example.com</saml:NameID>", 1)
	commentRef := strings.Replace(string(signedAssertion), `<ds:Reference`, `<!--x--><ds:Reference`, 1)
	commentSig := strings.Replace(string(signedBoth), `<ds:SignatureValue`, `<!--x--><ds:SignatureValue`, 1)
	dupAssertID := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions ID="_assert1"/></samlp:Response>`, 1)
	dupRespID := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions Id="_resp1"/></samlp:Response>`, 1)
	dupXMLID := strings.Replace(base, "</samlp:Response>", `<samlp:Extensions xml:id="_assert1"/></samlp:Response>`, 1)

	f.Add([]byte(base))
	f.Add(signedAssertion)
	f.Add(signedBoth)
	f.Add([]byte(dupAssertID))
	f.Add([]byte(dupRespID))
	f.Add([]byte(dupXMLID))
	f.Add([]byte(commentNameID))
	f.Add([]byte(commentRef))
	f.Add([]byte(commentSig))
	f.Add([]byte(`<!DOCTYPE a><a/>`))
	f.Add([]byte(`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`))
	f.Add([]byte(`<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`))
	f.Add([]byte(`<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>`))
	f.Add([]byte(`<a><!ENTITY x "y"></a>`))
	f.Add([]byte(deep))
	f.Add([]byte(manyElements.String()))
	f.Add([]byte(manyAttrs.String()))
	f.Add([]byte{0x3c, 0x61, 0x3e, 0xff, 0xfe, 0x3c, 0x2f, 0x61, 0x3e})
	f.Add([]byte(`<a><b`))
	f.Add([]byte(`<a`))
	f.Add([]byte(`<a x=1/>`))
	f.Add([]byte(`<a x/>`))
	f.Add([]byte(`<a x="1" x="2"/>`))
	f.Add([]byte(`<a><![CDATA[hello <world> & more]]></a>`))
	f.Add([]byte(`<a><![CDATA[<!DOCTYPE a><!ENTITY x "y">]]></a>`))
	f.Add([]byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><!-- <!DOCTYPE x> --><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`))
	f.Add([]byte(`<a><?pi data?></a>`))
	f.Add([]byte(`<?xml-stylesheet href="x"?><a/>`))
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><a/>`))
	f.Add([]byte(`<a></b>`))
	f.Add([]byte(`<a/>`))
	f.Add([]byte(nil))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, rawXML []byte) {
		rootStrict, strictErr := parseXML(rawXML, false)
		if strictErr == nil && rootStrict == nil {
			t.Fatalf("parseXML(false) returned nil root without error")
		}
		_, metaErr := ParseIDPMetadata(rawXML)
		_, verifyErr := VerifySAMLResponse(rawXML, provider, req, now)

		stripped := stripXMLCDATAAndComments(rawXML)
		if bytes.Contains(stripped, []byte("<!DOCTYPE")) || bytes.Contains(stripped, []byte("<!ENTITY")) {
			if strictErr == nil {
				t.Fatalf("parseXML(false) accepted DOCTYPE/ENTITY input")
			}
			if metaErr == nil {
				t.Fatalf("ParseIDPMetadata accepted DOCTYPE/ENTITY input")
			}
			if verifyErr == nil {
				t.Fatalf("VerifySAMLResponse accepted DOCTYPE/ENTITY input")
			}
		}
	})
}

func stripXMLCDATAAndComments(raw []byte) []byte {
	return stripXMLDelims(stripXMLDelims(raw, "<![CDATA[", "]]>"), "<!--", "-->")
}

func stripXMLDelims(raw []byte, openTag, closeTag string) []byte {
	var out bytes.Buffer
	rest := raw
	for {
		idx := bytes.Index(rest, []byte(openTag))
		if idx < 0 {
			out.Write(rest)
			return out.Bytes()
		}
		out.Write(rest[:idx])
		after := rest[idx+len(openTag):]
		end := bytes.Index(after, []byte(closeTag))
		if end < 0 {
			return out.Bytes()
		}
		rest = after[end+len(closeTag):]
	}
}

func TestSAMLXMLDOMFuzzRegressions(t *testing.T) {
	signer := fuzzECDSASigner(t)
	provider := newProvider(signer)
	req := newAuthnReq()
	now := testNow
	base := baseResponseXML(now)
	signedAssertion, err := SignXML([]byte(base), "_assert1", signer.key, "ecdsa-sha256", signer.certPEM)
	if err != nil {
		t.Fatalf("SignXML assertion: %v", err)
	}
	if _, err := VerifySAMLResponse(signedAssertion, provider, req, now); err != nil {
		t.Fatalf("signed assertion fixture invalid: %v", err)
	}

	dupCases := map[string]string{
		"dup_assert_id": strings.Replace(base, "</samlp:Response>", `<samlp:Extensions ID="_assert1"/></samlp:Response>`, 1),
		"dup_resp_id":   strings.Replace(base, "</samlp:Response>", `<samlp:Extensions Id="_resp1"/></samlp:Response>`, 1),
		"dup_xml_id":    strings.Replace(base, "</samlp:Response>", `<samlp:Extensions xml:id="_assert1"/></samlp:Response>`, 1),
	}
	for name, raw := range dupCases {
		_, err := VerifySAMLResponse([]byte(raw), provider, req, now)
		if !errors.Is(err, ErrSAMLWrappingDetected) {
			t.Fatalf("%s: got %v, want wrapping detected", name, err)
		}
	}

	nested := strings.Replace(base, "<saml:Assertion", "<samlp:Extensions><saml:Assertion", 1)
	nested = strings.Replace(nested, "</saml:Assertion>", "</saml:Assertion></samlp:Extensions>", 1)
	wrapCases := map[string]string{
		"comment_nameid": strings.Replace(base, ">alice@corp.example.com</saml:NameID>", ">alice@<!--x-->corp.example.com</saml:NameID>", 1),
		"comment_ref":    strings.Replace(string(signedAssertion), `<ds:Reference`, `<!--x--><ds:Reference`, 1),
		"comment_sig":    strings.Replace(string(signedAssertion), `<ds:SignatureValue`, `<!--x--><ds:SignatureValue`, 1),
	}
	for name, raw := range wrapCases {
		if _, err := VerifySAMLResponse([]byte(raw), provider, req, now); !errors.Is(err, ErrSAMLInvalidXML) && !errors.Is(err, ErrSAMLWrappingDetected) {
			t.Fatalf("%s: got %v, want invalid xml or wrapping", name, err)
		}
	}
	if _, err := VerifySAMLResponse([]byte(nested), provider, req, now); !errors.Is(err, ErrSAMLWrappingDetected) {
		t.Fatalf("nested_assert: got %v, want wrapping detected", err)
	}

	deep := strings.Repeat("<a>", MaxXMLDepth+1) + strings.Repeat("</a>", MaxXMLDepth+1)
	var manyElements strings.Builder
	manyElements.WriteString("<r>")
	for i := 0; i < MaxXMLElements; i++ {
		manyElements.WriteString("<a/>")
	}
	manyElements.WriteString("</r>")
	var manyAttrs strings.Builder
	manyAttrs.WriteString("<r")
	for i := 0; i <= MaxXMLAttrs; i++ {
		fmt.Fprintf(&manyAttrs, ` a%d="1"`, i)
	}
	manyAttrs.WriteString("/>")
	parseCases := map[string][]byte{
		"doctype":       []byte(`<!DOCTYPE a><a/>`),
		"doctype_int":   []byte(`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`),
		"xxe":           []byte(`<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`),
		"billion":       []byte(`<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>`),
		"entity_decl":   []byte(`<a><!ENTITY x "y"></a>`),
		"depth_bomb":    []byte(deep),
		"elements_bomb": []byte(manyElements.String()),
		"attrs_bomb":    []byte(manyAttrs.String()),
		"invalid_utf8":  {0x3c, 0x61, 0x3e, 0xff, 0xfe, 0x3c, 0x2f, 0x61, 0x3e},
		"truncated":     []byte(`<a><b`),
		"pi":            []byte(`<a><?pi data?></a>`),
	}
	for name, raw := range parseCases {
		if _, err := parseXML(raw, false); err == nil {
			t.Fatalf("%s: parseXML(false) accepted invalid input", name)
		}
		if _, err := parseXML(raw, true); err == nil {
			t.Fatalf("%s: parseXML(true) accepted invalid input", name)
		}
		if _, err := ParseIDPMetadata(raw); err == nil {
			t.Fatalf("%s: ParseIDPMetadata accepted invalid input", name)
		}
		if _, err := VerifySAMLResponse(raw, provider, req, now); err == nil {
			t.Fatalf("%s: VerifySAMLResponse accepted invalid input", name)
		}
	}
}
