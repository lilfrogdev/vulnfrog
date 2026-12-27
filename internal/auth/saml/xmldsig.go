package saml

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

const (
	nsDSig    = "http://www.w3.org/2000/09/xmldsig#"
	nsExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#"

	algEnvelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

	algRSASHA256   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algRSASHA384   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	algRSASHA512   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	algECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	algECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	algECDSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"

	algDigestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	algDigestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	algDigestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

type sigAlgSpec struct {
	kind string
	hash crypto.Hash
}

func lookupSignatureAlgorithm(alg string) (sigAlgSpec, bool) {
	switch alg {
	case algRSASHA256:
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA256}, true
	case algRSASHA384:
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA384}, true
	case algRSASHA512:
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA512}, true
	case algECDSASHA256:
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA256}, true
	case algECDSASHA384:
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA384}, true
	case algECDSASHA512:
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA512}, true
	default:
		return sigAlgSpec{}, false
	}
}

func resolveSignAlgorithm(alg string) (sigAlgSpec, string, bool) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "rsa-sha256", "rs256":
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA256}, algRSASHA256, true
	case "rsa-sha384", "rs384":
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA384}, algRSASHA384, true
	case "rsa-sha512", "rs512":
		return sigAlgSpec{kind: "rsa", hash: crypto.SHA512}, algRSASHA512, true
	case "ecdsa-sha256", "es256":
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA256}, algECDSASHA256, true
	case "ecdsa-sha384", "es384":
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA384}, algECDSASHA384, true
	case "ecdsa-sha512", "es512":
		return sigAlgSpec{kind: "ecdsa", hash: crypto.SHA512}, algECDSASHA512, true
	default:
		spec, ok := lookupSignatureAlgorithm(alg)
		return spec, alg, ok
	}
}

func lookupDigestAlgorithm(alg string) (crypto.Hash, bool) {
	switch alg {
	case algDigestSHA256:
		return crypto.SHA256, true
	case algDigestSHA384:
		return crypto.SHA384, true
	case algDigestSHA512:
		return crypto.SHA512, true
	default:
		return 0, false
	}
}

func resolveDigestAlgorithm(alg string) (string, crypto.Hash, bool) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "sha256", "sha-256":
		return algDigestSHA256, crypto.SHA256, true
	case "sha384", "sha-384":
		return algDigestSHA384, crypto.SHA384, true
	case "sha512", "sha-512":
		return algDigestSHA512, crypto.SHA512, true
	default:
		h, ok := lookupDigestAlgorithm(alg)
		return alg, h, ok
	}
}

func digestAlgorithmForHash(h crypto.Hash) (string, bool) {
	switch h {
	case crypto.SHA256:
		return algDigestSHA256, true
	case crypto.SHA384:
		return algDigestSHA384, true
	case crypto.SHA512:
		return algDigestSHA512, true
	default:
		return "", false
	}
}

func newDigestHash(h crypto.Hash) (hash.Hash, error) {
	switch h {
	case crypto.SHA256:
		return sha256.New(), nil
	case crypto.SHA384:
		return sha512.New384(), nil
	case crypto.SHA512:
		return sha512.New(), nil
	default:
		return nil, fmt.Errorf("%w: unsupported hash", ErrSAMLInvalidSignature)
	}
}

func isFIPSECDSACurve(c elliptic.Curve) bool {
	if c == nil {
		return false
	}
	p := c.Params()
	if p == nil {
		return false
	}
	switch p.Name {
	case "P-256":
		return p.BitSize == 256
	case "P-384":
		return p.BitSize == 384
	case "P-521":
		return p.BitSize == 521
	default:
		return false
	}
}

func validateCertPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 {
			return fmt.Errorf("%w: rsa key must be at least 2048 bits", ErrSAMLInvalidConfig)
		}
		return nil
	case *ecdsa.PublicKey:
		if k == nil || !isFIPSECDSACurve(k.Curve) {
			return fmt.Errorf("%w: unsupported ecdsa curve", ErrSAMLInvalidConfig)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported public key type", ErrSAMLInvalidConfig)
	}
}

func parsePinnedPublicKeys(certsPEM string) ([]crypto.PublicKey, error) {
	if strings.TrimSpace(certsPEM) == "" || len(certsPEM) > 256<<10 {
		return nil, fmt.Errorf("%w: certificates required", ErrSAMLInvalidConfig)
	}
	rest := []byte(certsPEM)
	var keys []crypto.PublicKey
	for {
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 {
			break
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: invalid certificate pem", ErrSAMLInvalidConfig)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid certificate", ErrSAMLInvalidConfig)
		}
		if err := validateCertPublicKey(cert.PublicKey); err != nil {
			return nil, err
		}
		keys = append(keys, cert.PublicKey)
		rest = remaining
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: certificates required", ErrSAMLInvalidConfig)
	}
	return keys, nil
}

func checkGlobalIDUniqueness(root *xmlNode) error {
	seen := make(map[string]bool)
	return walkElements(root, func(n *xmlNode) error {
		for _, a := range n.attrs {
			if strings.EqualFold(a.Local, "id") {
				if seen[a.Value] {
					return fmt.Errorf("%w: duplicate id value", ErrSAMLWrappingDetected)
				}
				seen[a.Value] = true
			}
		}
		return nil
	})
}

func collectElements(root *xmlNode, ns, local string) []*xmlNode {
	var out []*xmlNode
	_ = walkElements(root, func(n *xmlNode) error {
		if n.ns == ns && n.local == local {
			out = append(out, n)
		}
		return nil
	})
	return out
}

func decodeBase64Text(s string, maxBytes int) ([]byte, error) {
	if len(s) > maxBytes*2+1024 {
		return nil, fmt.Errorf("%w: base64 value too large", ErrSAMLInvalidSignature)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	clean := b.String()
	if clean == "" || len(clean) > maxBytes*2+4 {
		return nil, fmt.Errorf("%w: empty or oversized base64", ErrSAMLInvalidSignature)
	}
	out, err := base64.StdEncoding.Strict().DecodeString(clean)
	if err != nil {
		if !strings.Contains(clean, "=") {
			out, err = base64.RawStdEncoding.Strict().DecodeString(clean)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64", ErrSAMLInvalidSignature)
		}
	}
	if len(out) > maxBytes {
		return nil, fmt.Errorf("%w: base64 decoded value too large", ErrSAMLInvalidSignature)
	}
	return out, nil
}

func elementChildren(n *xmlNode) []*xmlNode {
	var out []*xmlNode
	for _, c := range n.children {
		if c.kind == xmlElementNode {
			out = append(out, c)
		}
	}
	return out
}

func readInclusivePrefixList(parent *xmlNode) (string, error) {
	kids := elementChildren(parent)
	if len(kids) == 0 {
		return "", nil
	}
	if len(kids) != 1 || kids[0].ns != nsExcC14N || kids[0].local != "InclusiveNamespaces" {
		return "", fmt.Errorf("%w: invalid c14n parameters", ErrSAMLInvalidSignature)
	}
	if len(elementChildren(kids[0])) != 0 {
		return "", fmt.Errorf("%w: invalid inclusive namespaces", ErrSAMLInvalidSignature)
	}
	prefixList := ""
	if v, ok := kids[0].attr("PrefixList"); ok {
		prefixList = v
	}
	if _, err := parseInclusivePrefixList(prefixList); err != nil {
		return "", fmt.Errorf("%w: invalid inclusive prefix list", ErrSAMLInvalidSignature)
	}
	return prefixList, nil
}

func verifyElementSignature(parent *xmlNode, sig *xmlNode, parentID string, keys []crypto.PublicKey) error {
	if parent == nil || sig == nil || sig.parent != parent || parentID == "" {
		return fmt.Errorf("%w: invalid signature placement", ErrSAMLWrappingDetected)
	}
	for _, c := range elementChildren(sig) {
		if c.ns != nsDSig {
			return fmt.Errorf("%w: unexpected signature child", ErrSAMLInvalidSignature)
		}
		switch c.local {
		case "SignedInfo", "SignatureValue", "KeyInfo":
		default:
			return fmt.Errorf("%w: unexpected signature child", ErrSAMLInvalidSignature)
		}
	}
	signedInfos := childElements(sig, nsDSig, "SignedInfo")
	sigValues := childElements(sig, nsDSig, "SignatureValue")
	if len(signedInfos) != 1 || len(sigValues) != 1 {
		return fmt.Errorf("%w: invalid signature structure", ErrSAMLInvalidSignature)
	}
	if len(childElements(sig, nsDSig, "KeyInfo")) > 1 {
		return fmt.Errorf("%w: duplicate keyinfo", ErrSAMLInvalidSignature)
	}
	signedInfo := signedInfos[0]
	sigValueNode := sigValues[0]
	if len(elementChildren(sigValueNode)) != 0 {
		return fmt.Errorf("%w: invalid signature value", ErrSAMLInvalidSignature)
	}
	siKids := elementChildren(signedInfo)
	if len(siKids) != 3 ||
		siKids[0].ns != nsDSig || siKids[0].local != "CanonicalizationMethod" ||
		siKids[1].ns != nsDSig || siKids[1].local != "SignatureMethod" ||
		siKids[2].ns != nsDSig || siKids[2].local != "Reference" {
		return fmt.Errorf("%w: invalid signedinfo structure", ErrSAMLInvalidSignature)
	}
	c14nNode := siKids[0]
	sigMethodNode := siKids[1]
	refNode := siKids[2]
	if len(elementChildren(c14nNode)) > 1 {
		return fmt.Errorf("%w: invalid canonicalization method", ErrSAMLInvalidSignature)
	}
	c14nAlg, ok := c14nNode.attr("Algorithm")
	if !ok || c14nAlg != nsExcC14N {
		return fmt.Errorf("%w: unsupported canonicalization method", ErrSAMLInvalidSignature)
	}
	c14nInclusive, err := readInclusivePrefixList(c14nNode)
	if err != nil {
		return err
	}
	if len(elementChildren(sigMethodNode)) != 0 {
		return fmt.Errorf("%w: invalid signature method", ErrSAMLInvalidSignature)
	}
	sigMethodAlg, ok := sigMethodNode.attr("Algorithm")
	if !ok {
		return fmt.Errorf("%w: missing signature method", ErrSAMLInvalidSignature)
	}
	spec, ok := lookupSignatureAlgorithm(sigMethodAlg)
	if !ok {
		return fmt.Errorf("%w: unsupported signature method", ErrSAMLInvalidSignature)
	}
	uri, ok := refNode.attr("URI")
	if !ok || uri != "#"+parentID {
		return fmt.Errorf("%w: reference uri mismatch", ErrSAMLInvalidSignature)
	}
	refKids := elementChildren(refNode)
	if len(refKids) != 3 ||
		refKids[0].ns != nsDSig || refKids[0].local != "Transforms" ||
		refKids[1].ns != nsDSig || refKids[1].local != "DigestMethod" ||
		refKids[2].ns != nsDSig || refKids[2].local != "DigestValue" {
		return fmt.Errorf("%w: invalid reference structure", ErrSAMLInvalidSignature)
	}
	transformsNode := refKids[0]
	digestMethodNode := refKids[1]
	digestValueNode := refKids[2]
	transforms := elementChildren(transformsNode)
	if len(transforms) != 2 ||
		transforms[0].ns != nsDSig || transforms[0].local != "Transform" ||
		transforms[1].ns != nsDSig || transforms[1].local != "Transform" {
		return fmt.Errorf("%w: invalid transforms", ErrSAMLInvalidSignature)
	}
	envAlg, ok := transforms[0].attr("Algorithm")
	if !ok || envAlg != algEnvelopedSignature {
		return fmt.Errorf("%w: unsupported first transform", ErrSAMLInvalidSignature)
	}
	if len(elementChildren(transforms[0])) != 0 {
		return fmt.Errorf("%w: unexpected enveloped transform child", ErrSAMLInvalidSignature)
	}
	c14nTransformAlg, ok := transforms[1].attr("Algorithm")
	if !ok || c14nTransformAlg != nsExcC14N {
		return fmt.Errorf("%w: unsupported second transform", ErrSAMLInvalidSignature)
	}
	transformInclusive, err := readInclusivePrefixList(transforms[1])
	if err != nil {
		return err
	}
	if len(elementChildren(digestMethodNode)) != 0 {
		return fmt.Errorf("%w: invalid digest method", ErrSAMLInvalidSignature)
	}
	digestAlg, ok := digestMethodNode.attr("Algorithm")
	if !ok {
		return fmt.Errorf("%w: missing digest method", ErrSAMLInvalidSignature)
	}
	digestHash, ok := lookupDigestAlgorithm(digestAlg)
	if !ok {
		return fmt.Errorf("%w: unsupported digest method", ErrSAMLInvalidSignature)
	}
	if len(elementChildren(digestValueNode)) != 0 {
		return fmt.Errorf("%w: invalid digest value", ErrSAMLInvalidSignature)
	}
	digestText, err := digestValueNode.textOnly()
	if err != nil {
		return fmt.Errorf("%w: invalid digest value", ErrSAMLInvalidSignature)
	}
	expectedDigest, err := decodeBase64Text(digestText, digestHash.Size())
	if err != nil {
		return err
	}
	digestInput, err := CanonicalizeNode(parent, transformInclusive, sig)
	if err != nil {
		return fmt.Errorf("%w: canonicalization failed", ErrSAMLInvalidSignature)
	}
	h, err := newDigestHash(digestHash)
	if err != nil {
		return err
	}
	h.Write(digestInput)
	actualDigest := h.Sum(nil)
	if len(expectedDigest) != len(actualDigest) || subtle.ConstantTimeCompare(expectedDigest, actualDigest) != 1 {
		return fmt.Errorf("%w: digest mismatch", ErrSAMLInvalidSignature)
	}
	signedInfoInput, err := CanonicalizeNode(signedInfo, c14nInclusive, nil)
	if err != nil {
		return fmt.Errorf("%w: signedinfo canonicalization failed", ErrSAMLInvalidSignature)
	}
	sigText, err := sigValueNode.textOnly()
	if err != nil {
		return fmt.Errorf("%w: invalid signature value", ErrSAMLInvalidSignature)
	}
	sigBytes, err := decodeBase64Text(sigText, 32<<10)
	if err != nil {
		return err
	}
	sigHash, err := newDigestHash(spec.hash)
	if err != nil {
		return err
	}
	sigHash.Write(signedInfoInput)
	signedDigest := sigHash.Sum(nil)
	for _, key := range keys {
		switch spec.kind {
		case "rsa":
			pub, ok := key.(*rsa.PublicKey)
			if !ok || pub == nil || pub.N == nil || pub.N.BitLen() < 2048 {
				continue
			}
			if rsa.VerifyPKCS1v15(pub, spec.hash, signedDigest, sigBytes) == nil {
				return nil
			}
		case "ecdsa":
			pub, ok := key.(*ecdsa.PublicKey)
			if !ok || pub == nil || !isFIPSECDSACurve(pub.Curve) {
				continue
			}
			byteLen := (pub.Curve.Params().BitSize + 7) / 8
			if len(sigBytes) != 2*byteLen {
				continue
			}
			r := new(big.Int).SetBytes(sigBytes[:byteLen])
			s := new(big.Int).SetBytes(sigBytes[byteLen:])
			if r.Sign() <= 0 || s.Sign() <= 0 {
				continue
			}
			if ecdsa.Verify(pub, signedDigest, r, s) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: signature verification failed", ErrSAMLInvalidSignature)
}

func verifyDocumentSignatures(response, assertion *xmlNode, keys []crypto.PublicKey) (bool, bool, error) {
	respSigs := childElements(response, nsDSig, "Signature")
	assertSigs := childElements(assertion, nsDSig, "Signature")
	if len(respSigs) > 1 || len(assertSigs) > 1 {
		return false, false, fmt.Errorf("%w: duplicate signature", ErrSAMLWrappingDetected)
	}
	allSigs := collectElements(response, nsDSig, "Signature")
	allowed := len(respSigs) + len(assertSigs)
	if len(allSigs) != allowed {
		return false, false, fmt.Errorf("%w: signature in disallowed location", ErrSAMLWrappingDetected)
	}
	if allowed == 0 {
		return false, false, ErrSAMLUnsigned
	}
	responseSigned := false
	assertionSigned := false
	if len(respSigs) == 1 {
		respID, ok := response.attr("ID")
		if !ok || respID == "" {
			return false, false, fmt.Errorf("%w: missing response id", ErrSAMLWrappingDetected)
		}
		if err := verifyElementSignature(response, respSigs[0], respID, keys); err != nil {
			return false, false, err
		}
		responseSigned = true
	}
	if len(assertSigs) == 1 {
		assertID, ok := assertion.attr("ID")
		if !ok || assertID == "" {
			return false, false, fmt.Errorf("%w: missing assertion id", ErrSAMLWrappingDetected)
		}
		if err := verifyElementSignature(assertion, assertSigs[0], assertID, keys); err != nil {
			return false, false, err
		}
		assertionSigned = true
	}
	return responseSigned, assertionSigned, nil
}

func makeElem(prefix, local, ns string) *xmlNode {
	qname := local
	if prefix != "" {
		qname = prefix + ":" + local
	}
	return &xmlNode{kind: xmlElementNode, prefix: prefix, local: local, ns: ns, qname: qname}
}

func addElem(parent *xmlNode, prefix, local, ns string) *xmlNode {
	child := makeElem(prefix, local, ns)
	parent.appendChild(child)
	return child
}

func addTextElem(parent *xmlNode, prefix, local, ns, text string) *xmlNode {
	child := addElem(parent, prefix, local, ns)
	child.appendChild(&xmlNode{kind: xmlTextNode, text: text})
	return child
}

func setAttrValue(n *xmlNode, local, value string) {
	for i := range n.attrs {
		if n.attrs[i].NS == "" && n.attrs[i].Local == local {
			n.attrs[i].Value = value
			return
		}
	}
	n.attrs = append(n.attrs, xmlAttr{Local: local, QName: local, Value: value})
}

func setNSDecl(n *xmlNode, prefix, uri string) {
	if n.nsDecls == nil {
		n.nsDecls = make(map[string]string)
	}
	n.nsDecls[prefix] = uri
}

func findElementByID(root *xmlNode, id string) *xmlNode {
	var found *xmlNode
	count := 0
	_ = walkElements(root, func(n *xmlNode) error {
		for _, a := range n.attrs {
			if strings.EqualFold(a.Local, "id") && a.Value == id {
				found = n
				count++
				break
			}
		}
		return nil
	})
	if count != 1 {
		return nil
	}
	return found
}

func SignNodeForTest(parent *xmlNode, key crypto.Signer, sigAlg string, certPEM ...[]byte) (*xmlNode, error) {
	spec, uri, ok := resolveSignAlgorithm(sigAlg)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported signing algorithm", ErrSAMLInvalidSignature)
	}
	digestAlg, ok := digestAlgorithmForHash(spec.hash)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported digest algorithm", ErrSAMLInvalidSignature)
	}
	var cert []byte
	if len(certPEM) > 0 {
		cert = certPEM[0]
	}
	return signNode(parent, key, spec, uri, digestAlg, cert)
}

func SignNodeWithDigestForTest(parent *xmlNode, key crypto.Signer, sigAlg, digestAlg string, certPEM ...[]byte) (*xmlNode, error) {
	spec, uri, ok := resolveSignAlgorithm(sigAlg)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported signing algorithm", ErrSAMLInvalidSignature)
	}
	digestURI, _, ok := resolveDigestAlgorithm(digestAlg)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported digest algorithm", ErrSAMLInvalidSignature)
	}
	var cert []byte
	if len(certPEM) > 0 {
		cert = certPEM[0]
	}
	return signNode(parent, key, spec, uri, digestURI, cert)
}

func signNode(parent *xmlNode, key crypto.Signer, spec sigAlgSpec, sigAlgURI, digestAlgURI string, certPEM []byte) (*xmlNode, error) {
	if parent == nil || parent.kind != xmlElementNode {
		return nil, fmt.Errorf("%w: signing parent required", ErrSAMLInvalidSignature)
	}
	if key == nil {
		return nil, fmt.Errorf("%w: signing key required", ErrSAMLInvalidSignature)
	}
	parentID, ok := parent.attr("ID")
	if !ok || parentID == "" {
		return nil, fmt.Errorf("%w: signing parent requires ID", ErrSAMLInvalidSignature)
	}
	switch spec.kind {
	case "rsa":
		pub, ok := key.Public().(*rsa.PublicKey)
		if !ok || pub.N == nil || pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%w: rsa key must be at least 2048 bits", ErrSAMLInvalidSignature)
		}
	case "ecdsa":
		pub, ok := key.Public().(*ecdsa.PublicKey)
		if !ok || !isFIPSECDSACurve(pub.Curve) {
			return nil, fmt.Errorf("%w: unsupported ecdsa curve", ErrSAMLInvalidSignature)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported key type", ErrSAMLInvalidSignature)
	}
	digestHash, ok := lookupDigestAlgorithm(digestAlgURI)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported digest algorithm", ErrSAMLInvalidSignature)
	}
	sig := makeElem("ds", "Signature", nsDSig)
	setNSDecl(sig, "ds", nsDSig)
	signedInfo := addElem(sig, "ds", "SignedInfo", nsDSig)
	c14nMethod := addElem(signedInfo, "ds", "CanonicalizationMethod", nsDSig)
	setAttrValue(c14nMethod, "Algorithm", nsExcC14N)
	sigMethod := addElem(signedInfo, "ds", "SignatureMethod", nsDSig)
	setAttrValue(sigMethod, "Algorithm", sigAlgURI)
	ref := addElem(signedInfo, "ds", "Reference", nsDSig)
	setAttrValue(ref, "URI", "#"+parentID)
	transforms := addElem(ref, "ds", "Transforms", nsDSig)
	envTransform := addElem(transforms, "ds", "Transform", nsDSig)
	setAttrValue(envTransform, "Algorithm", algEnvelopedSignature)
	c14nTransform := addElem(transforms, "ds", "Transform", nsDSig)
	setAttrValue(c14nTransform, "Algorithm", nsExcC14N)
	digestMethod := addElem(ref, "ds", "DigestMethod", nsDSig)
	setAttrValue(digestMethod, "Algorithm", digestAlgURI)
	digestValue := addTextElem(ref, "ds", "DigestValue", nsDSig, "")
	sigValue := addTextElem(sig, "ds", "SignatureValue", nsDSig, "")
	if len(certPEM) > 0 {
		block, _ := pem.Decode(certPEM)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: invalid cert pem", ErrSAMLInvalidSignature)
		}
		keyInfo := addElem(sig, "ds", "KeyInfo", nsDSig)
		x509Data := addElem(keyInfo, "ds", "X509Data", nsDSig)
		addTextElem(x509Data, "ds", "X509Certificate", nsDSig, base64.StdEncoding.EncodeToString(block.Bytes))
	}
	digestInput, err := CanonicalizeNode(parent, "", sig)
	if err != nil {
		return nil, err
	}
	h, err := newDigestHash(digestHash)
	if err != nil {
		return nil, err
	}
	h.Write(digestInput)
	digestValue.children = []*xmlNode{{kind: xmlTextNode, text: base64.StdEncoding.EncodeToString(h.Sum(nil)), parent: digestValue}}
	signedInfoInput, err := CanonicalizeNode(signedInfo, "", nil)
	if err != nil {
		return nil, err
	}
	sigHash, err := newDigestHash(spec.hash)
	if err != nil {
		return nil, err
	}
	sigHash.Write(signedInfoInput)
	signedDigest := sigHash.Sum(nil)
	var rawSig []byte
	switch spec.kind {
	case "rsa":
		rsaKey := key.(*rsa.PrivateKey)
		rawSig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, spec.hash, signedDigest)
		if err != nil {
			return nil, err
		}
	case "ecdsa":
		ecKey := key.(*ecdsa.PrivateKey)
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, signedDigest)
		if err != nil {
			return nil, err
		}
		byteLen := (ecKey.Curve.Params().BitSize + 7) / 8
		rawSig = make([]byte, 2*byteLen)
		r.FillBytes(rawSig[:byteLen])
		s.FillBytes(rawSig[byteLen:])
	}
	sigValue.children = []*xmlNode{{kind: xmlTextNode, text: base64.StdEncoding.EncodeToString(rawSig), parent: sigValue}}
	sig.parent = parent
	parent.children = append([]*xmlNode{sig}, parent.children...)
	return sig, nil
}

func SignXML(rawXML []byte, targetID string, key crypto.Signer, sigAlg string, certPEM ...[]byte) ([]byte, error) {
	root, err := parseXML(rawXML, false)
	if err != nil {
		return nil, err
	}
	target := root
	if targetID != "" {
		target = findElementByID(root, targetID)
		if target == nil {
			return nil, fmt.Errorf("%w: target id not found", ErrSAMLInvalidSignature)
		}
	}
	if _, err := SignNodeForTest(target, key, sigAlg, certPEM...); err != nil {
		return nil, err
	}
	return serializeXML(root)
}
