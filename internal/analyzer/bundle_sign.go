package analyzer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	BundleSignatureVersion   = 1
	BundleSignatureAlg       = "ECDSA-P256-SHA256-DER"
	BundleSignatureDomain    = "vulnfrog/bundle/v1\x00"
	OfflineBundleMaxBytes    = offlineBundleMaxBytes
	OfflineBundleSigMaxBytes = 64 << 10
	OfflineBundleKeyMaxBytes = 64 << 10
)

type BundleManifest struct {
	Version      int    `json:"version"`
	Alg          string `json:"alg"`
	KeyID        string `json:"key_id"`
	SignedAt     string `json:"signed_at"`
	BundleSHA256 string `json:"bundle_sha256"`
}

type BundleSignatureEnvelope struct {
	Manifest  BundleManifest `json:"manifest"`
	Signature string         `json:"signature"`
}

type BundleLoadOptions struct {
	PublicKey        *ecdsa.PublicKey
	PublicKeyPath    string
	SignaturePath    string
	RequireSignature bool
}

type VerifiedBundle struct {
	Bundle       *OfflineBundle
	Manifest     *BundleManifest
	BundleSHA256 string
	Verified     bool
}

func DefaultBundleSignaturePath(bundlePath string) string {
	return bundlePath + ".sig"
}

func GenerateBundleKeyPair() (privPEM, pubPEM []byte, keyID string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate bundle key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal bundle private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal bundle public key: %w", err)
	}
	sum := sha256.Sum256(pubDER)
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, hex.EncodeToString(sum[:]), nil
}

func BundleKeyID(pub *ecdsa.PublicKey) (string, error) {
	if err := validateBundlePublicKey(pub); err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal bundle public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

func validateBundlePublicKey(pub *ecdsa.PublicKey) error {
	if pub == nil {
		return errors.New("bundle public key is nil")
	}
	if pub.Curve != elliptic.P256() {
		return errors.New("bundle public key must use curve P-256")
	}
	if pub.X == nil || pub.Y == nil {
		return errors.New("bundle public key coordinates are nil")
	}
	if _, err := pub.ECDH(); err != nil {
		return fmt.Errorf("invalid bundle public key: %w", err)
	}
	return nil
}

func decodeSinglePEMBlock(pemBytes []byte, label string) (*pem.Block, error) {
	trimmed := bytes.TrimSpace(pemBytes)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || !bytes.HasSuffix(trimmed, []byte("-----")) {
		return nil, fmt.Errorf("%s is not valid PEM", label)
	}
	if bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 || bytes.Count(trimmed, []byte("-----END ")) != 1 {
		return nil, fmt.Errorf("%s must contain a single PEM block", label)
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, fmt.Errorf("%s is not valid PEM", label)
	}
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("%s PEM block must not contain headers", label)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s has trailing data after PEM block", label)
	}
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN "+block.Type+"-----")) {
		return nil, fmt.Errorf("%s is not valid PEM", label)
	}
	return block, nil
}

func splitDERSequence(der []byte) ([]asn1.RawValue, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("invalid DER sequence")
	}
	var elems []asn1.RawValue
	for data := seq.Bytes; len(data) > 0; {
		var elem asn1.RawValue
		data, err = asn1.Unmarshal(data, &elem)
		if err != nil {
			return nil, errors.New("invalid DER sequence")
		}
		elems = append(elems, elem)
	}
	return elems, nil
}

func validateBundleSPKIDER(der []byte) error {
	elems, err := splitDERSequence(der)
	if err != nil || len(elems) != 2 {
		return errors.New("invalid DER SubjectPublicKeyInfo")
	}
	algElems, err := splitDERSequence(elems[0].FullBytes)
	if err != nil || len(algElems) != 2 {
		return errors.New("invalid DER AlgorithmIdentifier")
	}
	if elems[1].Class != asn1.ClassUniversal || elems[1].Tag != asn1.TagBitString || elems[1].IsCompound {
		return errors.New("invalid DER subjectPublicKey")
	}
	return nil
}

var (
	oidPublicKeyECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidNamedCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
)

func validateECPrivateKeyDER(der []byte, priv *ecdsa.PrivateKey) error {
	elems, err := splitDERSequence(der)
	if err != nil || len(elems) < 2 || len(elems) > 4 {
		return errors.New("invalid DER ECPrivateKey")
	}
	if elems[0].Class != asn1.ClassUniversal || elems[0].Tag != asn1.TagInteger || elems[0].IsCompound {
		return errors.New("invalid DER ECPrivateKey version")
	}
	var version int
	if rest, err := asn1.Unmarshal(elems[0].FullBytes, &version); err != nil || len(rest) != 0 || version != 1 {
		return errors.New("invalid DER ECPrivateKey version")
	}
	if elems[1].Class != asn1.ClassUniversal || elems[1].Tag != asn1.TagOctetString || elems[1].IsCompound {
		return errors.New("invalid DER ECPrivateKey privateKey")
	}
	stage := 0
	for _, elem := range elems[2:] {
		if elem.Class != asn1.ClassContextSpecific || !elem.IsCompound {
			return errors.New("invalid DER ECPrivateKey optional element")
		}
		var inner asn1.RawValue
		rest, err := asn1.Unmarshal(elem.Bytes, &inner)
		if err != nil || len(rest) != 0 {
			return errors.New("invalid DER ECPrivateKey optional element")
		}
		switch elem.Tag {
		case 0:
			if stage != 0 || inner.Class != asn1.ClassUniversal || inner.Tag != asn1.TagOID || inner.IsCompound {
				return errors.New("invalid DER ECPrivateKey parameters")
			}
			var curveOID asn1.ObjectIdentifier
			if oidRest, err := asn1.Unmarshal(inner.FullBytes, &curveOID); err != nil || len(oidRest) != 0 || !curveOID.Equal(oidNamedCurveP256) {
				return errors.New("invalid DER ECPrivateKey parameters")
			}
			stage = 1
		case 1:
			if stage > 1 || inner.Class != asn1.ClassUniversal || inner.Tag != asn1.TagBitString || inner.IsCompound {
				return errors.New("invalid DER ECPrivateKey publicKey")
			}
			var bs asn1.BitString
			if bsRest, err := asn1.Unmarshal(inner.FullBytes, &bs); err != nil || len(bsRest) != 0 || bs.BitLength%8 != 0 {
				return errors.New("invalid DER ECPrivateKey publicKey")
			}
			ecdhPub, err := priv.PublicKey.ECDH()
			if err != nil || !bytes.Equal(bs.Bytes, ecdhPub.Bytes()) {
				return errors.New("invalid DER ECPrivateKey publicKey")
			}
			stage = 2
		default:
			return errors.New("invalid DER ECPrivateKey optional element")
		}
	}
	return nil
}

func validatePKCS8PrivateKeyDER(der []byte, priv *ecdsa.PrivateKey) error {
	elems, err := splitDERSequence(der)
	if err != nil || len(elems) != 3 {
		return errors.New("invalid DER PKCS#8 PrivateKeyInfo")
	}
	if elems[0].Class != asn1.ClassUniversal || elems[0].Tag != asn1.TagInteger || elems[0].IsCompound {
		return errors.New("invalid DER PKCS#8 version")
	}
	var version int
	rest, err := asn1.Unmarshal(elems[0].FullBytes, &version)
	if err != nil || len(rest) != 0 || version != 0 {
		return errors.New("invalid DER PKCS#8 version")
	}
	algElems, err := splitDERSequence(elems[1].FullBytes)
	if err != nil || len(algElems) != 2 {
		return errors.New("invalid DER PKCS#8 AlgorithmIdentifier")
	}
	var algoOID, curveOID asn1.ObjectIdentifier
	if r, err := asn1.Unmarshal(algElems[0].FullBytes, &algoOID); err != nil || len(r) != 0 || !algoOID.Equal(oidPublicKeyECDSA) {
		return errors.New("invalid DER PKCS#8 AlgorithmIdentifier")
	}
	if r, err := asn1.Unmarshal(algElems[1].FullBytes, &curveOID); err != nil || len(r) != 0 || !curveOID.Equal(oidNamedCurveP256) {
		return errors.New("invalid DER PKCS#8 AlgorithmIdentifier")
	}
	if elems[2].Class != asn1.ClassUniversal || elems[2].Tag != asn1.TagOctetString || elems[2].IsCompound {
		return errors.New("invalid DER PKCS#8 privateKey")
	}
	return validateECPrivateKeyDER(elems[2].Bytes, priv)
}

func ParseBundlePublicKeyPEM(pemBytes []byte) (*ecdsa.PublicKey, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("bundle public key is empty")
	}
	if len(pemBytes) > OfflineBundleKeyMaxBytes {
		return nil, fmt.Errorf("bundle public key exceeds %d bytes", OfflineBundleKeyMaxBytes)
	}
	block, err := decodeSinglePEMBlock(pemBytes, "bundle public key")
	if err != nil {
		return nil, err
	}
	if block.Type != "PUBLIC KEY" {
		return nil, errors.New("bundle public key PEM block must be PUBLIC KEY")
	}
	if err := validateBundleSPKIDER(block.Bytes); err != nil {
		return nil, errors.New("parse bundle public key: invalid DER")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse bundle public key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("bundle public key must be ECDSA, got %T", parsed)
	}
	if err := validateBundlePublicKey(pub); err != nil {
		return nil, err
	}
	canonicalSPKI, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle public key: %w", err)
	}
	if !bytes.Equal(block.Bytes, canonicalSPKI) {
		return nil, errors.New("parse bundle public key: non-canonical DER")
	}
	return pub, nil
}

func LoadBundlePublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := readBoundedFile(path, OfflineBundleKeyMaxBytes)
	if err != nil {
		return nil, err
	}
	return ParseBundlePublicKeyPEM(data)
}

func ParseBundlePrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("bundle private key is empty")
	}
	if len(pemBytes) > OfflineBundleKeyMaxBytes {
		return nil, fmt.Errorf("bundle private key exceeds %d bytes", OfflineBundleKeyMaxBytes)
	}
	block, err := decodeSinglePEMBlock(pemBytes, "bundle private key")
	if err != nil {
		return nil, err
	}
	var priv *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse bundle private key: %w", err)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("bundle private key must be ECDSA, got %T", parsed)
		}
		if err := validateBundlePrivateKey(key); err != nil {
			return nil, err
		}
		if err := validatePKCS8PrivateKeyDER(block.Bytes, key); err != nil {
			return nil, errors.New("parse bundle private key: invalid PKCS#8 structure")
		}
		priv = key
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse bundle private key: %w", err)
		}
		if err := validateBundlePrivateKey(key); err != nil {
			return nil, err
		}
		if err := validateECPrivateKeyDER(block.Bytes, key); err != nil {
			return nil, errors.New("parse bundle private key: invalid DER")
		}
		priv = key
	case "EC PARAMETERS":
		return nil, errors.New("bundle private key PEM contains EC PARAMETERS; use PKCS#8 or generate with openssl ecparam -genkey -noout")
	default:
		return nil, errors.New("unsupported bundle private key PEM block type")
	}
	return priv, nil
}

func LoadBundlePrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := readBoundedFile(path, OfflineBundleKeyMaxBytes)
	if err != nil {
		return nil, err
	}
	return ParseBundlePrivateKeyPEM(data)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	file, err := openRegularFileReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func CanonicalBundleManifestBytes(m BundleManifest) ([]byte, error) {
	if m.Version != BundleSignatureVersion {
		return nil, fmt.Errorf("unsupported bundle signature version %d", m.Version)
	}
	if m.Alg != BundleSignatureAlg {
		return nil, errors.New("unsupported bundle signature algorithm")
	}
	if !isLowerHex64(m.KeyID) {
		return nil, errors.New("bundle manifest key_id must be 64 lowercase hex characters")
	}
	if !isCanonicalUTCRFC3339(m.SignedAt) {
		return nil, errors.New("bundle manifest signed_at must be canonical UTC RFC3339 seconds")
	}
	if !isLowerHex64(m.BundleSHA256) {
		return nil, errors.New("bundle manifest bundle_sha256 must be 64 lowercase hex characters")
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle manifest: %w", err)
	}
	return data, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCanonicalUTCRFC3339(s string) bool {
	if len(s) != 20 || !strings.HasSuffix(s, "Z") {
		return false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return false
	}
	return t.UTC().Format(time.RFC3339) == s
}

func validateBundlePrivateKey(priv *ecdsa.PrivateKey) error {
	if priv == nil {
		return errors.New("bundle private key is nil")
	}
	if priv.Curve != elliptic.P256() {
		return errors.New("bundle private key must use curve P-256")
	}
	if priv.D == nil || priv.D.Sign() <= 0 {
		return errors.New("invalid bundle private key scalar")
	}
	if err := validateBundlePublicKey(&priv.PublicKey); err != nil {
		return err
	}
	if _, err := priv.ECDH(); err != nil {
		return fmt.Errorf("invalid bundle private key: %w", err)
	}
	return nil
}

func SignOfflineBundleBytes(bundleData []byte, priv *ecdsa.PrivateKey, signedAt time.Time) ([]byte, *BundleSignatureEnvelope, error) {
	if len(bundleData) > OfflineBundleMaxBytes {
		return nil, nil, fmt.Errorf("offline bundle exceeds %d bytes", OfflineBundleMaxBytes)
	}
	if err := validateBundlePrivateKey(priv); err != nil {
		return nil, nil, err
	}
	keyID, err := BundleKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(bundleData)
	if signedAt.IsZero() {
		signedAt = time.Now().UTC()
	}
	manifest := BundleManifest{
		Version:      BundleSignatureVersion,
		Alg:          BundleSignatureAlg,
		KeyID:        keyID,
		SignedAt:     signedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		BundleSHA256: hex.EncodeToString(sum[:]),
	}
	canonical, err := CanonicalBundleManifestBytes(manifest)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(append([]byte(BundleSignatureDomain), canonical...))
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, nil, fmt.Errorf("sign bundle manifest: %w", err)
	}
	envelope := &BundleSignatureEnvelope{
		Manifest:  manifest,
		Signature: base64.StdEncoding.EncodeToString(sigDER),
	}
	envJSON, err := json.Marshal(envelope)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal bundle signature envelope: %w", err)
	}
	return envJSON, envelope, nil
}

func SignOfflineBundleFile(bundlePath string, priv *ecdsa.PrivateKey, signedAt time.Time) ([]byte, *BundleSignatureEnvelope, error) {
	data, err := readBoundedFile(bundlePath, OfflineBundleMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	if _, err := ParseOfflineBundle(data); err != nil {
		return nil, nil, err
	}
	return SignOfflineBundleBytes(data, priv, signedAt)
}

func ParseBundleSignatureEnvelope(sigData []byte) (*BundleSignatureEnvelope, []byte, error) {
	if len(sigData) == 0 {
		return nil, nil, errors.New("bundle signature is empty")
	}
	if len(sigData) > OfflineBundleSigMaxBytes {
		return nil, nil, fmt.Errorf("bundle signature exceeds %d bytes", OfflineBundleSigMaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(sigData))
	dec.UseNumber()
	env, err := parseBundleEnvelopeTokens(dec)
	if err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, nil, fmt.Errorf("bundle signature has trailing data: %w", err)
		}
		return nil, nil, errors.New("bundle signature has trailing data")
	}
	canonicalManifest, err := CanonicalBundleManifestBytes(env.Manifest)
	if err != nil {
		return nil, nil, err
	}
	if env.Signature == "" {
		return nil, nil, errors.New("bundle signature is empty")
	}
	if strings.ContainsAny(env.Signature, " \t\r\n") {
		return nil, nil, errors.New("bundle signature contains whitespace")
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(env.Signature)
	if err != nil {
		return nil, nil, fmt.Errorf("decode bundle signature: %w", err)
	}
	if len(sigBytes) == 0 {
		return nil, nil, errors.New("bundle signature is empty")
	}
	if base64.StdEncoding.EncodeToString(sigBytes) != env.Signature {
		return nil, nil, errors.New("bundle signature base64 is not canonical")
	}
	canonicalEnvelope := canonicalBundleEnvelopeBytes(canonicalManifest, env.Signature)
	if !bytes.Equal(bytes.Trim(sigData, " \t\r\n"), canonicalEnvelope) {
		return nil, nil, errors.New("bundle signature envelope is not canonical JSON")
	}
	return env, sigBytes, nil
}

func canonicalBundleEnvelopeBytes(canonicalManifest []byte, signature string) []byte {
	out := make([]byte, 0, len(canonicalManifest)+len(signature)+28)
	out = append(out, `{"manifest":`...)
	out = append(out, canonicalManifest...)
	out = append(out, `,"signature":"`...)
	out = append(out, signature...)
	out = append(out, `"}`...)
	return out
}

func parseBundleEnvelopeTokens(dec *json.Decoder) (*BundleSignatureEnvelope, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse bundle signature: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("bundle signature envelope must be a JSON object")
	}
	var env BundleSignatureEnvelope
	var haveManifest, haveSignature bool
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse bundle signature envelope: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("bundle signature envelope key must be a string")
		}
		switch key {
		case "manifest":
			if haveManifest {
				return nil, errors.New("duplicate manifest key in bundle signature envelope")
			}
			haveManifest = true
			manifest, err := parseBundleManifestTokens(dec)
			if err != nil {
				return nil, err
			}
			env.Manifest = manifest
		case "signature":
			if haveSignature {
				return nil, errors.New("duplicate signature key in bundle signature envelope")
			}
			haveSignature = true
			val, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("parse bundle signature: %w", err)
			}
			s, ok := val.(string)
			if !ok {
				return nil, errors.New("bundle signature value must be a string")
			}
			env.Signature = s
		default:
			return nil, errors.New("unknown key in bundle signature envelope")
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse bundle signature envelope: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, errors.New("bundle signature envelope is not properly closed")
	}
	if !haveManifest || !haveSignature {
		return nil, errors.New("bundle signature envelope is missing required keys")
	}
	return &env, nil
}

func parseBundleManifestTokens(dec *json.Decoder) (BundleManifest, error) {
	var m BundleManifest
	tok, err := dec.Token()
	if err != nil {
		return m, fmt.Errorf("parse bundle manifest: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return m, errors.New("bundle manifest must be a JSON object")
	}
	var seen struct {
		version, alg, keyID, signedAt, bundleSHA bool
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return m, fmt.Errorf("parse bundle manifest: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return m, errors.New("bundle manifest key must be a string")
		}
		val, err := dec.Token()
		if err != nil {
			return m, fmt.Errorf("parse bundle manifest: %w", err)
		}
		switch key {
		case "version":
			if seen.version {
				return m, errors.New("duplicate version key in bundle manifest")
			}
			seen.version = true
			num, ok := val.(json.Number)
			if !ok || string(num) != "1" {
				return m, errors.New("bundle manifest version must be integer 1")
			}
			m.Version = BundleSignatureVersion
		case "alg":
			if seen.alg {
				return m, errors.New("duplicate alg key in bundle manifest")
			}
			seen.alg = true
			s, ok := val.(string)
			if !ok {
				return m, errors.New("bundle manifest alg must be a string")
			}
			m.Alg = s
		case "key_id":
			if seen.keyID {
				return m, errors.New("duplicate key_id key in bundle manifest")
			}
			seen.keyID = true
			s, ok := val.(string)
			if !ok {
				return m, errors.New("bundle manifest key_id must be a string")
			}
			m.KeyID = s
		case "signed_at":
			if seen.signedAt {
				return m, errors.New("duplicate signed_at key in bundle manifest")
			}
			seen.signedAt = true
			s, ok := val.(string)
			if !ok {
				return m, errors.New("bundle manifest signed_at must be a string")
			}
			m.SignedAt = s
		case "bundle_sha256":
			if seen.bundleSHA {
				return m, errors.New("duplicate bundle_sha256 key in bundle manifest")
			}
			seen.bundleSHA = true
			s, ok := val.(string)
			if !ok {
				return m, errors.New("bundle manifest bundle_sha256 must be a string")
			}
			m.BundleSHA256 = s
		default:
			return m, errors.New("unknown key in bundle manifest")
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return m, fmt.Errorf("parse bundle manifest: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return m, errors.New("bundle manifest is not properly closed")
	}
	if !seen.version || !seen.alg || !seen.keyID || !seen.signedAt || !seen.bundleSHA {
		return m, errors.New("bundle manifest is missing required keys")
	}
	return m, nil
}

func VerifyOfflineBundleBytes(bundleData, sigData []byte, pub *ecdsa.PublicKey) (*BundleManifest, error) {
	sum := sha256.Sum256(bundleData)
	gotSHA := hex.EncodeToString(sum[:])
	return verifyOfflineBundleWithSHA(gotSHA, sigData, pub)
}

func verifyOfflineBundleWithSHA(gotSHA string, sigData []byte, pub *ecdsa.PublicKey) (*BundleManifest, error) {
	expectedKeyID, err := BundleKeyID(pub)
	if err != nil {
		return nil, err
	}
	env, sigBytes, err := ParseBundleSignatureEnvelope(sigData)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(env.Manifest.KeyID), []byte(expectedKeyID)) != 1 {
		return nil, errors.New("bundle signature key_id does not match configured public key")
	}
	if subtle.ConstantTimeCompare([]byte(env.Manifest.BundleSHA256), []byte(gotSHA)) != 1 {
		return nil, errors.New("bundle SHA-256 does not match signed manifest")
	}
	canonical, err := CanonicalBundleManifestBytes(env.Manifest)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(append([]byte(BundleSignatureDomain), canonical...))
	if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return nil, errors.New("bundle signature verification failed")
	}
	return &env.Manifest, nil
}

func LoadOfflineBundleWithOptions(bundlePath string, opts BundleLoadOptions) (*VerifiedBundle, error) {
	verified, _, err := LoadOfflineBundleIfChanged(bundlePath, "", opts)
	return verified, err
}

func LoadOfflineBundleIfChanged(bundlePath, prevSHA256 string, opts BundleLoadOptions) (verified *VerifiedBundle, changed bool, err error) {
	requireSig := opts.RequireSignature || opts.PublicKey != nil || strings.TrimSpace(opts.PublicKeyPath) != ""
	var pubKey *ecdsa.PublicKey
	if requireSig {
		if opts.PublicKey != nil {
			if _, err := BundleKeyID(opts.PublicKey); err != nil {
				return nil, false, err
			}
			pubKey = opts.PublicKey
		} else if strings.TrimSpace(opts.PublicKeyPath) != "" {
			pubKey, err = LoadBundlePublicKey(opts.PublicKeyPath)
			if err != nil {
				return nil, false, err
			}
		} else {
			return nil, false, errors.New("offline bundle signature verification requires a configured P-256 public key (--bundle-pubkey, VULNFROG_BUNDLE_PUBKEY, or server.offline_bundle_pubkey)")
		}
	}
	bundleData, err := readBoundedFile(bundlePath, OfflineBundleMaxBytes)
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(bundleData)
	gotSHA := hex.EncodeToString(sum[:])
	var manifest *BundleManifest
	if requireSig {
		sigPath := strings.TrimSpace(opts.SignaturePath)
		if sigPath == "" {
			sigPath = DefaultBundleSignaturePath(bundlePath)
		}
		sigData, err := readBoundedFile(sigPath, OfflineBundleSigMaxBytes)
		if err != nil {
			return nil, false, err
		}
		manifest, err = verifyOfflineBundleWithSHA(gotSHA, sigData, pubKey)
		if err != nil {
			return nil, false, err
		}
	}
	if prevSHA256 != "" && prevSHA256 == gotSHA {
		return &VerifiedBundle{
			Manifest:     manifest,
			BundleSHA256: gotSHA,
			Verified:     requireSig,
		}, false, nil
	}
	bundle, err := ParseOfflineBundle(bundleData)
	if err != nil {
		return nil, false, err
	}
	return &VerifiedBundle{
		Bundle:       bundle,
		Manifest:     manifest,
		BundleSHA256: gotSHA,
		Verified:     requireSig,
	}, true, nil
}
