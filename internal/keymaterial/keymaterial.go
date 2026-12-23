package keymaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

func GenerateP256KeyPair(label string) (privPEM, pubPEM []byte, keyID string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate %s key: %w", label, err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal %s private key: %w", label, err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal %s public key: %w", label, err)
	}
	sum := sha256.Sum256(pubDER)
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, hex.EncodeToString(sum[:]), nil
}

func KeyID(pub *ecdsa.PublicKey, label string) (string, error) {
	if err := ValidatePublicKey(pub, label); err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal %s public key: %w", label, err)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

func ValidatePublicKey(pub *ecdsa.PublicKey, label string) error {
	if pub == nil {
		return fmt.Errorf("%s public key is nil", label)
	}
	if pub.Curve != elliptic.P256() {
		return fmt.Errorf("%s public key must use curve P-256", label)
	}
	if pub.X == nil || pub.Y == nil {
		return fmt.Errorf("%s public key coordinates are nil", label)
	}
	if _, err := pub.ECDH(); err != nil {
		return fmt.Errorf("invalid %s public key: %w", label, err)
	}
	return nil
}

func ValidatePrivateKey(priv *ecdsa.PrivateKey, label string) error {
	if priv == nil {
		return fmt.Errorf("%s private key is nil", label)
	}
	if priv.Curve != elliptic.P256() {
		return fmt.Errorf("%s private key must use curve P-256", label)
	}
	if priv.D == nil || priv.D.Sign() <= 0 {
		return fmt.Errorf("invalid %s private key scalar", label)
	}
	if err := ValidatePublicKey(&priv.PublicKey, label); err != nil {
		return err
	}
	if _, err := priv.ECDH(); err != nil {
		return fmt.Errorf("invalid %s private key: %w", label, err)
	}
	return nil
}

func DecodeSinglePEMBlock(pemBytes []byte, label string) (*pem.Block, error) {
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

func SplitDERSequence(der []byte) ([]asn1.RawValue, error) {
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

func ValidateSPKIDER(der []byte) error {
	elems, err := SplitDERSequence(der)
	if err != nil || len(elems) != 2 {
		return errors.New("invalid DER SubjectPublicKeyInfo")
	}
	algElems, err := SplitDERSequence(elems[0].FullBytes)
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
	elems, err := SplitDERSequence(der)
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
	elems, err := SplitDERSequence(der)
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
	algElems, err := SplitDERSequence(elems[1].FullBytes)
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

func ParsePublicKeyDER(der []byte, label string) (*ecdsa.PublicKey, error) {
	if err := ValidateSPKIDER(der); err != nil {
		return nil, fmt.Errorf("parse %s public key: invalid DER", label)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse %s public key: %w", label, err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s public key must be ECDSA, got %T", label, parsed)
	}
	if err := ValidatePublicKey(pub, label); err != nil {
		return nil, err
	}
	canonicalSPKI, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal %s public key: %w", label, err)
	}
	if !bytes.Equal(der, canonicalSPKI) {
		return nil, fmt.Errorf("parse %s public key: non-canonical DER", label)
	}
	return pub, nil
}

func ParsePublicKeyPEM(pemBytes []byte, label string, maxBytes int) (*ecdsa.PublicKey, error) {
	if len(pemBytes) == 0 {
		return nil, fmt.Errorf("%s public key is empty", label)
	}
	if len(pemBytes) > maxBytes {
		return nil, fmt.Errorf("%s public key exceeds %d bytes", label, maxBytes)
	}
	block, err := DecodeSinglePEMBlock(pemBytes, label+" public key")
	if err != nil {
		return nil, err
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s public key PEM block must be PUBLIC KEY", label)
	}
	return ParsePublicKeyDER(block.Bytes, label)
}

func ParsePrivateKeyPEM(pemBytes []byte, label string, maxBytes int) (*ecdsa.PrivateKey, error) {
	if len(pemBytes) == 0 {
		return nil, fmt.Errorf("%s private key is empty", label)
	}
	if len(pemBytes) > maxBytes {
		return nil, fmt.Errorf("%s private key exceeds %d bytes", label, maxBytes)
	}
	block, err := DecodeSinglePEMBlock(pemBytes, label+" private key")
	if err != nil {
		return nil, err
	}
	var priv *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s private key: %w", label, err)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s private key must be ECDSA, got %T", label, parsed)
		}
		if err := ValidatePrivateKey(key, label); err != nil {
			return nil, err
		}
		if err := validatePKCS8PrivateKeyDER(block.Bytes, key); err != nil {
			return nil, fmt.Errorf("parse %s private key: invalid PKCS#8 structure", label)
		}
		priv = key
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s private key: %w", label, err)
		}
		if err := ValidatePrivateKey(key, label); err != nil {
			return nil, err
		}
		if err := validateECPrivateKeyDER(block.Bytes, key); err != nil {
			return nil, fmt.Errorf("parse %s private key: invalid DER", label)
		}
		priv = key
	case "EC PARAMETERS":
		return nil, fmt.Errorf("%s private key PEM contains EC PARAMETERS; use PKCS#8 or generate with openssl ecparam -genkey -noout", label)
	default:
		return nil, fmt.Errorf("unsupported %s private key PEM block type", label)
	}
	return priv, nil
}

func ReadRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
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
