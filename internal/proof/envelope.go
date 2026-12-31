package proof

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

type DigestEnvelope struct {
	Schema           string `json:"schema"`
	Algorithm        string `json:"alg"`
	SigningKeyID     string `json:"signing_key_id"`
	PayloadDigestHex string `json:"payload_digest_hex"`
	SignatureDER     []byte `json:"-"`
	SignatureB64     string `json:"signature_b64"`
}

func ValidatePrivateKey(priv *ecdsa.PrivateKey) error {
	return validatePrivateKey(priv)
}

func ValidatePublicKey(pub *ecdsa.PublicKey) error {
	return validatePublicKey(pub)
}

func DigestSigningInput(domainSeparator string, payload []byte) [32]byte {
	buf := make([]byte, 0, len(domainSeparator)+len(payload))
	buf = append(buf, domainSeparator...)
	buf = append(buf, payload...)
	return sha256.Sum256(buf)
}

func DecodeCanonicalSignatureB64(sigB64 string) ([]byte, error) {
	if sigB64 == "" {
		return nil, errors.New("signature is empty")
	}
	if strings.ContainsAny(sigB64, " \t\r\n") {
		return nil, errors.New("signature contains whitespace")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if len(der) == 0 {
		return nil, errors.New("signature is empty")
	}
	if base64.StdEncoding.EncodeToString(der) != sigB64 {
		return nil, errors.New("signature base64 is not canonical")
	}
	return der, nil
}

func SignDigest(domainSeparator, schema string, digest [32]byte, priv *ecdsa.PrivateKey) (*DigestEnvelope, error) {
	if err := keymaterial.ValidatePrivateKey(priv, "digest signing"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(schema) == "" {
		return nil, errors.New("digest signature schema is required")
	}
	signingDigest := DigestSigningInput(domainSeparator, digest[:])
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, signingDigest[:])
	if err != nil {
		return nil, fmt.Errorf("sign digest: %w", err)
	}
	keyID, err := KeyID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &DigestEnvelope{
		Schema:           schema,
		Algorithm:        SignatureAlg,
		SigningKeyID:     keyID,
		PayloadDigestHex: hex.EncodeToString(digest[:]),
		SignatureDER:     sigDER,
		SignatureB64:     base64.StdEncoding.EncodeToString(sigDER),
	}, nil
}

func VerifyDigest(domainSeparator, expectedSchema, gotSchema, gotAlg, gotKeyID, gotSigB64 string, digest [32]byte, pub *ecdsa.PublicKey) (string, error) {
	if err := keymaterial.ValidatePublicKey(pub, "digest verification"); err != nil {
		return "", err
	}
	if strings.TrimSpace(expectedSchema) == "" {
		return "", errors.New("expected digest signature schema is required")
	}
	if gotSchema != expectedSchema {
		return "", errors.New("signature schema mismatch")
	}
	if gotAlg != SignatureAlg {
		return "", errors.New("signature algorithm mismatch")
	}
	pubKeyID, err := KeyID(pub)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(gotKeyID), []byte(pubKeyID)) != 1 {
		return "", errors.New("signature signing key id does not match public key")
	}
	sigDER, err := DecodeCanonicalSignatureB64(gotSigB64)
	if err != nil {
		return "", err
	}
	signingDigest := DigestSigningInput(domainSeparator, digest[:])
	if !ecdsa.VerifyASN1(pub, signingDigest[:], sigDER) {
		return "", errors.New("signature verification failed")
	}
	return pubKeyID, nil
}
