package analyzer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

const (
	BundleSignatureVersion   = 1
	BundleSignatureAlg       = "ECDSA-P256-SHA256-DER"
	BundleSignatureDomain    = "vulnfrog/bundle/v1\x00"
	OfflineBundleMaxBytes    = offlineBundleMaxBytes
	OfflineBundleSigMaxBytes = 64 << 10
	OfflineBundleKeyMaxBytes = 64 << 10
	OfflineBundleMaxKeys     = 16
	BundleMaxFutureSkew      = 5 * time.Minute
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
	Keyring          *BundleKeyring
	PublicKeyPath    string
	SignaturePath    string
	RequireSignature bool
	MaxAge           time.Duration
	Now              func() time.Time
}

type VerifiedBundle struct {
	Bundle       *OfflineBundle
	Manifest     *BundleManifest
	BundleSHA256 string
	KeyID        string
	SignedAt     time.Time
	ExpiresAt    time.Time
	Verified     bool
}

func DefaultBundleSignaturePath(bundlePath string) string {
	return bundlePath + ".sig"
}

func GenerateBundleKeyPair() (privPEM, pubPEM []byte, keyID string, err error) {
	return keymaterial.GenerateP256KeyPair("bundle")
}

func BundleKeyID(pub *ecdsa.PublicKey) (string, error) {
	return keymaterial.KeyID(pub, "bundle")
}

type BundleKeyring struct {
	keys []*ecdsa.PublicKey
	ids  []string
}

func NewBundleKeyring(keys ...*ecdsa.PublicKey) (*BundleKeyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("bundle keyring must contain at least 1 public key")
	}
	if len(keys) > OfflineBundleMaxKeys {
		return nil, fmt.Errorf("bundle keyring must contain at most %d public keys", OfflineBundleMaxKeys)
	}
	type keyEntry struct {
		id  string
		pub *ecdsa.PublicKey
	}
	entries := make([]keyEntry, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, pub := range keys {
		keyID, err := BundleKeyID(pub)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[keyID]; dup {
			return nil, errors.New("bundle keyring contains duplicate public key")
		}
		seen[keyID] = struct{}{}
		entries = append(entries, keyEntry{id: keyID, pub: cloneBundlePublicKey(pub)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].id < entries[j].id })
	kr := &BundleKeyring{
		keys: make([]*ecdsa.PublicKey, len(entries)),
		ids:  make([]string, len(entries)),
	}
	for i, entry := range entries {
		kr.keys[i] = entry.pub
		kr.ids[i] = entry.id
	}
	return kr, nil
}

func (kr *BundleKeyring) Len() int {
	if kr == nil {
		return 0
	}
	return len(kr.keys)
}

func (kr *BundleKeyring) KeyIDs() []string {
	if kr == nil || len(kr.ids) == 0 {
		return nil
	}
	return append([]string(nil), kr.ids...)
}

func cloneBundlePublicKey(pub *ecdsa.PublicKey) *ecdsa.PublicKey {
	if pub == nil {
		return nil
	}
	cloned := &ecdsa.PublicKey{Curve: pub.Curve}
	if pub.X != nil {
		cloned.X = new(big.Int).Set(pub.X)
	}
	if pub.Y != nil {
		cloned.Y = new(big.Int).Set(pub.Y)
	}
	return cloned
}

func (kr *BundleKeyring) lookupInternal(keyID string) (*ecdsa.PublicKey, bool) {
	if kr == nil {
		return nil, false
	}
	var found *ecdsa.PublicKey
	for i, id := range kr.ids {
		if subtle.ConstantTimeCompare([]byte(keyID), []byte(id)) == 1 {
			found = kr.keys[i]
		}
	}
	if found == nil {
		return nil, false
	}
	return found, true
}

func (kr *BundleKeyring) Lookup(keyID string) (*ecdsa.PublicKey, bool) {
	pub, ok := kr.lookupInternal(keyID)
	if !ok {
		return nil, false
	}
	return cloneBundlePublicKey(pub), true
}

func ParseBundlePublicKeyPEM(pemBytes []byte) (*ecdsa.PublicKey, error) {
	return keymaterial.ParsePublicKeyPEM(pemBytes, "bundle", OfflineBundleKeyMaxBytes)
}

func ParseBundlePublicKeyringPEM(pemBytes []byte) (*BundleKeyring, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("bundle public keyring is empty")
	}
	if len(pemBytes) > OfflineBundleKeyMaxBytes {
		return nil, fmt.Errorf("bundle public keyring exceeds %d bytes", OfflineBundleKeyMaxBytes)
	}
	var keys []*ecdsa.PublicKey
	seen := make(map[string]struct{})
	rest := bytes.TrimSpace(pemBytes)
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("bundle public keyring contains data outside PEM blocks")
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("bundle public keyring is not valid PEM")
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN "+block.Type+"-----")) {
			return nil, errors.New("bundle public keyring is not valid PEM")
		}
		consumed := len(rest) - len(next)
		if consumed <= 0 || consumed > len(rest) {
			return nil, errors.New("bundle public keyring is not valid PEM")
		}
		blockData := rest[:consumed]
		if bytes.Count(blockData, []byte("-----BEGIN ")) != 1 || bytes.Count(blockData, []byte("-----END ")) != 1 {
			return nil, errors.New("bundle public keyring contains malformed PEM block")
		}
		if len(block.Headers) != 0 {
			return nil, errors.New("bundle public keyring PEM block must not contain headers")
		}
		if block.Type != "PUBLIC KEY" {
			return nil, errors.New("bundle public keyring PEM block must be PUBLIC KEY")
		}
		pub, err := keymaterial.ParsePublicKeyDER(block.Bytes, "bundle")
		if err != nil {
			return nil, err
		}
		keyID, err := BundleKeyID(pub)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[keyID]; dup {
			return nil, errors.New("bundle public keyring contains duplicate public key")
		}
		seen[keyID] = struct{}{}
		keys = append(keys, pub)
		if len(keys) > OfflineBundleMaxKeys {
			return nil, fmt.Errorf("bundle public keyring must contain at most %d public keys", OfflineBundleMaxKeys)
		}
		rest = bytes.TrimSpace(next)
	}
	if len(keys) == 0 {
		return nil, errors.New("bundle public keyring is empty")
	}
	return NewBundleKeyring(keys...)
}

func LoadBundlePublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := readBoundedFile(path, OfflineBundleKeyMaxBytes)
	if err != nil {
		return nil, err
	}
	return ParseBundlePublicKeyPEM(data)
}

func LoadBundlePublicKeyring(path string) (*BundleKeyring, error) {
	data, err := readBoundedFile(path, OfflineBundleKeyMaxBytes)
	if err != nil {
		return nil, err
	}
	return ParseBundlePublicKeyringPEM(data)
}

func ParseBundlePrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	return keymaterial.ParsePrivateKeyPEM(pemBytes, "bundle", OfflineBundleKeyMaxBytes)
}

func LoadBundlePrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := readBoundedFile(path, OfflineBundleKeyMaxBytes)
	if err != nil {
		return nil, err
	}
	return ParseBundlePrivateKeyPEM(data)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	return keymaterial.ReadRegularFileBounded(path, maxBytes)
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
	return keymaterial.ValidatePrivateKey(priv, "bundle")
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

func VerifyOfflineBundleBytesWithKeyring(bundleData, sigData []byte, keyring *BundleKeyring) (*BundleManifest, error) {
	sum := sha256.Sum256(bundleData)
	gotSHA := hex.EncodeToString(sum[:])
	return verifyOfflineBundleWithSHAKeyring(gotSHA, sigData, keyring)
}

func verifyOfflineBundleWithSHAKeyring(gotSHA string, sigData []byte, keyring *BundleKeyring) (*BundleManifest, error) {
	if keyring == nil || keyring.Len() == 0 {
		return nil, errors.New("bundle keyring is empty")
	}
	env, sigBytes, err := ParseBundleSignatureEnvelope(sigData)
	if err != nil {
		return nil, err
	}
	pub, ok := keyring.lookupInternal(env.Manifest.KeyID)
	if !ok {
		return nil, errors.New("bundle signature key_id does not match any configured public key")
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

func ValidateBundleFreshness(manifest *BundleManifest, maxAge time.Duration, now time.Time) (signedAt, expiresAt time.Time, err error) {
	if manifest == nil {
		return time.Time{}, time.Time{}, errors.New("bundle manifest is nil")
	}
	if maxAge < 0 {
		return time.Time{}, time.Time{}, errors.New("offline bundle max_age must not be negative")
	}
	if !isCanonicalUTCRFC3339(manifest.SignedAt) {
		return time.Time{}, time.Time{}, errors.New("bundle manifest signed_at must be canonical UTC RFC3339 seconds")
	}
	signedAt, err = time.Parse(time.RFC3339, manifest.SignedAt)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse bundle manifest signed_at: %w", err)
	}
	signedAt = signedAt.UTC()
	if maxAge == 0 {
		return signedAt, time.Time{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	expiresAt = signedAt.Add(maxAge)
	if signedAt.Before(now.Add(-maxAge)) {
		return time.Time{}, time.Time{}, fmt.Errorf("offline bundle signature expired: signed_at %s exceeds max_age %s", manifest.SignedAt, maxAge)
	}
	if signedAt.After(now.Add(BundleMaxFutureSkew)) {
		return time.Time{}, time.Time{}, fmt.Errorf("offline bundle signed_at %s is too far in the future", manifest.SignedAt)
	}
	return signedAt, expiresAt.UTC(), nil
}

func LoadOfflineBundleWithOptions(bundlePath string, opts BundleLoadOptions) (*VerifiedBundle, error) {
	verified, _, err := LoadOfflineBundleIfChanged(bundlePath, "", opts)
	return verified, err
}

func LoadOfflineBundleIfChanged(bundlePath, prevSHA256 string, opts BundleLoadOptions) (verified *VerifiedBundle, changed bool, err error) {
	if opts.MaxAge < 0 {
		return nil, false, errors.New("offline bundle max_age must not be negative")
	}
	requireSig := opts.RequireSignature || opts.MaxAge > 0 || opts.Keyring != nil || opts.PublicKey != nil || strings.TrimSpace(opts.PublicKeyPath) != ""
	var keyring *BundleKeyring
	if requireSig {
		if opts.Keyring != nil {
			if opts.Keyring.Len() == 0 {
				return nil, false, errors.New("bundle keyring is empty")
			}
			keyring = opts.Keyring
		} else if opts.PublicKey != nil {
			keyring, err = NewBundleKeyring(opts.PublicKey)
			if err != nil {
				return nil, false, err
			}
		} else if strings.TrimSpace(opts.PublicKeyPath) != "" {
			keyring, err = LoadBundlePublicKeyring(opts.PublicKeyPath)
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
	var keyID string
	var signedAt, expiresAt time.Time
	if requireSig {
		sigPath := strings.TrimSpace(opts.SignaturePath)
		if sigPath == "" {
			sigPath = DefaultBundleSignaturePath(bundlePath)
		}
		sigData, err := readBoundedFile(sigPath, OfflineBundleSigMaxBytes)
		if err != nil {
			return nil, false, err
		}
		manifest, err = verifyOfflineBundleWithSHAKeyring(gotSHA, sigData, keyring)
		if err != nil {
			return nil, false, err
		}
		now := time.Now().UTC()
		if opts.Now != nil {
			now = opts.Now().UTC()
		}
		signedAt, expiresAt, err = ValidateBundleFreshness(manifest, opts.MaxAge, now)
		if err != nil {
			return nil, false, err
		}
		keyID = manifest.KeyID
	}
	if prevSHA256 != "" && prevSHA256 == gotSHA {
		return &VerifiedBundle{
			Manifest:     manifest,
			BundleSHA256: gotSHA,
			KeyID:        keyID,
			SignedAt:     signedAt,
			ExpiresAt:    expiresAt,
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
		KeyID:        keyID,
		SignedAt:     signedAt,
		ExpiresAt:    expiresAt,
		Verified:     requireSig,
	}, true, nil
}
