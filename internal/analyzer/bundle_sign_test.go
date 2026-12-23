package analyzer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

const testRSAPublicPEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxRdkdcH0DaXh+2wnpHFv
T1sdGYOJoFOBBb3Xvue4h57Tr0Xnd2bpfYqFV1WQ3ZaMyOytsnJji6PurO0ZvqpY
BBrPzjfIzu/awM+RkAwdQ3salAcaRiZnoE5jh0HfE/7A4Fi79D56gzJNLOKejgXd
4BJmMMzc2ZSmIjH9OiGRbCH6PlofhAiCIpypbbDSVaYdi2cxYrHo717dbThtogFu
jl/86Vn//Vg9NP03uN54IiAtb28Pd4ik8G9KJ2DO9n0WgiBX7qD4MHi2hcmFjRls
9ISiLLlszJvY9IJloM3xKsiYnx3lrgM5y4PgkHUPS0pX6vSZX6Tyv6wn6RyUoZi0
UQIDAQAB
-----END PUBLIC KEY-----
`

const testEd25519PublicPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAyYFc6XkFRqe1RAitrrh4lwZKPyC3qQBF0hFmqpbAt58=
-----END PUBLIC KEY-----
`

const testP384PublicPEM = `-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEihmX4q1Bdf8FWGcmppVl3+cJJqo2ym5Z
XNxZCzNn0Pv+0bQ9FRQmZ9ImKL9v1EHLuftp5I9HUDJZxZ1smanAPN2hlIGP823R
sCs/TWoH29j7dNQyRnfBg4buCGH24QLc
-----END PUBLIC KEY-----
`

const testP224PublicPEM = `-----BEGIN PUBLIC KEY-----
ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAE/46hq8JLAKiiCPvhAwKqGpGhsFZJ43n+
dC++69fsLndmGhs1dQaV0/6aYuy/+fL45iTNYD4z6IM=
-----END PUBLIC KEY-----
`

const testP384PrivatePEM = `-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB+fMsOMo8ry/JsNcho
QZ22ZVoc7peLfqjzO7vHyxl0HarkV5JC7oMxVKHYgF220TShZANiAAQDB4N0EYbp
YTR7LT1SM6R1BefzNFW5ntcGJkAAXAvsB2SjDVcwE2n0Gi+WkCyuwYfTFRXfuymf
GGdAK1Y7YlIUuoGBeZPUe6QyurN127Jj0ouUxromg4eVEkW4sKF54lc=
-----END PRIVATE KEY-----
`

const testP224PrivatePEM = `-----BEGIN PRIVATE KEY-----
MHgCAQAwEAYHKoZIzj0CAQYFK4EEACEEYTBfAgEBBBzNGmDmlwCGR4rui6fybd/T
QESsgQQqDxctr7yfoTwDOgAEZRhO97Q7BhZ2SDZRNZNdiv7veaEDMG9QpgPurtMs
jbCQsOODwGWtDwrmgJh4v1kvxJk7T2srdEk=
-----END PRIVATE KEY-----
`

const testBundleJSON = `{"generated_at":"2026-01-01T00:00:00Z","advisories":[],"kev_cves":{},"epss_scores":{}}`

func testKeyPair(t *testing.T) (privPEM, pubPEM []byte, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, keyID string) {
	t.Helper()
	privPEM, pubPEM, keyID, err := GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair: %v", err)
	}
	priv, err = ParseBundlePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParseBundlePrivateKeyPEM: %v", err)
	}
	pub, err = ParseBundlePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseBundlePublicKeyPEM: %v", err)
	}
	if got, err := BundleKeyID(pub); err != nil || got != keyID {
		t.Fatalf("BundleKeyID = %q, %v; want %q", got, err, keyID)
	}
	return privPEM, pubPEM, priv, pub, keyID
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestGenerateBundleKeyPairAndSignVerifyRoundtrip(t *testing.T) {
	privPEM, pubPEM, priv, pub, keyID := testKeyPair(t)
	if !bytes.Contains(privPEM, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Fatalf("private key PEM is not PKCS#8: %s", privPEM)
	}
	if !bytes.Contains(pubPEM, []byte("-----BEGIN PUBLIC KEY-----")) {
		t.Fatalf("public key PEM is not SPKI: %s", pubPEM)
	}
	if len(keyID) != 64 || strings.ToLower(keyID) != keyID {
		t.Fatalf("keyID = %q, want 64 lowercase hex chars", keyID)
	}

	signedAt := time.Date(2026, 12, 16, 10, 20, 30, 987654321, time.FixedZone("X", 3600))
	envJSON, envelope, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, signedAt)
	if err != nil {
		t.Fatalf("SignOfflineBundleBytes: %v", err)
	}
	if envelope.Manifest.Version != BundleSignatureVersion || envelope.Manifest.Alg != BundleSignatureAlg {
		t.Fatalf("unexpected manifest: %+v", envelope.Manifest)
	}
	if envelope.Manifest.KeyID != keyID {
		t.Fatalf("manifest key_id = %q, want %q", envelope.Manifest.KeyID, keyID)
	}
	if envelope.Manifest.SignedAt != "2026-12-16T09:20:30Z" {
		t.Fatalf("manifest signed_at = %q", envelope.Manifest.SignedAt)
	}
	if envelope.Manifest.BundleSHA256 != sha256Hex([]byte(testBundleJSON)) {
		t.Fatalf("manifest bundle_sha256 = %q", envelope.Manifest.BundleSHA256)
	}

	var decoded BundleSignatureEnvelope
	if err := json.Unmarshal(envJSON, &decoded); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if decoded != *envelope {
		t.Fatalf("envelope JSON mismatch: %+v vs %+v", decoded, *envelope)
	}

	parsed, sigBytes, err := ParseBundleSignatureEnvelope(envJSON)
	if err != nil {
		t.Fatalf("ParseBundleSignatureEnvelope: %v", err)
	}
	if *parsed != *envelope || len(sigBytes) == 0 {
		t.Fatalf("parsed envelope mismatch")
	}
	if parsed.Signature != base64.StdEncoding.EncodeToString(sigBytes) {
		t.Fatalf("signature base64 not canonical")
	}

	manifest, err := VerifyOfflineBundleBytes([]byte(testBundleJSON), envJSON, pub)
	if err != nil {
		t.Fatalf("VerifyOfflineBundleBytes: %v", err)
	}
	if *manifest != envelope.Manifest {
		t.Fatalf("manifest mismatch")
	}

	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := DefaultBundleSignaturePath(bundlePath)
	writeFile(t, bundlePath, []byte(testBundleJSON))
	writeFile(t, sigPath, envJSON)

	verified, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("LoadOfflineBundleWithOptions: %v", err)
	}
	if !verified.Verified || verified.Bundle == nil || verified.Manifest == nil {
		t.Fatalf("unexpected verified bundle: %+v", verified)
	}
	if verified.BundleSHA256 != sha256Hex([]byte(testBundleJSON)) {
		t.Fatalf("bundle sha = %q", verified.BundleSHA256)
	}
	if *verified.Manifest != envelope.Manifest {
		t.Fatalf("verified manifest mismatch")
	}

	pubPath := filepath.Join(dir, "pub.pem")
	privPath := filepath.Join(dir, "priv.pem")
	writeFile(t, pubPath, pubPEM)
	writeFile(t, privPath, privPEM)
	loadedPub, err := LoadBundlePublicKey(pubPath)
	if err != nil || loadedPub.Equal(pub) != true {
		t.Fatalf("LoadBundlePublicKey: %v", err)
	}
	loadedPriv, err := LoadBundlePrivateKey(privPath)
	if err != nil || !loadedPriv.Equal(priv) {
		t.Fatalf("LoadBundlePrivateKey: %v", err)
	}

	verified, err = LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKeyPath: pubPath})
	if err != nil || !verified.Verified || verified.Bundle == nil {
		t.Fatalf("LoadOfflineBundleWithOptions via path: %+v, %v", verified, err)
	}

	// Unchanged bundle skips JSON parsing while still verifying the signature.
	unchanged, changed, err := LoadOfflineBundleIfChanged(bundlePath, verified.BundleSHA256, BundleLoadOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("LoadOfflineBundleIfChanged unchanged: %v", err)
	}
	if changed {
		t.Fatalf("expected changed=false for identical bundle")
	}
	if unchanged.Bundle != nil {
		t.Fatalf("expected bundle parse to be skipped on unchanged sha")
	}
	if !unchanged.Verified || unchanged.Manifest == nil || unchanged.BundleSHA256 != verified.BundleSHA256 {
		t.Fatalf("unexpected unchanged bundle: %+v", unchanged)
	}

	// Changed bundle reloads.
	updatedJSON := `{"generated_at":"2026-01-02T00:00:00Z","advisories":[],"kev_cves":{},"epss_scores":{}}`
	updatedEnv, _, err := SignOfflineBundleBytes([]byte(updatedJSON), priv, time.Time{})
	if err != nil {
		t.Fatalf("SignOfflineBundleBytes updated: %v", err)
	}
	writeFile(t, bundlePath, []byte(updatedJSON))
	writeFile(t, sigPath, updatedEnv)
	reloaded, changed, err := LoadOfflineBundleIfChanged(bundlePath, verified.BundleSHA256, BundleLoadOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("LoadOfflineBundleIfChanged changed: %v", err)
	}
	if !changed || reloaded.Bundle == nil || !reloaded.Verified || reloaded.Manifest == nil {
		t.Fatalf("unexpected reloaded bundle: changed=%v %+v", changed, reloaded)
	}
	if reloaded.BundleSHA256 != sha256Hex([]byte(updatedJSON)) {
		t.Fatalf("reloaded sha = %q", reloaded.BundleSHA256)
	}

	// Signature path override.
	altSigPath := filepath.Join(dir, "custom.sig")
	writeFile(t, altSigPath, updatedEnv)
	writeFile(t, sigPath, []byte("not the signature"))
	overridden, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKey: pub, SignaturePath: altSigPath})
	if err != nil || !overridden.Verified {
		t.Fatalf("signature path override failed: %+v, %v", overridden, err)
	}
}

func TestSignOfflineBundleFile(t *testing.T) {
	_, _, priv, pub, _ := testKeyPair(t)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	raw := []byte("  {\n  \"generated_at\": \"2026-01-01T00:00:00Z\",\n  \"advisories\": [],\n  \"kev_cves\": [],\n  \"epss_scores\": {}\n}\n")
	writeFile(t, bundlePath, raw)

	fixed := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	envJSON, env, err := SignOfflineBundleFile(bundlePath, priv, fixed)
	if err != nil {
		t.Fatalf("SignOfflineBundleFile: %v", err)
	}
	if env.Manifest.BundleSHA256 != sha256Hex(raw) {
		t.Fatalf("file sign did not hash exact raw bytes")
	}
	if _, err := VerifyOfflineBundleBytes(raw, envJSON, pub); err != nil {
		t.Fatalf("verify signed file: %v", err)
	}

	invalidPath := filepath.Join(dir, "invalid.json")
	writeFile(t, invalidPath, []byte(`{"kev_cves": 123}`))
	if _, _, err := SignOfflineBundleFile(invalidPath, priv, fixed); err == nil {
		t.Fatalf("expected signing invalid bundle JSON to fail")
	}
	if _, _, err := SignOfflineBundleFile(filepath.Join(dir, "missing.json"), priv, fixed); err == nil {
		t.Fatalf("expected signing missing file to fail")
	}
}

func TestVerifyOfflineBundleRejectsTampering(t *testing.T) {
	_, _, priv, pub, _ := testKeyPair(t)
	raw := []byte(testBundleJSON)
	envJSON, _, err := SignOfflineBundleBytes(raw, priv, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] = ' '
	if _, err := VerifyOfflineBundleBytes(tampered, envJSON, pub); err == nil {
		t.Fatalf("expected tampered bundle to be rejected")
	}

	invalidJSON := append([]byte("not json at all "), raw...)
	if _, err := VerifyOfflineBundleBytes(invalidJSON, envJSON, pub); err == nil {
		t.Fatalf("expected invalid JSON tampered bundle to be rejected before parsing")
	}
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	writeFile(t, bundlePath, invalidJSON)
	writeFile(t, DefaultBundleSignaturePath(bundlePath), envJSON)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKey: pub}); err == nil {
		t.Fatalf("expected signature failure for invalid JSON bundle")
	} else if strings.Contains(err.Error(), "parse offline bundle") {
		t.Fatalf("expected verification failure before JSON parse, got %v", err)
	}

	env, _, err := ParseBundleSignatureEnvelope(envJSON)
	if err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	type mutation struct {
		apply       func(*BundleManifest)
		rejectParse bool
	}
	mutations := map[string]mutation{
		"signed_at":     {func(m *BundleManifest) { m.SignedAt = "2026-01-01T00:00:01Z" }, false},
		"key_id":        {func(m *BundleManifest) { m.KeyID = strings.Repeat("0", 64) }, false},
		"bundle_sha256": {func(m *BundleManifest) { m.BundleSHA256 = strings.Repeat("0", 64) }, false},
		"alg":           {func(m *BundleManifest) { m.Alg = "ECDSA-P256-SHA384-DER" }, true},
		"version":       {func(m *BundleManifest) { m.Version = 2 }, true},
	}
	for name, mutate := range mutations {
		m := env.Manifest
		mutate.apply(&m)
		mutated := *env
		mutated.Manifest = m
		data, err := json.Marshal(&mutated)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		_, _, parseErr := ParseBundleSignatureEnvelope(data)
		if mutate.rejectParse && parseErr == nil {
			t.Errorf("%s: expected envelope parse rejection", name)
		}
		if !mutate.rejectParse && parseErr != nil {
			t.Errorf("%s: expected parse success before verification, got %v", name, parseErr)
		}
		if _, err := VerifyOfflineBundleBytes(raw, data, pub); err == nil {
			t.Errorf("%s: expected verify rejection", name)
		}
	}

	wrongPrivPEM, _, _, _ := GenerateBundleKeyPair()
	wrongPriv, err := ParseBundlePrivateKeyPEM(wrongPrivPEM)
	if err != nil {
		t.Fatalf("parse wrong key: %v", err)
	}
	if _, err := VerifyOfflineBundleBytes(raw, envJSON, &wrongPriv.PublicKey); err == nil {
		t.Fatalf("expected wrong P-256 key to be rejected")
	}
}

func TestVerifyOfflineBundleRejectsBadPublicKeys(t *testing.T) {
	_, _, priv, pub, _ := testKeyPair(t)
	envJSON, _, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, time.Now().UTC())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	badPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	cases := map[string]*ecdsa.PublicKey{
		"nil":           nil,
		"wrong_curve":   {Curve: elliptic.P384(), X: pub.X, Y: pub.Y},
		"invalid_point": badPub,
		"nil_coords":    {Curve: elliptic.P256()},
	}
	for name, key := range cases {
		if _, err := VerifyOfflineBundleBytes([]byte(testBundleJSON), envJSON, key); err == nil {
			t.Errorf("%s: expected VerifyOfflineBundleBytes rejection", name)
		}
		if _, err := BundleKeyID(key); err == nil {
			t.Errorf("%s: expected BundleKeyID rejection", name)
		}
	}
	if _, err := VerifyOfflineBundleBytes([]byte(testBundleJSON), envJSON, pub); err != nil {
		t.Fatalf("valid key failed: %v", err)
	}
}

func TestParseBundleSignatureEnvelopeRejectsNonCanonicalJSON(t *testing.T) {
	_, _, priv, _, _ := testKeyPair(t)
	envJSON, env, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	m := env.Manifest
	canonicalManifest := `{"version":1,"alg":"` + BundleSignatureAlg + `","key_id":"` + m.KeyID + `","signed_at":"` + m.SignedAt + `","bundle_sha256":"` + m.BundleSHA256 + `"}`
	if string(envJSON) != `{"manifest":`+canonicalManifest+`,"signature":"`+env.Signature+`"}` {
		t.Fatalf("unexpected canonical envelope: %s", envJSON)
	}

	reversedManifest := `{"bundle_sha256":"` + m.BundleSHA256 + `","signed_at":"` + m.SignedAt + `","key_id":"` + m.KeyID + `","alg":"` + BundleSignatureAlg + `","version":1}`
	cases := map[string]string{
		"unicode_escaped_key":      strings.Replace(string(envJSON), `"manifest"`, `"\u006danifest"`, 1),
		"unicode_escaped_alg":      strings.Replace(string(envJSON), `"alg":"E`, `"alg":"\u0045`, 1),
		"reversed_manifest_fields": `{"manifest":` + reversedManifest + `,"signature":"` + env.Signature + `"}`,
		"reversed_envelope_fields": `{"signature":"` + env.Signature + `","manifest":` + canonicalManifest + `}`,
		"internal_whitespace":      strings.Replace(string(envJSON), `{"manifest":`, `{"manifest": `, 1),
		"internal_manifest_space":  strings.Replace(string(envJSON), `"version":1`, `"version": 1`, 1),
	}
	for name, data := range cases {
		if _, _, err := ParseBundleSignatureEnvelope([]byte(data)); err == nil {
			t.Errorf("%s: expected noncanonical envelope rejection", name)
		} else if !strings.Contains(err.Error(), "not canonical JSON") {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
	}

	if _, _, err := ParseBundleSignatureEnvelope(append(append([]byte(nil), envJSON...), '\n')); err != nil {
		t.Fatalf("canonical envelope with trailing newline rejected: %v", err)
	}
	if _, _, err := ParseBundleSignatureEnvelope(append(append([]byte("\n"), envJSON...), '\n')); err != nil {
		t.Fatalf("canonical envelope with surrounding newlines rejected: %v", err)
	}
}

func TestParseBundleSignatureEnvelopeErrorsDoNotInjectLogLines(t *testing.T) {
	_, _, priv, _, _ := testKeyPair(t)
	envJSON, env, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	cases := map[string][]byte{
		"trailing_string": append(append([]byte(nil), envJSON...), []byte(` "foo\nbar"`)...),
		"unknown_key":     []byte(`{"manifest":{"version":1,"alg":"` + BundleSignatureAlg + `","key_id":"` + env.Manifest.KeyID + `","signed_at":"` + env.Manifest.SignedAt + `","bundle_sha256":"` + env.Manifest.BundleSHA256 + `"},"signature":"` + env.Signature + `","x\nInjected":true}`),
		"bad_alg":         []byte(`{"manifest":{"version":1,"alg":"x\nInjected","key_id":"` + env.Manifest.KeyID + `","signed_at":"` + env.Manifest.SignedAt + `","bundle_sha256":"` + env.Manifest.BundleSHA256 + `"},"signature":"` + env.Signature + `"}`),
	}
	for name, data := range cases {
		_, _, err := ParseBundleSignatureEnvelope(data)
		if err == nil {
			t.Errorf("%s: expected rejection", name)
			continue
		}
		if strings.ContainsAny(err.Error(), "\r\n") {
			t.Errorf("%s: error injects line break: %q", name, err.Error())
		}
		if strings.Contains(err.Error(), "Injected") {
			t.Errorf("%s: error echoes untrusted content: %q", name, err.Error())
		}
	}
}

func TestKeyPEMParsingRejectsAmbiguousPEMAndTrailingDER(t *testing.T) {
	privPEM, pubPEM, _, _, _ := testKeyPair(t)
	pubBlock, _ := pem.Decode(pubPEM)
	privBlock, _ := pem.Decode(privPEM)

	garbagePrefix := append([]byte("garbage "), pubPEM...)
	malformedPreceding := append([]byte("-----BEGIN PUBLIC KEY-----\nnotvalidbase64!!!\n-----END PUBLIC KEY-----\n"), pubPEM...)
	withHeader := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBlock.Bytes, Headers: map[string]string{"X-Test": "1"}})
	spkiTrailingDER := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(append([]byte(nil), pubBlock.Bytes...), 0x05, 0x00)})

	pubCases := map[string][]byte{
		"garbage_prefix":      garbagePrefix,
		"malformed_preceding": malformedPreceding,
		"pem_headers":         withHeader,
		"spki_trailing_der":   spkiTrailingDER,
	}
	for name, data := range pubCases {
		if _, err := ParseBundlePublicKeyPEM(data); err == nil {
			t.Errorf("public key %s: expected rejection", name)
		}
	}

	pkcs8OuterTrailing := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: append(append([]byte(nil), privBlock.Bytes...), 0x05, 0x00)})

	var parsedPKCS8 struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	rest, err := asn1.Unmarshal(privBlock.Bytes, &parsedPKCS8)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal test PKCS#8: %v (rest %d)", err, len(rest))
	}
	badInner := append(append([]byte(nil), parsedPKCS8.PrivateKey...), 0x05, 0x00)
	reencoded, err := asn1.Marshal(struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{parsedPKCS8.Version, parsedPKCS8.Algo, badInner})
	if err != nil {
		t.Fatalf("marshal bad inner PKCS#8: %v", err)
	}
	pkcs8InnerTrailing := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: reencoded})

	sec1Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(sec1Priv)
	if err != nil {
		t.Fatalf("marshal EC private key: %v", err)
	}
	sec1Trailing := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: append(append([]byte(nil), sec1DER...), 0x05, 0x00)})

	privCases := map[string][]byte{
		"garbage_prefix":       append([]byte("garbage "), privPEM...),
		"malformed_preceding":  append([]byte("-----BEGIN PRIVATE KEY-----\nnotvalidbase64!!!\n-----END PRIVATE KEY-----\n"), privPEM...),
		"pem_headers":          pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBlock.Bytes, Headers: map[string]string{"X-Test": "1"}}),
		"pkcs8_outer_trailing": pkcs8OuterTrailing,
		"pkcs8_inner_trailing": pkcs8InnerTrailing,
		"sec1_trailing_der":    sec1Trailing,
	}
	for name, data := range privCases {
		if _, err := ParseBundlePrivateKeyPEM(data); err == nil {
			t.Errorf("private key %s: expected rejection", name)
		}
	}
}

func TestReadBoundedFileRejectsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := readBoundedFile(dir, 1024); err == nil {
		t.Fatalf("expected directory rejection")
	}
	if runtime.GOOS == "windows" {
		return
	}
	fifoPath := filepath.Join(dir, "bundle.fifo")
	if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
		t.Skipf("mkfifo unavailable: %v: %s", err, out)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readBoundedFile(fifoPath, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected FIFO rejection")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("readBoundedFile blocked on FIFO")
	}
}

func TestCanonicalBundleManifestBytes(t *testing.T) {
	keyID := strings.Repeat("a", 64)
	sha := strings.Repeat("b", 64)
	valid := BundleManifest{
		Version:      BundleSignatureVersion,
		Alg:          BundleSignatureAlg,
		KeyID:        keyID,
		SignedAt:     "2026-12-16T09:20:30Z",
		BundleSHA256: sha,
	}
	got, err := CanonicalBundleManifestBytes(valid)
	if err != nil {
		t.Fatalf("CanonicalBundleManifestBytes: %v", err)
	}
	want := `{"version":1,"alg":"ECDSA-P256-SHA256-DER","key_id":"` + keyID + `","signed_at":"2026-12-16T09:20:30Z","bundle_sha256":"` + sha + `"}`
	if string(got) != want {
		t.Fatalf("canonical manifest = %s, want %s", got, want)
	}

	cases := map[string]func(*BundleManifest){
		"version_zero":      func(m *BundleManifest) { m.Version = 0 },
		"version_two":       func(m *BundleManifest) { m.Version = 2 },
		"alg":               func(m *BundleManifest) { m.Alg = "ECDSA-P256-SHA384-DER" },
		"keyid_upper":       func(m *BundleManifest) { m.KeyID = strings.Repeat("A", 64) },
		"keyid_short":       func(m *BundleManifest) { m.KeyID = keyID[:63] },
		"keyid_nonhex":      func(m *BundleManifest) { m.KeyID = strings.Repeat("g", 64) },
		"sha_upper":         func(m *BundleManifest) { m.BundleSHA256 = strings.Repeat("B", 64) },
		"sha_short":         func(m *BundleManifest) { m.BundleSHA256 = sha[:63] },
		"sha_nonhex":        func(m *BundleManifest) { m.BundleSHA256 = strings.Repeat("z", 64) },
		"signed_at_offset":  func(m *BundleManifest) { m.SignedAt = "2026-12-16T09:20:30+00:00" },
		"signed_at_fract":   func(m *BundleManifest) { m.SignedAt = "2026-12-16T09:20:30.000Z" },
		"signed_at_lower":   func(m *BundleManifest) { m.SignedAt = "2026-12-16T09:20:30z" },
		"signed_at_space":   func(m *BundleManifest) { m.SignedAt = "2026-12-16 09:20:30Z" },
		"signed_at_invalid": func(m *BundleManifest) { m.SignedAt = "2026-13-16T09:20:30Z" },
		"signed_at_long":    func(m *BundleManifest) { m.SignedAt = "2026-12-16T09:20:30+0000" },
	}
	for name, mutate := range cases {
		m := valid
		mutate(&m)
		if _, err := CanonicalBundleManifestBytes(m); err == nil {
			t.Errorf("%s: expected canonical manifest rejection", name)
		}
	}
}

func TestParseBundleSignatureEnvelopeStrict(t *testing.T) {
	_, _, priv, _, keyID := testKeyPair(t)
	envJSON, env, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, _, err := ParseBundleSignatureEnvelope(envJSON); err != nil {
		t.Fatalf("base envelope rejected: %v", err)
	}

	sigB64 := env.Signature
	sha := env.Manifest.BundleSHA256
	manifestFmt := `{"version":1,"alg":"ECDSA-P256-SHA256-DER","key_id":"` + keyID + `","signed_at":"2026-01-01T00:00:00Z","bundle_sha256":"` + sha + `"}`
	validManifest := manifestFmt
	validEnvelope := `{"manifest":` + validManifest + `,"signature":"` + sigB64 + `"}`

	quote := func(s string) string { return `"` + s + `"` }
	manifests := map[string]string{
		"version_float":    strings.Replace(validManifest, `"version":1`, `"version":1.0`, 1),
		"version_exp":      strings.Replace(validManifest, `"version":1`, `"version":1e0`, 1),
		"version_string":   strings.Replace(validManifest, `"version":1`, `"version":"1"`, 1),
		"version_two":      strings.Replace(validManifest, `"version":1`, `"version":2`, 1),
		"version_null":     strings.Replace(validManifest, `"version":1`, `"version":null`, 1),
		"dup_version":      strings.Replace(validManifest, `"version":1`, `"version":1,"version":1`, 1),
		"dup_alg":          strings.Replace(validManifest, `"alg":`, `"alg":"x","alg":`, 1),
		"dup_key_id":       strings.Replace(validManifest, `"key_id":`, `"key_id":"x","key_id":`, 1),
		"dup_signed_at":    strings.Replace(validManifest, `"signed_at":`, `"signed_at":"x","signed_at":`, 1),
		"dup_bundle_sha":   strings.Replace(validManifest, `"bundle_sha256":`, `"bundle_sha256":"x","bundle_sha256":`, 1),
		"case_alg":         strings.Replace(validManifest, `"alg":`, `"Alg":`, 1),
		"case_version":     strings.Replace(validManifest, `"version":`, `"Version":`, 1),
		"unknown_key":      strings.Replace(validManifest, `"version":1`, `"version":1,"extra":true`, 1),
		"missing_version":  strings.Replace(validManifest, `"version":1,`, ``, 1),
		"missing_alg":      strings.Replace(validManifest, `"alg":"ECDSA-P256-SHA256-DER",`, ``, 1),
		"missing_key_id":   strings.Replace(validManifest, `"key_id":"`+keyID+`",`, ``, 1),
		"missing_signed":   strings.Replace(validManifest, `"signed_at":"2026-01-01T00:00:00Z",`, ``, 1),
		"missing_sha":      strings.Replace(validManifest, `"bundle_sha256":"`+sha+`"`, ``, 1),
		"alg_null":         strings.Replace(validManifest, `"alg":"ECDSA-P256-SHA256-DER"`, `"alg":null`, 1),
		"keyid_number":     strings.Replace(validManifest, `"key_id":"`+keyID+`"`, `"key_id":1`, 1),
		"sha_upper":        strings.Replace(validManifest, `"bundle_sha256":"`+sha+`"`, `"bundle_sha256":"`+strings.ToUpper(sha)+`"`, 1),
		"signed_offset":    strings.Replace(validManifest, `"2026-01-01T00:00:00Z"`, `"2026-01-01T00:00:00+00:00"`, 1),
		"signed_fraction":  strings.Replace(validManifest, `"2026-01-01T00:00:00Z"`, `"2026-01-01T00:00:00.000Z"`, 1),
		"signed_non_utc":   strings.Replace(validManifest, `"2026-01-01T00:00:00Z"`, `"2026-01-01T01:00:00+01:00"`, 1),
		"signed_trailing":  strings.Replace(validManifest, `"2026-01-01T00:00:00Z"`, `"2026-01-01T00:00:00Z "`, 1),
		"manifest_not_obj": `[]`,
	}

	reject := map[string]string{
		"empty":                ``,
		"top_array":            `[` + validManifest + `,` + quote(sigB64) + `]`,
		"top_string":           quote("x"),
		"top_dup_manifest":     `{"manifest":` + validManifest + `,"signature":"` + sigB64 + `","manifest":` + validManifest + `}`,
		"top_dup_signature":    `{"manifest":` + validManifest + `,"signature":"` + sigB64 + `","signature":"` + sigB64 + `"}`,
		"top_case_manifest":    `{"Manifest":` + validManifest + `,"signature":"` + sigB64 + `"}`,
		"top_case_signature":   `{"manifest":` + validManifest + `,"Signature":"` + sigB64 + `"}`,
		"top_unknown_key":      `{"manifest":` + validManifest + `,"signature":"` + sigB64 + `","extra":1}`,
		"top_missing_manifest": `{"signature":"` + sigB64 + `"}`,
		"top_missing_sig":      `{"manifest":` + validManifest + `}`,
		"sig_null":             `{"manifest":` + validManifest + `,"signature":null}`,
		"sig_number":           `{"manifest":` + validManifest + `,"signature":1}`,
		"sig_empty":            `{"manifest":` + validManifest + `,"signature":""}`,
		"sig_whitespace":       `{"manifest":` + validManifest + `,"signature":" ` + sigB64 + `"}`,
		"sig_newline":          `{"manifest":` + validManifest + `,"signature":"\n` + sigB64 + `"}`,
		"sig_invalid_base64":   `{"manifest":` + validManifest + `,"signature":"!!!"}`,
		"sig_noncanonical_b64": `{"manifest":` + validManifest + `,"signature":"AB=="}`,
		"trailing_object":      validEnvelope + `{}`,
		"trailing_token":       validEnvelope + ` null`,
		"trailing_garbage":     validEnvelope + `x`,
		"missing_closing":      validEnvelope[:len(validEnvelope)-1],
	}
	for name, manifest := range manifests {
		reject["manifest_"+name] = `{"manifest":` + manifest + `,"signature":"` + sigB64 + `"}`
	}
	for name, data := range reject {
		if _, _, err := ParseBundleSignatureEnvelope([]byte(data)); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}

	if _, _, err := ParseBundleSignatureEnvelope([]byte("  " + validEnvelope + " \n\t")); err != nil {
		t.Fatalf("valid envelope with surrounding whitespace rejected: %v", err)
	}
	if _, _, err := ParseBundleSignatureEnvelope([]byte(strings.Repeat(" ", OfflineBundleSigMaxBytes+1))); err == nil {
		t.Fatalf("expected oversized signature rejection")
	}
	if _, _, err := ParseBundleSignatureEnvelope([]byte(strings.Repeat(" ", OfflineBundleSigMaxBytes))); err == nil {
		t.Fatalf("expected invalid whitespace-only signature rejection")
	}
	if _, _, err := ParseBundleSignatureEnvelope(nil); err == nil {
		t.Fatalf("expected empty signature rejection")
	}
}

func TestKeyPEMParsingRejectsInvalidKeys(t *testing.T) {
	_, pubPEM, _, _, _ := testKeyPair(t)

	// Corrupt the last byte of the P-256 point so the curve point is invalid.
	block, _ := pem.Decode(pubPEM)
	corruptDER := append([]byte(nil), block.Bytes...)
	corruptDER[len(corruptDER)-1] ^= 0x01
	corruptPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: corruptDER})

	wrongBlockType := pem.EncodeToMemory(&pem.Block{Type: "ECDSA PUBLIC KEY", Bytes: block.Bytes})
	privBlockType := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block.Bytes})
	badDER := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not der")})
	trailingBlock := append(append([]byte(nil), pubPEM...), pubPEM...)
	trailingGarbage := append(append([]byte(nil), pubPEM...), []byte("trailing garbage")...)

	pubCases := map[string][]byte{
		"empty":            nil,
		"whitespace":       []byte("   \n"),
		"oversized":        bytes.Repeat([]byte("A"), OfflineBundleKeyMaxBytes+1),
		"rsa":              []byte(testRSAPublicPEM),
		"ed25519":          []byte(testEd25519PublicPEM),
		"p384":             []byte(testP384PublicPEM),
		"p224":             []byte(testP224PublicPEM),
		"private_as_pub":   []byte(privBlockType),
		"wrong_block":      []byte(wrongBlockType),
		"invalid_der":      []byte(badDER),
		"invalid_curve":    []byte(corruptPubPEM),
		"trailing_block":   trailingBlock,
		"trailing_garbage": trailingGarbage,
		"not_pem":          []byte("hello"),
	}
	for name, data := range pubCases {
		if _, err := ParseBundlePublicKeyPEM(data); err == nil {
			t.Errorf("public key %s: expected rejection", name)
		}
	}

	ecParams := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	ecParamsWithKey := append(append([]byte(nil), ecParams...), []byte("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n")...)
	privCases := map[string][]byte{
		"empty":            nil,
		"oversized":        bytes.Repeat([]byte("A"), OfflineBundleKeyMaxBytes+1),
		"p384":             []byte(testP384PrivatePEM),
		"p224":             []byte(testP224PrivatePEM),
		"public_as_priv":   pubPEM,
		"ec_parameters":    ecParams,
		"ec_parameters_2":  ecParamsWithKey,
		"unknown_block":    pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}),
		"invalid_der":      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not der")}),
		"invalid_ec_der":   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("not der")}),
		"trailing_garbage": append(append([]byte(nil), []byte(testP384PrivatePEM)...), []byte("x")...),
		"not_pem":          []byte("hello"),
	}
	for name, data := range privCases {
		if _, err := ParseBundlePrivateKeyPEM(data); err == nil {
			t.Errorf("private key %s: expected rejection", name)
		}
	}
	// EC PARAMETERS uses an invalid/short second block, but the hint should be reported.
	if _, err := ParseBundlePrivateKeyPEM(ecParams); err == nil || !strings.Contains(err.Error(), "EC PARAMETERS") {
		t.Errorf("expected EC PARAMETERS hint, got %v", err)
	}

	// Traditional SEC1 EC PRIVATE KEY PEM is accepted.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(ecPriv)
	if err != nil {
		t.Fatalf("marshal EC private key: %v", err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	parsed, err := ParseBundlePrivateKeyPEM(sec1PEM)
	if err != nil {
		t.Fatalf("ParseBundlePrivateKeyPEM SEC1: %v", err)
	}
	if !parsed.Equal(ecPriv) {
		t.Fatalf("SEC1 parsed key mismatch")
	}

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "pub.pem")
	privPath := filepath.Join(dir, "priv.pem")
	writeFile(t, pubPath, pubPEM)
	writeFile(t, privPath, []byte(sec1PEM))
	if _, err := LoadBundlePublicKey(pubPath); err != nil {
		t.Errorf("LoadBundlePublicKey valid: %v", err)
	}
	if _, err := LoadBundlePrivateKey(privPath); err != nil {
		t.Errorf("LoadBundlePrivateKey valid: %v", err)
	}
	if _, err := LoadBundlePublicKey(filepath.Join(dir, "missing")); err == nil {
		t.Errorf("expected missing public key rejection")
	}
	if _, err := LoadBundlePrivateKey(filepath.Join(dir, "missing")); err == nil {
		t.Errorf("expected missing private key rejection")
	}
	oversizedPath := filepath.Join(dir, "big.pem")
	writeFile(t, oversizedPath, bytes.Repeat([]byte("A"), OfflineBundleKeyMaxBytes+1))
	if _, err := LoadBundlePublicKey(oversizedPath); err == nil {
		t.Errorf("expected oversized public key file rejection")
	}
	if _, err := LoadBundlePrivateKey(oversizedPath); err == nil {
		t.Errorf("expected oversized private key file rejection")
	}
}

func TestSignOfflineBundleBytesRejectsBadKeysAndOversize(t *testing.T) {
	_, _, priv, _, _ := testKeyPair(t)
	raw := []byte(testBundleJSON)

	if _, _, err := SignOfflineBundleBytes(raw, nil, time.Now()); err == nil {
		t.Fatalf("expected nil private key rejection")
	}
	badCurve := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384()}}
	if _, _, err := SignOfflineBundleBytes(raw, badCurve, time.Now()); err == nil {
		t.Fatalf("expected wrong-curve private key rejection")
	}
	badPoint := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}}
	if _, _, err := SignOfflineBundleBytes(raw, badPoint, time.Now()); err == nil {
		t.Fatalf("expected invalid private key point rejection")
	}
	if _, _, err := SignOfflineBundleBytes(make([]byte, OfflineBundleMaxBytes+1), priv, time.Now()); err == nil {
		t.Fatalf("expected oversized bundle rejection")
	}
}

func TestLoadOfflineBundleFailClosedOptions(t *testing.T) {
	_, pubPEM, priv, pub, _ := testKeyPair(t)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := DefaultBundleSignaturePath(bundlePath)
	writeFile(t, bundlePath, []byte(testBundleJSON))
	envJSON, _, err := SignOfflineBundleBytes([]byte(testBundleJSON), priv, time.Now().UTC())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	writeFile(t, sigPath, envJSON)

	// Missing key fails before reading the bundle.
	missingBundle := filepath.Join(dir, "does-not-exist.json")
	if _, err := LoadOfflineBundleWithOptions(missingBundle, BundleLoadOptions{RequireSignature: true}); err == nil {
		t.Fatalf("expected fail-closed error without public key")
	} else if !strings.Contains(err.Error(), "requires a configured P-256 public key") {
		t.Fatalf("unexpected error without public key: %v", err)
	}

	// Legacy unsigned load works when no signature is requested.
	legacy, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{})
	if err != nil {
		t.Fatalf("legacy load: %v", err)
	}
	if legacy.Verified || legacy.Manifest != nil || legacy.Bundle == nil {
		t.Fatalf("unexpected legacy result: %+v", legacy)
	}
	legacyUnchanged, changed, err := LoadOfflineBundleIfChanged(bundlePath, legacy.BundleSHA256, BundleLoadOptions{})
	if err != nil || changed || legacyUnchanged.Bundle != nil || legacyUnchanged.Verified || legacyUnchanged.Manifest != nil {
		t.Fatalf("unexpected legacy unchanged result: %+v changed=%v err=%v", legacyUnchanged, changed, err)
	}

	// RequireSignature with a valid public key path succeeds.
	pubPath := filepath.Join(dir, "pub.pem")
	writeFile(t, pubPath, pubPEM)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKeyPath: pubPath, RequireSignature: true}); err != nil {
		t.Fatalf("load with pubkey path: %v", err)
	}

	// Missing .sig fails closed.
	if err := os.Remove(sigPath); err != nil {
		t.Fatalf("remove sig: %v", err)
	}
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKey: pub}); err == nil {
		t.Fatalf("expected missing signature file rejection")
	}
	if _, _, err := LoadOfflineBundleIfChanged(bundlePath, sha256Hex([]byte(testBundleJSON)), BundleLoadOptions{PublicKey: pub}); err == nil {
		t.Fatalf("expected missing signature file rejection on unchanged check")
	}

	// Oversized .sig file fails closed (bounded read).
	writeFile(t, sigPath, bytes.Repeat([]byte("A"), OfflineBundleSigMaxBytes+1))
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKey: pub}); err == nil {
		t.Fatalf("expected oversized signature file rejection")
	}

	// Invalid public key path fails closed.
	badPubPath := filepath.Join(dir, "badpub.pem")
	writeFile(t, badPubPath, []byte(testP384PublicPEM))
	writeFile(t, sigPath, envJSON)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKeyPath: badPubPath}); err == nil {
		t.Fatalf("expected invalid public key file rejection")
	}

	// Invalid public key option fails closed before bundle read.
	badPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	if _, err := LoadOfflineBundleWithOptions(missingBundle, BundleLoadOptions{PublicKey: badPub}); err == nil {
		t.Fatalf("expected invalid public key option rejection")
	}

	// Invalid JSON bundle with matching signature? Signature must verify first; use tampered sig.
	invalidBundlePath := filepath.Join(dir, "invalid.json")
	writeFile(t, invalidBundlePath, []byte(`not json`))
	writeFile(t, DefaultBundleSignaturePath(invalidBundlePath), envJSON)
	if _, err := LoadOfflineBundleWithOptions(invalidBundlePath, BundleLoadOptions{PublicKey: pub}); err == nil {
		t.Fatalf("expected verification failure for invalid JSON bundle")
	} else if strings.Contains(err.Error(), "parse offline bundle") {
		t.Fatalf("expected verification before parse, got %v", err)
	}
}

const testOpenSSLSEC1PrivatePEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEINsDp0OKScfE11Dgs33jUb1kkL7JMHGOr6IgIF0TAXfFoAoGCCqGSM49
AwEHoUQDQgAENg46V6ufKm+GLfF3Rdw/Vur2ViScgPyXvlgLY3F7yM1GIHuLoNxD
ghW+vIDTR2J7DvdM5wwLyV88XqrLGPv8Yw==
-----END EC PRIVATE KEY-----
`

const testOpenSSLPKCS8PrivatePEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2wOnQ4pJx8TXUOCz
feNRvWSQvskwcY6voiAgXRMBd8WhRANCAAQ2DjpXq58qb4Yt8XdF3D9W6vZWJJyA
/Je+WAtjcXvIzUYge4ug3EOCFb68gNNHYnsO90znDAvJXzxeqssY+/xj
-----END PRIVATE KEY-----
`

func testDERSequence(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	out, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      bytes.Join(parts, nil),
	})
	if err != nil {
		t.Fatalf("marshal DER sequence: %v", err)
	}
	return out
}

func testDERElements(t *testing.T, der []byte) []asn1.RawValue {
	t.Helper()
	elems, err := keymaterial.SplitDERSequence(der)
	if err != nil {
		t.Fatalf("split DER sequence: %v", err)
	}
	return elems
}

func testDERParts(elems []asn1.RawValue) [][]byte {
	parts := make([][]byte, 0, len(elems))
	for _, elem := range elems {
		parts = append(parts, elem.FullBytes)
	}
	return parts
}

func testDEROctetString(t *testing.T, data []byte) []byte {
	t.Helper()
	out, err := asn1.Marshal(data)
	if err != nil {
		t.Fatalf("marshal DER octet string: %v", err)
	}
	return out
}

func TestParseBundlePublicKeyPEMRejectsAmbiguousDER(t *testing.T) {
	_, pubPEM, _, _, _ := testKeyPair(t)
	block, _ := pem.Decode(pubPEM)
	elems := testDERElements(t, block.Bytes)
	if len(elems) != 2 {
		t.Fatalf("SPKI has %d elements, want 2", len(elems))
	}
	algElems := testDERElements(t, elems[0].FullBytes)
	if len(algElems) != 2 {
		t.Fatalf("AlgorithmIdentifier has %d elements, want 2", len(algElems))
	}
	nullDER := []byte{0x05, 0x00}

	extraOuter := testDERSequence(t, elems[0].FullBytes, elems[1].FullBytes, nullDER)
	extraAlgSeq := testDERSequence(t, algElems[0].FullBytes, algElems[1].FullBytes, nullDER)
	extraAlg := testDERSequence(t, extraAlgSeq, elems[1].FullBytes)

	cases := map[string][]byte{
		"extra_outer_element": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: extraOuter}),
		"extra_alg_element":   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: extraAlg}),
	}
	for name, data := range cases {
		if _, err := ParseBundlePublicKeyPEM(data); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	if _, err := ParseBundlePublicKeyPEM(pubPEM); err != nil {
		t.Fatalf("valid public key rejected: %v", err)
	}
}

func TestParseBundlePrivateKeyPEMRejectsAmbiguousDER(t *testing.T) {
	privPEM, _, _, _, _ := testKeyPair(t)
	block, _ := pem.Decode(privPEM)
	elems := testDERElements(t, block.Bytes)
	if len(elems) != 3 {
		t.Fatalf("PKCS#8 has %d elements, want 3", len(elems))
	}
	algElems := testDERElements(t, elems[1].FullBytes)
	innerElems := testDERElements(t, elems[2].Bytes)
	nullDER := []byte{0x05, 0x00}

	pkcs8ExtraOuter := testDERSequence(t,
		elems[0].FullBytes, elems[1].FullBytes, elems[2].FullBytes, nullDER)
	algExtraSeq := testDERSequence(t,
		algElems[0].FullBytes, algElems[1].FullBytes, nullDER)
	pkcs8ExtraAlg := testDERSequence(t,
		elems[0].FullBytes, algExtraSeq, elems[2].FullBytes)
	innerParts := append(testDERParts(innerElems), nullDER)
	innerExtra := testDERSequence(t, innerParts...)
	pkcs8ExtraInner := testDERSequence(t,
		elems[0].FullBytes, elems[1].FullBytes, testDEROctetString(t, innerExtra))

	privCases := map[string][]byte{
		"pkcs8_extra_outer": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraOuter}),
		"pkcs8_extra_alg":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraAlg}),
		"pkcs8_extra_inner": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraInner}),
	}
	for name, data := range privCases {
		if _, err := ParseBundlePrivateKeyPEM(data); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(ecPriv)
	if err != nil {
		t.Fatalf("marshal EC private key: %v", err)
	}
	sec1Elems := testDERElements(t, sec1DER)
	sec1ExtraSeq := testDERSequence(t, append(testDERParts(sec1Elems), nullDER)...)
	sec1Extra := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1ExtraSeq})
	if _, err := ParseBundlePrivateKeyPEM(sec1Extra); err == nil {
		t.Errorf("sec1_extra_element: expected rejection")
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	if _, err := ParseBundlePrivateKeyPEM(sec1PEM); err != nil {
		t.Fatalf("valid SEC1 private key rejected: %v", err)
	}
	if _, err := ParseBundlePrivateKeyPEM(privPEM); err != nil {
		t.Fatalf("valid PKCS#8 private key rejected: %v", err)
	}

	// Conflicting outer P-256 and inner P-384 curve OID inside PKCS#8.
	p384OID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 34})
	if err != nil {
		t.Fatalf("marshal P-384 OID: %v", err)
	}
	paramTag0, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      p384OID,
	})
	if err != nil {
		t.Fatalf("marshal param tag 0: %v", err)
	}
	innerConflict := testDERSequence(t, innerElems[0].FullBytes, innerElems[1].FullBytes, paramTag0)
	pkcs8Conflict := testDERSequence(t, elems[0].FullBytes, elems[1].FullBytes, testDEROctetString(t, innerConflict))
	if _, err := ParseBundlePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Conflict})); err == nil {
		t.Errorf("pkcs8_conflicting_inner_curve: expected rejection")
	}

	// SEC1 key with invalid/mismatched embedded public point.
	badPubBits, err := asn1.Marshal(asn1.BitString{Bytes: bytes.Repeat([]byte{0x04}, 65), BitLength: 65 * 8})
	if err != nil {
		t.Fatalf("marshal bad pub bitstring: %v", err)
	}
	pubTag1, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        1,
		IsCompound: true,
		Bytes:      badPubBits,
	})
	if err != nil {
		t.Fatalf("marshal pub tag 1: %v", err)
	}
	sec1BadPub := testDERSequence(t, sec1Elems[0].FullBytes, sec1Elems[1].FullBytes, sec1Elems[2].FullBytes, pubTag1)
	if _, err := ParseBundlePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1BadPub})); err == nil {
		t.Errorf("sec1_invalid_embedded_pub: expected rejection")
	}
}

func TestParseBundlePrivateKeyPEMAcceptsOpenSSLKeys(t *testing.T) {
	sec1, err := ParseBundlePrivateKeyPEM([]byte(testOpenSSLSEC1PrivatePEM))
	if err != nil {
		t.Fatalf("parse OpenSSL SEC1 private key: %v", err)
	}
	pkcs8, err := ParseBundlePrivateKeyPEM([]byte(testOpenSSLPKCS8PrivatePEM))
	if err != nil {
		t.Fatalf("parse OpenSSL PKCS#8 private key: %v", err)
	}
	if !sec1.Equal(pkcs8) {
		t.Fatalf("OpenSSL SEC1 and PKCS#8 keys differ")
	}
}

func TestParseOfflineBundleEPSSKeyErrorsDoNotInjectLogLines(t *testing.T) {
	raw := []byte(`{"generated_at":"2026-01-01T00:00:00Z","advisories":[],"kev_cves":{},"epss_scores":{"CVE-2026-0001\nInjected":true}}`)
	_, err := ParseOfflineBundle(raw)
	if err == nil {
		t.Fatal("expected invalid EPSS entry rejection")
	}
	if strings.ContainsAny(err.Error(), "\r\n") {
		t.Errorf("error injects line break: %q", err.Error())
	}
}

func TestBundleSignaturePathAndKeyIDDeterministic(t *testing.T) {
	if got := DefaultBundleSignaturePath("/tmp/x/bundle.json"); got != "/tmp/x/bundle.json.sig" {
		t.Fatalf("DefaultBundleSignaturePath = %q", got)
	}
	privPEM1, _, keyID1, err := GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair: %v", err)
	}
	priv1, err := ParseBundlePrivateKeyPEM(privPEM1)
	if err != nil {
		t.Fatalf("parse priv: %v", err)
	}
	id, err := BundleKeyID(&priv1.PublicKey)
	if err != nil || id != keyID1 {
		t.Fatalf("keyID deterministic mismatch: %q %v vs %q", id, err, keyID1)
	}
	privPEM2, _, keyID2, err := GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair 2: %v", err)
	}
	if bytes.Equal(privPEM1, privPEM2) || keyID1 == keyID2 {
		t.Fatalf("expected distinct generated keys")
	}
}

func TestBundleKeyringDefensivePublicKeyCopies(t *testing.T) {
	_, _, priv, pub, id := testKeyPair(t)
	origX := new(big.Int).Set(pub.X)
	origY := new(big.Int).Set(pub.Y)

	kr, err := NewBundleKeyring(pub)
	if err != nil {
		t.Fatalf("NewBundleKeyring: %v", err)
	}

	// Mutating the caller-held public key after construction must not affect the keyring.
	pub.X.SetInt64(1)
	pub.Y.SetInt64(1)

	raw := []byte(testBundleJSON)
	envJSON, _, err := SignOfflineBundleBytes(raw, priv, time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envJSON, kr); err != nil {
		t.Fatalf("verify after mutating input key: %v", err)
	}

	got, ok := kr.Lookup(id)
	if !ok {
		t.Fatalf("Lookup(%s) failed", id)
	}
	if got.X.Cmp(origX) != 0 || got.Y.Cmp(origY) != 0 {
		t.Fatalf("Lookup returned mutated coordinates: X=%s Y=%s", got.X, got.Y)
	}

	// Mutating the key returned by Lookup must not affect the keyring.
	got.X.SetInt64(2)
	got.Y.SetInt64(2)
	again, ok := kr.Lookup(id)
	if !ok || again.X.Cmp(origX) != 0 || again.Y.Cmp(origY) != 0 {
		t.Fatalf("Lookup returned shared mutable key: ok=%v key=%+v", ok, again)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			key, ok := kr.Lookup(id)
			if !ok {
				return
			}
			key.X.SetInt64(3)
			key.Y.SetInt64(3)
		}()
		go func() {
			defer wg.Done()
			if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envJSON, kr); err != nil {
				t.Errorf("concurrent verify: %v", err)
			}
		}()
	}
	wg.Wait()

	if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envJSON, kr); err != nil {
		t.Fatalf("verify after concurrent mutation: %v", err)
	}
}

func TestBundleKeyringRotation(t *testing.T) {
	_, _, privA, pubA, idA := testKeyPair(t)
	_, _, privB, pubB, idB := testKeyPair(t)
	_, _, privC, _, idC := testKeyPair(t)

	kr, err := NewBundleKeyring(pubA, pubB)
	if err != nil {
		t.Fatalf("NewBundleKeyring: %v", err)
	}
	if kr.Len() != 2 {
		t.Fatalf("Keyring Len = %d, want 2", kr.Len())
	}
	ids := kr.KeyIDs()
	wantIDs := []string{idA, idB}
	sort.Strings(wantIDs)
	if len(ids) != 2 || ids[0] != wantIDs[0] || ids[1] != wantIDs[1] {
		t.Fatalf("KeyIDs = %v, want %v", ids, wantIDs)
	}
	ids[0] = strings.Repeat("0", 64)
	if got := kr.KeyIDs(); got[0] != wantIDs[0] {
		t.Fatalf("KeyIDs did not return a defensive copy")
	}
	for _, tc := range []struct {
		id  string
		pub *ecdsa.PublicKey
	}{
		{idA, pubA},
		{idB, pubB},
	} {
		got, ok := kr.Lookup(tc.id)
		if !ok || !got.Equal(tc.pub) {
			t.Fatalf("Lookup(%s) = %v, %v", tc.id, got, ok)
		}
	}
	if _, ok := kr.Lookup(idC); ok {
		t.Fatalf("unexpected lookup match for unknown key")
	}
	if _, ok := kr.Lookup(""); ok {
		t.Fatalf("unexpected lookup match for empty key id")
	}

	var nilKR *BundleKeyring
	if nilKR.Len() != 0 {
		t.Fatalf("nil keyring Len = %d, want 0", nilKR.Len())
	}
	if len(nilKR.KeyIDs()) != 0 {
		t.Fatalf("nil keyring KeyIDs = %v, want empty", nilKR.KeyIDs())
	}
	if _, ok := nilKR.Lookup(idA); ok {
		t.Fatalf("nil keyring lookup succeeded")
	}

	if _, err := NewBundleKeyring(); err == nil {
		t.Fatalf("expected empty keyring rejection")
	}
	if _, err := NewBundleKeyring(nil); err == nil {
		t.Fatalf("expected nil key rejection")
	}
	if _, err := NewBundleKeyring(pubA, pubA); err == nil {
		t.Fatalf("expected duplicate key rejection")
	}
	extraKeys := []*ecdsa.PublicKey{pubA, pubB}
	for len(extraKeys) <= OfflineBundleMaxKeys {
		_, _, _, pub, _ := testKeyPair(t)
		extraKeys = append(extraKeys, pub)
	}
	if _, err := NewBundleKeyring(extraKeys...); err == nil {
		t.Fatalf("expected oversized keyring rejection")
	}
	if krMax, err := NewBundleKeyring(extraKeys[:OfflineBundleMaxKeys]...); err != nil || krMax.Len() != OfflineBundleMaxKeys {
		t.Fatalf("max-size keyring: len=%d err=%v", krMax.Len(), err)
	}

	raw := []byte(testBundleJSON)
	signedAt := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	envA, _, err := SignOfflineBundleBytes(raw, privA, signedAt)
	if err != nil {
		t.Fatalf("sign A: %v", err)
	}
	envB, _, err := SignOfflineBundleBytes(raw, privB, signedAt)
	if err != nil {
		t.Fatalf("sign B: %v", err)
	}
	envC, _, err := SignOfflineBundleBytes(raw, privC, signedAt)
	if err != nil {
		t.Fatalf("sign C: %v", err)
	}

	mA, err := VerifyOfflineBundleBytesWithKeyring(raw, envA, kr)
	if err != nil || mA == nil || mA.KeyID != idA {
		t.Fatalf("verify A with keyring: manifest=%+v err=%v", mA, err)
	}
	mB, err := VerifyOfflineBundleBytesWithKeyring(raw, envB, kr)
	if err != nil || mB == nil || mB.KeyID != idB {
		t.Fatalf("verify B with keyring: manifest=%+v err=%v", mB, err)
	}
	if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envC, kr); err == nil {
		t.Fatalf("expected unknown key C rejection")
	} else if !strings.Contains(err.Error(), "bundle signature key_id does not match any configured public key") {
		t.Fatalf("unexpected unknown key error: %v", err)
	}
	if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envA, nil); err == nil {
		t.Fatalf("expected nil keyring rejection")
	}
	if _, err := VerifyOfflineBundleBytesWithKeyring(raw, envA, &BundleKeyring{}); err == nil {
		t.Fatalf("expected empty keyring rejection")
	}
}

func TestParseBundlePublicKeyringPEM(t *testing.T) {
	pems := make([][]byte, 0, OfflineBundleMaxKeys+1)
	pubs := make([]*ecdsa.PublicKey, 0, OfflineBundleMaxKeys+1)
	ids := make([]string, 0, OfflineBundleMaxKeys+1)
	for i := 0; i < OfflineBundleMaxKeys+1; i++ {
		_, pubPEM, _, pub, id := testKeyPair(t)
		pems = append(pems, pubPEM)
		pubs = append(pubs, pub)
		ids = append(ids, id)
	}
	join := func(parts ...[]byte) []byte {
		return bytes.Join(parts, nil)
	}

	kr16, err := ParseBundlePublicKeyringPEM(join(pems[:OfflineBundleMaxKeys]...))
	if err != nil {
		t.Fatalf("parse 16-key keyring: %v", err)
	}
	if kr16.Len() != OfflineBundleMaxKeys {
		t.Fatalf("16-key keyring Len = %d", kr16.Len())
	}
	for i := 0; i < OfflineBundleMaxKeys; i++ {
		got, ok := kr16.Lookup(ids[i])
		if !ok || !got.Equal(pubs[i]) {
			t.Fatalf("16-key keyring lookup %d failed", i)
		}
	}

	krSingle, err := ParseBundlePublicKeyringPEM(pems[0])
	if err != nil || krSingle.Len() != 1 {
		t.Fatalf("single-key keyring: len=%d err=%v", krSingle.Len(), err)
	}

	spki0, err := x509.MarshalPKIXPublicKey(pubs[0])
	if err != nil {
		t.Fatalf("marshal pub0: %v", err)
	}
	withHeader := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki0, Headers: map[string]string{"X-Test": "1"}})
	nonCanonicalDER := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(append([]byte(nil), spki0...), 0x05, 0x00)})
	invalidDER := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not der")})
	wrongType := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: spki0})
	malformedPreceding := join([]byte("-----BEGIN PUBLIC KEY-----\nnotvalidbase64!!!\n-----END PUBLIC KEY-----\n"), pems[0])
	strayBegin := join([]byte("-----BEGIN PUBLIC KEY-----\n"), pems[0])
	badSecond := join(pems[0], wrongType)

	cases := map[string][]byte{
		"empty":                 nil,
		"whitespace":            []byte(" \n\t"),
		"oversized":             bytes.Repeat([]byte("A"), OfflineBundleKeyMaxBytes+1),
		"too_many_keys":         join(pems...),
		"duplicate_key":         join(pems[0], pems[0]),
		"duplicate_after_other": join(pems[0], pems[1], pems[0]),
		"pem_headers":           withHeader,
		"leading_garbage":       join([]byte("garbage\n"), pems[0]),
		"trailing_garbage":      join(pems[0], []byte("trailing\n")),
		"interleaved_garbage":   join(pems[0], []byte("garbage\n"), pems[1]),
		"malformed_preceding":   malformedPreceding,
		"stray_begin":           strayBegin,
		"non_canonical_der":     nonCanonicalDER,
		"invalid_der":           invalidDER,
		"non_public_key_block":  wrongType,
		"second_bad_block":      badSecond,
		"p384_key":              []byte(testP384PublicPEM),
		"p224_key":              []byte(testP224PublicPEM),
		"rsa_key":               []byte(testRSAPublicPEM),
	}
	for name, data := range cases {
		if _, err := ParseBundlePublicKeyringPEM(data); err == nil {
			t.Errorf("%s: expected keyring rejection", name)
		}
	}

	if _, err := ParseBundlePublicKeyPEM(join(pems[0], pems[1])); err == nil {
		t.Fatalf("expected single-key parser to reject 2-key PEM")
	}
	if _, err := ParseBundlePublicKeyPEM(pems[0]); err != nil {
		t.Fatalf("single-key parser rejected valid PEM: %v", err)
	}

	dir := t.TempDir()
	keyringPath := filepath.Join(dir, "keyring.pem")
	writeFile(t, keyringPath, join(pems[0], pems[1]))
	loaded, err := LoadBundlePublicKeyring(keyringPath)
	if err != nil || loaded.Len() != 2 {
		t.Fatalf("LoadBundlePublicKeyring: len=%d err=%v", loaded.Len(), err)
	}
	if _, ok := loaded.Lookup(ids[1]); !ok {
		t.Fatalf("loaded keyring missing second key")
	}
	if _, err := LoadBundlePublicKeyring(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatalf("expected missing keyring rejection")
	}
	badKeyringPath := filepath.Join(dir, "bad.pem")
	writeFile(t, badKeyringPath, join(pems[0], []byte("junk")))
	if _, err := LoadBundlePublicKeyring(badKeyringPath); err == nil {
		t.Fatalf("expected invalid keyring file rejection")
	}
	oversizedPath := filepath.Join(dir, "big.pem")
	writeFile(t, oversizedPath, bytes.Repeat([]byte("A"), OfflineBundleKeyMaxBytes+1))
	if _, err := LoadBundlePublicKeyring(oversizedPath); err == nil {
		t.Fatalf("expected oversized keyring file rejection")
	}
}

func TestValidateBundleFreshnessClockBoundaries(t *testing.T) {
	if OfflineBundleMaxKeys != 16 {
		t.Fatalf("OfflineBundleMaxKeys = %d, want 16", OfflineBundleMaxKeys)
	}
	if BundleMaxFutureSkew != 5*time.Minute {
		t.Fatalf("BundleMaxFutureSkew = %s, want 5m", BundleMaxFutureSkew)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	maxAge := 10 * time.Minute
	manifestAt := func(signedAt time.Time) *BundleManifest {
		return &BundleManifest{
			Version:      BundleSignatureVersion,
			Alg:          BundleSignatureAlg,
			KeyID:        strings.Repeat("a", 64),
			SignedAt:     signedAt.UTC().Format(time.RFC3339),
			BundleSHA256: strings.Repeat("b", 64),
		}
	}

	atLower := now.Add(-maxAge)
	signedAt, expiresAt, err := ValidateBundleFreshness(manifestAt(atLower), maxAge, now)
	if err != nil {
		t.Fatalf("exact lower boundary rejected: %v", err)
	}
	if !signedAt.Equal(atLower) || !expiresAt.Equal(now) {
		t.Fatalf("lower boundary times: signed=%s expires=%s", signedAt, expiresAt)
	}
	expiredAt := now.Add(-maxAge - time.Second)
	if _, _, err := ValidateBundleFreshness(manifestAt(expiredAt), maxAge, now); err == nil {
		t.Fatalf("expected expired manifest rejection")
	} else if !strings.Contains(err.Error(), "signed_at") || !strings.Contains(err.Error(), "max_age") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("unexpected expired error: %v", err)
	}

	atUpper := now.Add(BundleMaxFutureSkew)
	signedAt, expiresAt, err = ValidateBundleFreshness(manifestAt(atUpper), maxAge, now)
	if err != nil {
		t.Fatalf("exact upper boundary rejected: %v", err)
	}
	if !signedAt.Equal(atUpper) || !expiresAt.Equal(atUpper.Add(maxAge)) {
		t.Fatalf("upper boundary times: signed=%s expires=%s", signedAt, expiresAt)
	}
	tooFuture := now.Add(BundleMaxFutureSkew + time.Second)
	if _, _, err := ValidateBundleFreshness(manifestAt(tooFuture), maxAge, now); err == nil {
		t.Fatalf("expected future-skewed manifest rejection")
	} else if !strings.Contains(err.Error(), "signed_at") || !strings.Contains(err.Error(), "future") {
		t.Fatalf("unexpected future-skew error: %v", err)
	}

	old := now.Add(-72 * time.Hour)
	signedAt, expiresAt, err = ValidateBundleFreshness(manifestAt(old), 0, now)
	if err != nil {
		t.Fatalf("max_age=0 rejected old manifest: %v", err)
	}
	if !signedAt.Equal(old) || !expiresAt.IsZero() {
		t.Fatalf("max_age=0 times: signed=%s expires=%s", signedAt, expiresAt)
	}

	if _, _, err := ValidateBundleFreshness(manifestAt(now), -time.Second, now); err == nil {
		t.Fatalf("expected negative max_age rejection")
	} else if !strings.Contains(err.Error(), "offline bundle max_age must not be negative") {
		t.Fatalf("unexpected negative max_age error: %v", err)
	}
	if _, _, err := ValidateBundleFreshness(nil, maxAge, now); err == nil {
		t.Fatalf("expected nil manifest rejection")
	}
	badManifest := manifestAt(now)
	badManifest.SignedAt = "2026-12-22T12:00:00.000Z"
	if _, _, err := ValidateBundleFreshness(badManifest, maxAge, now); err == nil {
		t.Fatalf("expected noncanonical signed_at rejection")
	}

	recent := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	signedAt, expiresAt, err = ValidateBundleFreshness(manifestAt(recent), time.Hour, time.Time{})
	if err != nil {
		t.Fatalf("zero now rejected recent manifest: %v", err)
	}
	if !signedAt.Equal(recent) || !expiresAt.Equal(recent.Add(time.Hour)) {
		t.Fatalf("zero now times: signed=%s expires=%s", signedAt, expiresAt)
	}
	zoneNow := now.In(time.FixedZone("X", 3600))
	signedAt, expiresAt, err = ValidateBundleFreshness(manifestAt(now), maxAge, zoneNow)
	if err != nil || signedAt.Location() != time.UTC || expiresAt.Location() != time.UTC {
		t.Fatalf("zone now freshness: signed=%s expires=%s err=%v", signedAt, expiresAt, err)
	}
}

func TestLoadOfflineBundleIfChangedFreshnessAndRotation(t *testing.T) {
	_, pubPEMA, privA, pubA, idA := testKeyPair(t)
	_, pubPEMB, privB, pubB, idB := testKeyPair(t)
	_, _, privC, pubC, _ := testKeyPair(t)

	krAB, err := NewBundleKeyring(pubA, pubB)
	if err != nil {
		t.Fatalf("NewBundleKeyring: %v", err)
	}
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := DefaultBundleSignaturePath(bundlePath)
	raw := []byte(testBundleJSON)
	gotSHA := sha256Hex(raw)
	writeFile(t, bundlePath, raw)

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	maxAge := 5 * time.Minute
	clockNow := now
	clock := func() time.Time { return clockNow }
	opts := BundleLoadOptions{Keyring: krAB, MaxAge: maxAge, Now: clock}

	missingPath := filepath.Join(dir, "missing.json")
	if _, _, err := LoadOfflineBundleIfChanged(missingPath, "", BundleLoadOptions{MaxAge: -time.Second}); err == nil {
		t.Fatalf("expected negative max_age rejection")
	} else if !strings.Contains(err.Error(), "offline bundle max_age must not be negative") {
		t.Fatalf("unexpected negative max_age error: %v", err)
	}
	if _, err := LoadOfflineBundleWithOptions(missingPath, BundleLoadOptions{MaxAge: time.Minute}); err == nil {
		t.Fatalf("expected positive max_age without trust key rejection")
	} else if !strings.Contains(err.Error(), "requires a configured P-256 public key") {
		t.Fatalf("unexpected missing key error: %v", err)
	}
	if _, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{Keyring: &BundleKeyring{}}); err == nil {
		t.Fatalf("expected empty keyring rejection")
	} else if !strings.Contains(err.Error(), "keyring is empty") {
		t.Fatalf("unexpected empty keyring error: %v", err)
	}

	expiredEnv, _, err := SignOfflineBundleBytes(raw, privA, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	writeFile(t, sigPath, expiredEnv)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, opts); err == nil {
		t.Fatalf("expected expired bundle rejection")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("unexpected expired bundle error: %v", err)
	}
	if _, _, err := LoadOfflineBundleIfChanged(bundlePath, gotSHA, opts); err == nil {
		t.Fatalf("expected expired bundle rejection on unchanged sha")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("unexpected unchanged expired error: %v", err)
	}

	signedA := now.Add(-time.Minute)
	envA, _, err := SignOfflineBundleBytes(raw, privA, signedA)
	if err != nil {
		t.Fatalf("sign A: %v", err)
	}
	writeFile(t, sigPath, envA)
	verified, changed, err := LoadOfflineBundleIfChanged(bundlePath, "", opts)
	if err != nil {
		t.Fatalf("load signed by A: %v", err)
	}
	if !changed || verified.Bundle == nil || !verified.Verified || verified.Manifest == nil {
		t.Fatalf("unexpected A result: changed=%v %+v", changed, verified)
	}
	if verified.KeyID != idA || !verified.SignedAt.Equal(signedA) || !verified.ExpiresAt.Equal(signedA.Add(maxAge)) {
		t.Fatalf("unexpected A metadata: key=%s signed=%s expires=%s", verified.KeyID, verified.SignedAt, verified.ExpiresAt)
	}
	if verified.BundleSHA256 != gotSHA {
		t.Fatalf("A bundle sha = %q", verified.BundleSHA256)
	}

	unchanged, changed, err := LoadOfflineBundleIfChanged(bundlePath, gotSHA, opts)
	if err != nil {
		t.Fatalf("unchanged A load: %v", err)
	}
	if changed || unchanged.Bundle != nil || !unchanged.Verified || unchanged.Manifest == nil {
		t.Fatalf("unexpected unchanged A result: changed=%v %+v", changed, unchanged)
	}
	if unchanged.KeyID != idA || !unchanged.SignedAt.Equal(signedA) || !unchanged.ExpiresAt.Equal(signedA.Add(maxAge)) {
		t.Fatalf("unexpected unchanged A metadata: %+v", unchanged)
	}

	signedB := now.Add(-30 * time.Second)
	envB, _, err := SignOfflineBundleBytes(raw, privB, signedB)
	if err != nil {
		t.Fatalf("sign B: %v", err)
	}
	writeFile(t, sigPath, envB)
	resigned, changed, err := LoadOfflineBundleIfChanged(bundlePath, gotSHA, opts)
	if err != nil {
		t.Fatalf("re-signed B load: %v", err)
	}
	if changed || resigned.Bundle != nil || !resigned.Verified || resigned.Manifest == nil {
		t.Fatalf("unexpected re-signed result: changed=%v %+v", changed, resigned)
	}
	if resigned.KeyID != idB || resigned.Manifest.KeyID != idB {
		t.Fatalf("re-signed key id = %q, manifest = %q, want %q", resigned.KeyID, resigned.Manifest.KeyID, idB)
	}
	if !resigned.SignedAt.Equal(signedB) || !resigned.ExpiresAt.Equal(signedB.Add(maxAge)) {
		t.Fatalf("re-signed times: signed=%s expires=%s", resigned.SignedAt, resigned.ExpiresAt)
	}
	if resigned.BundleSHA256 != gotSHA {
		t.Fatalf("re-signed bundle sha = %q", resigned.BundleSHA256)
	}

	keyringPath := filepath.Join(dir, "keyring.pem")
	writeFile(t, keyringPath, bytes.Join([][]byte{pubPEMA, pubPEMB}, nil))
	viaPath, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{PublicKeyPath: keyringPath, MaxAge: maxAge, Now: clock})
	if err != nil {
		t.Fatalf("load via keyring path: %v", err)
	}
	if !viaPath.Verified || viaPath.KeyID != idB || !viaPath.SignedAt.Equal(signedB) {
		t.Fatalf("unexpected keyring path result: %+v", viaPath)
	}

	envC, _, err := SignOfflineBundleBytes(raw, privC, now)
	if err != nil {
		t.Fatalf("sign C: %v", err)
	}
	writeFile(t, sigPath, envC)
	if _, _, err := LoadOfflineBundleIfChanged(bundlePath, gotSHA, opts); err == nil {
		t.Fatalf("expected unknown key C rejection on unchanged sha")
	} else if !strings.Contains(err.Error(), "bundle signature key_id does not match any configured public key") {
		t.Fatalf("unexpected key C error: %v", err)
	}

	writeFile(t, sigPath, envB)
	precedence, err := LoadOfflineBundleWithOptions(bundlePath, BundleLoadOptions{Keyring: krAB, PublicKey: pubC, MaxAge: maxAge, Now: clock})
	if err != nil || !precedence.Verified || precedence.KeyID != idB {
		t.Fatalf("keyring precedence failed: %+v err=%v", precedence, err)
	}

	envFuture, _, err := SignOfflineBundleBytes(raw, privA, now.Add(BundleMaxFutureSkew+time.Second))
	if err != nil {
		t.Fatalf("sign future: %v", err)
	}
	writeFile(t, sigPath, envFuture)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, opts); err == nil {
		t.Fatalf("expected future-skewed bundle rejection")
	} else if !strings.Contains(err.Error(), "too far in the future") {
		t.Fatalf("unexpected future-skewed error: %v", err)
	}

	envAtSkew, _, err := SignOfflineBundleBytes(raw, privA, now.Add(BundleMaxFutureSkew))
	if err != nil {
		t.Fatalf("sign at skew boundary: %v", err)
	}
	writeFile(t, sigPath, envAtSkew)
	if _, err := LoadOfflineBundleWithOptions(bundlePath, opts); err != nil {
		t.Fatalf("exact future skew boundary rejected: %v", err)
	}
}
