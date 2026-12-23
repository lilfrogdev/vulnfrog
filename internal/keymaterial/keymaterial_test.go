package keymaterial

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testMaxKeyBytes = 64 << 10

func testKeyPair(t *testing.T) (privPEM, pubPEM []byte, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, keyID string) {
	t.Helper()
	privPEM, pubPEM, keyID, err := GenerateP256KeyPair("test")
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	priv, err = ParsePrivateKeyPEM(privPEM, "test", testMaxKeyBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	pub, err = ParsePublicKeyPEM(pubPEM, "test", testMaxKeyBytes)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	return privPEM, pubPEM, priv, pub, keyID
}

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

func testDEROctetString(t *testing.T, data []byte) []byte {
	t.Helper()
	out, err := asn1.Marshal(data)
	if err != nil {
		t.Fatalf("marshal DER octet string: %v", err)
	}
	return out
}

func testDERElements(t *testing.T, der []byte) []asn1.RawValue {
	t.Helper()
	elems, err := SplitDERSequence(der)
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

func TestGenerateP256KeyPairAndKeyID(t *testing.T) {
	privPEM, pubPEM, keyID, err := GenerateP256KeyPair("test")
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	if !bytes.Contains(privPEM, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Fatalf("private key PEM is not PKCS#8: %s", privPEM)
	}
	if !bytes.Contains(pubPEM, []byte("-----BEGIN PUBLIC KEY-----")) {
		t.Fatalf("public key PEM is not SPKI: %s", pubPEM)
	}
	if len(keyID) != 64 || strings.ToLower(keyID) != keyID {
		t.Fatalf("keyID = %q, want 64 lowercase hex characters", keyID)
	}
	priv, err := ParsePrivateKeyPEM(privPEM, "test", testMaxKeyBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	pub, err := ParsePublicKeyPEM(pubPEM, "test", testMaxKeyBytes)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	if priv.Curve != elliptic.P256() || pub.Curve != elliptic.P256() {
		t.Fatalf("unexpected curve")
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatalf("parsed public key mismatch")
	}
	gotID, err := KeyID(pub, "test")
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	sum := sha256.Sum256(spki)
	if want := hex.EncodeToString(sum[:]); gotID != want || keyID != want {
		t.Fatalf("keyID = %q, parsed KeyID = %q, want %q", keyID, gotID, want)
	}
	privPEM2, pubPEM2, keyID2, err := GenerateP256KeyPair("test")
	if err != nil {
		t.Fatalf("second GenerateP256KeyPair: %v", err)
	}
	if bytes.Equal(privPEM, privPEM2) || bytes.Equal(pubPEM, pubPEM2) || keyID == keyID2 {
		t.Fatalf("expected distinct generated key pair")
	}
}

func TestValidatePublicAndPrivateKeys(t *testing.T) {
	_, _, priv, pub, _ := testKeyPair(t)
	for _, label := range []string{"bundle", "proof"} {
		cases := []struct {
			name string
			pub  *ecdsa.PublicKey
			want string
		}{
			{"nil", nil, label + " public key is nil"},
			{"wrong_curve", &ecdsa.PublicKey{Curve: elliptic.P384(), X: pub.X, Y: pub.Y}, label + " public key must use curve P-256"},
			{"nil_coords", &ecdsa.PublicKey{Curve: elliptic.P256()}, label + " public key coordinates are nil"},
			{"invalid_point", &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, "invalid " + label + " public key:"},
		}
		for _, tc := range cases {
			err := ValidatePublicKey(tc.pub, label)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("%s %s: err = %v, want prefix %q", label, tc.name, err, tc.want)
			}
			if _, err := KeyID(tc.pub, label); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("%s KeyID %s: err = %v, want prefix %q", label, tc.name, err, tc.want)
			}
		}
		zeroD := *priv
		zeroD.D = big.NewInt(0)
		negD := *priv
		negD.D = big.NewInt(-1)
		badPub := *priv
		badPub.PublicKey = ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
		privCases := []struct {
			name string
			priv *ecdsa.PrivateKey
			want string
		}{
			{"nil", nil, label + " private key is nil"},
			{"wrong_curve", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384(), X: pub.X, Y: pub.Y}, D: priv.D}, label + " private key must use curve P-256"},
			{"nil_scalar", &ecdsa.PrivateKey{PublicKey: priv.PublicKey}, "invalid " + label + " private key scalar"},
			{"zero_scalar", &zeroD, "invalid " + label + " private key scalar"},
			{"negative_scalar", &negD, "invalid " + label + " private key scalar"},
			{"invalid_point", &badPub, "invalid " + label + " public key:"},
		}
		for _, tc := range privCases {
			err := ValidatePrivateKey(tc.priv, label)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("%s %s: err = %v, want prefix %q", label, tc.name, err, tc.want)
			}
		}
	}
	if err := ValidatePublicKey(pub, "test"); err != nil {
		t.Fatalf("valid public key rejected: %v", err)
	}
	if err := ValidatePrivateKey(priv, "test"); err != nil {
		t.Fatalf("valid private key rejected: %v", err)
	}
}

func TestSplitDERSequenceAndSPKIValidation(t *testing.T) {
	_, pubPEM, _, pub, _ := testKeyPair(t)
	block, _ := pem.Decode(pubPEM)
	elems := testDERElements(t, block.Bytes)
	if len(elems) != 2 {
		t.Fatalf("SPKI has %d elements, want 2", len(elems))
	}
	algElems := testDERElements(t, elems[0].FullBytes)
	if len(algElems) != 2 {
		t.Fatalf("AlgorithmIdentifier has %d elements, want 2", len(algElems))
	}
	if err := ValidateSPKIDER(block.Bytes); err != nil {
		t.Fatalf("ValidateSPKIDER valid: %v", err)
	}
	parsed, err := ParsePublicKeyDER(block.Bytes, "test")
	if err != nil || !parsed.Equal(pub) {
		t.Fatalf("ParsePublicKeyDER valid: %v", err)
	}

	splitCases := map[string][]byte{
		"not_sequence":  {0x05, 0x00},
		"trailing_data": {0x30, 0x00, 0x05, 0x00},
		"bad_element":   {0x30, 0x01, 0x05},
	}
	for name, der := range splitCases {
		if _, err := SplitDERSequence(der); err == nil || err.Error() != "invalid DER sequence" {
			t.Errorf("SplitDERSequence %s: err = %v", name, err)
		}
	}

	nullDER := []byte{0x05, 0x00}
	extraOuter := testDERSequence(t, elems[0].FullBytes, elems[1].FullBytes, nullDER)
	extraAlgSeq := testDERSequence(t, algElems[0].FullBytes, algElems[1].FullBytes, nullDER)
	extraAlg := testDERSequence(t, extraAlgSeq, elems[1].FullBytes)
	badAlg := testDERSequence(t, nullDER, elems[1].FullBytes)
	badSubject := testDERSequence(t, elems[0].FullBytes, testDEROctetString(t, []byte{1}))
	spkiCases := []struct {
		name string
		der  []byte
		want string
	}{
		{"extra_outer", extraOuter, "parse test public key: invalid DER"},
		{"extra_alg", extraAlg, "parse test public key: invalid DER"},
		{"bad_subject", badSubject, "parse test public key: invalid DER"},
		{"empty_sequence", []byte{0x30, 0x00}, "parse test public key: invalid DER"},
	}
	for _, tc := range spkiCases {
		if _, err := ParsePublicKeyDER(tc.der, "test"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParsePublicKeyDER %s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	if err := ValidateSPKIDER(badAlg); err == nil || err.Error() != "invalid DER AlgorithmIdentifier" {
		t.Errorf("ValidateSPKIDER bad alg: %v", err)
	}
	if err := ValidateSPKIDER(badSubject); err == nil || err.Error() != "invalid DER subjectPublicKey" {
		t.Errorf("ValidateSPKIDER bad subject: %v", err)
	}
	trailingDER := append(append([]byte(nil), block.Bytes...), 0x05, 0x00)
	if _, err := ParsePublicKeyDER(trailingDER, "test"); err == nil || !strings.Contains(err.Error(), "invalid DER") {
		t.Errorf("ParsePublicKeyDER trailing DER: %v", err)
	}
}

func TestParsePublicKeyPEMStrict(t *testing.T) {
	_, pubPEM, _, pub, _ := testKeyPair(t)
	pubBlock, _ := pem.Decode(pubPEM)
	valid, err := ParsePublicKeyPEM(pubPEM, "test", len(pubPEM))
	if err != nil || !valid.Equal(pub) {
		t.Fatalf("ParsePublicKeyPEM exact limit: %v", err)
	}
	if _, err := ParsePublicKeyPEM(pubPEM, "test", len(pubPEM)-1); err == nil {
		t.Fatalf("expected public key limit rejection")
	}

	corruptDER := append([]byte(nil), pubBlock.Bytes...)
	corruptDER[len(corruptDER)-1] ^= 0x01
	withHeader := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBlock.Bytes, Headers: map[string]string{"X-Test": "1"}})
	spkiTrailing := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(append([]byte(nil), pubBlock.Bytes...), 0x05, 0x00)})
	spkiElems := testDERElements(t, pubBlock.Bytes)
	algElems := testDERElements(t, spkiElems[0].FullBytes)
	nullDER := []byte{0x05, 0x00}
	extraAlgSeq := testDERSequence(t, algElems[0].FullBytes, algElems[1].FullBytes, nullDER)
	extraAlgDER := testDERSequence(t, extraAlgSeq, spkiElems[1].FullBytes)

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	p384DER, err := x509.MarshalPKIXPublicKey(&p384Key.PublicKey)
	if err != nil {
		t.Fatalf("marshal P-384 public key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatalf("marshal Ed25519 public key: %v", err)
	}

	cases := map[string]struct {
		data []byte
		want string
	}{
		"empty":               {nil, "test public key is empty"},
		"oversized":           {bytes.Repeat([]byte("A"), testMaxKeyBytes+1), fmt.Sprintf("test public key exceeds %d bytes", testMaxKeyBytes)},
		"whitespace":          {[]byte("   \n"), "test public key is not valid PEM"},
		"garbage_prefix":      {append([]byte("garbage "), pubPEM...), "test public key is not valid PEM"},
		"malformed_pem":       {[]byte("-----BEGIN PUBLIC KEY-----\nnotvalidbase64!!!\n-----END PUBLIC KEY-----"), "test public key is not valid PEM"},
		"malformed_preceding": {append([]byte("-----BEGIN PUBLIC KEY-----\nnotvalidbase64!!!\n-----END PUBLIC KEY-----\n"), pubPEM...), "public key must contain a single PEM block"},
		"multiple_blocks":     {append(append([]byte(nil), pubPEM...), pubPEM...), "public key must contain a single PEM block"},
		"trailing_garbage":    {append(append([]byte(nil), pubPEM...), []byte("trailing-----")...), "test public key has trailing data after PEM block"},
		"pem_headers":         {withHeader, "test public key PEM block must not contain headers"},
		"wrong_block_type":    {pem.EncodeToMemory(&pem.Block{Type: "ECDSA PUBLIC KEY", Bytes: pubBlock.Bytes}), "test public key PEM block must be PUBLIC KEY"},
		"private_as_public":   {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pubBlock.Bytes}), "test public key PEM block must be PUBLIC KEY"},
		"invalid_der":         {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not der")}), "parse test public key: invalid DER"},
		"spki_trailing_der":   {spkiTrailing, "parse test public key: invalid DER"},
		"extra_alg":           {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: extraAlgDER}), "parse test public key: invalid DER"},
		"invalid_point":       {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: corruptDER}), "test public key"},
		"p384":                {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384DER}), "test public key must use curve P-256"},
		"rsa":                 {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER}), "test public key must be ECDSA"},
		"ed25519":             {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}), "parse test public key: invalid DER"},
	}
	for name, tc := range cases {
		if _, err := ParsePublicKeyPEM(tc.data, "test", testMaxKeyBytes); err == nil {
			t.Errorf("%s: expected rejection", name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %q, want substring %q", name, err, tc.want)
		}
	}
}

func TestParsePrivateKeyPEMStrict(t *testing.T) {
	privPEM, _, priv, _, _ := testKeyPair(t)
	privBlock, _ := pem.Decode(privPEM)
	valid, err := ParsePrivateKeyPEM(privPEM, "test", len(privPEM))
	if err != nil || !valid.Equal(priv) {
		t.Fatalf("ParsePrivateKeyPEM exact limit: %v", err)
	}
	if _, err := ParsePrivateKeyPEM(privPEM, "test", len(privPEM)-1); err == nil {
		t.Fatalf("expected private key limit rejection")
	}

	sec1DER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	if parsed, err := ParsePrivateKeyPEM(sec1PEM, "test", testMaxKeyBytes); err != nil || !parsed.Equal(priv) {
		t.Fatalf("ParsePrivateKeyPEM SEC1: %v", err)
	}

	outerElems := testDERElements(t, privBlock.Bytes)
	if len(outerElems) != 3 {
		t.Fatalf("PKCS#8 has %d elements, want 3", len(outerElems))
	}
	algElems := testDERElements(t, outerElems[1].FullBytes)
	innerElems := testDERElements(t, outerElems[2].Bytes)
	sec1Elems := testDERElements(t, sec1DER)
	nullDER := []byte{0x05, 0x00}

	innerExtra := testDERSequence(t, append(testDERParts(innerElems), nullDER)...)
	pkcs8ExtraInner := testDERSequence(t, outerElems[0].FullBytes, outerElems[1].FullBytes, testDEROctetString(t, innerExtra))
	pkcs8ExtraOuter := testDERSequence(t, outerElems[0].FullBytes, outerElems[1].FullBytes, outerElems[2].FullBytes, nullDER)
	algExtraSeq := testDERSequence(t, algElems[0].FullBytes, algElems[1].FullBytes, nullDER)
	pkcs8ExtraAlg := testDERSequence(t, outerElems[0].FullBytes, algExtraSeq, outerElems[2].FullBytes)
	p384OID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 34})
	if err != nil {
		t.Fatalf("marshal P-384 OID: %v", err)
	}
	paramTag0, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: p384OID})
	if err != nil {
		t.Fatalf("marshal param tag 0: %v", err)
	}
	innerConflict := testDERSequence(t, innerElems[0].FullBytes, innerElems[1].FullBytes, paramTag0)
	pkcs8Conflict := testDERSequence(t, outerElems[0].FullBytes, outerElems[1].FullBytes, testDEROctetString(t, innerConflict))
	versionOne, err := asn1.Marshal(1)
	if err != nil {
		t.Fatalf("marshal version: %v", err)
	}
	pkcs8WrongVersion := testDERSequence(t, versionOne, outerElems[1].FullBytes, outerElems[2].FullBytes)

	sec1Extra := testDERSequence(t, append(testDERParts(sec1Elems), nullDER)...)
	badPubBits, err := asn1.Marshal(asn1.BitString{Bytes: bytes.Repeat([]byte{0x04}, 65), BitLength: 65 * 8})
	if err != nil {
		t.Fatalf("marshal bad public bitstring: %v", err)
	}
	pubTag1, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: badPubBits})
	if err != nil {
		t.Fatalf("marshal pub tag 1: %v", err)
	}
	sec1BadPub := testDERSequence(t, sec1Elems[0].FullBytes, sec1Elems[1].FullBytes, sec1Elems[2].FullBytes, pubTag1)

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 private key: %v", err)
	}
	p384PKCS8, err := x509.MarshalPKCS8PrivateKey(p384Priv)
	if err != nil {
		t.Fatalf("marshal P-384 PKCS#8: %v", err)
	}
	p384SEC1, err := x509.MarshalECPrivateKey(p384Priv)
	if err != nil {
		t.Fatalf("marshal P-384 SEC1: %v", err)
	}
	ecParams := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	sec1Trailing := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: append(append([]byte(nil), sec1DER...), nullDER...)})

	cases := map[string]struct {
		data []byte
		want string
	}{
		"empty":                {nil, "test private key is empty"},
		"oversized":            {bytes.Repeat([]byte("A"), testMaxKeyBytes+1), fmt.Sprintf("test private key exceeds %d bytes", testMaxKeyBytes)},
		"garbage_prefix":       {append([]byte("garbage "), privPEM...), "test private key is not valid PEM"},
		"malformed_preceding":  {append([]byte("-----BEGIN PRIVATE KEY-----\nnotvalidbase64!!!\n-----END PRIVATE KEY-----\n"), privPEM...), "private key must contain a single PEM block"},
		"pem_headers":          {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBlock.Bytes, Headers: map[string]string{"X-Test": "1"}}), "test private key PEM block must not contain headers"},
		"trailing_block":       {append(append([]byte(nil), privPEM...), privPEM...), "private key must contain a single PEM block"},
		"trailing_garbage":     {append(append([]byte(nil), privPEM...), []byte("trailing-----")...), "test private key has trailing data after PEM block"},
		"ec_parameters":        {ecParams, "EC PARAMETERS"},
		"ec_parameters_second": {append(append([]byte(nil), ecParams...), privPEM...), "private key must contain a single PEM block"},
		"unknown_block":        {pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}), "unsupported test private key PEM block type"},
		"public_as_private":    {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: privBlock.Bytes}), "unsupported test private key PEM block type"},
		"pkcs8_invalid_der":    {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not der")}), "parse test private key:"},
		"sec1_invalid_der":     {pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("not der")}), "parse test private key:"},
		"pkcs8_outer_trailing": {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: append(append([]byte(nil), privBlock.Bytes...), nullDER...)}), "parse test private key: invalid PKCS#8 structure"},
		"pkcs8_inner_trailing": {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraInner}), "invalid PKCS#8 structure"},
		"pkcs8_extra_outer":    {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraOuter}), "invalid PKCS#8 structure"},
		"pkcs8_extra_alg":      {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8ExtraAlg}), "parse test private key:"},
		"pkcs8_conflict_curve": {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Conflict}), "parse test private key: invalid PKCS#8 structure"},
		"pkcs8_wrong_version":  {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8WrongVersion}), "parse test private key:"},
		"sec1_trailing":        {sec1Trailing, "parse test private key: invalid DER"},
		"sec1_extra_element":   {pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1Extra}), "parse test private key: invalid DER"},
		"sec1_invalid_pub":     {pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1BadPub}), "parse test private key: invalid DER"},
		"p384_pkcs8":           {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384PKCS8}), "test private key must use curve P-256"},
		"p384_sec1":            {pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384SEC1}), "test private key must use curve P-256"},
	}
	for name, tc := range cases {
		if _, err := ParsePrivateKeyPEM(tc.data, "test", testMaxKeyBytes); err == nil {
			t.Errorf("%s: expected rejection", name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %q, want substring %q", name, err, tc.want)
		}
	}
}

func TestReadRegularFileBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bounded.bin")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadRegularFileBounded(path, 10); err != nil || string(data) != "0123456789" {
		t.Fatalf("ReadRegularFileBounded exact limit: data=%q err=%v", data, err)
	}
	if _, err := ReadRegularFileBounded(path, 9); err == nil || !strings.Contains(err.Error(), "exceeds 9 bytes") {
		t.Fatalf("expected oversized failure, got %v", err)
	}
	if _, err := ReadRegularFileBounded(filepath.Join(dir, "missing"), 10); err == nil {
		t.Fatalf("expected missing file rejection")
	}
	if _, err := ReadRegularFileBounded(dir, 1024); err == nil || !strings.Contains(err.Error(), "must be a regular file") {
		t.Fatalf("expected directory rejection, got %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	fifoPath := filepath.Join(dir, "bounded.fifo")
	if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
		t.Skipf("mkfifo unavailable: %v: %s", err, out)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadRegularFileBounded(fifoPath, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "must be a regular file") {
			t.Fatalf("expected FIFO rejection, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ReadRegularFileBounded blocked on FIFO")
	}
}
