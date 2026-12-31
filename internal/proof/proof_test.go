package proof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testMemberHash   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testEvidenceHash = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testRefHash1     = "sha256:1111222233334444111122223333444411112222333344441111222233334444"
	testRefHash2     = "sha256:aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd"
)

func generatedKey(t *testing.T) (*ecdsa.PrivateKey, []byte, []byte, string) {
	t.Helper()
	privPEM, pubPEM, keyID, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	if priv.PublicKey.Curve != elliptic.P256() {
		t.Fatalf("unexpected curve")
	}
	if len(keyID) != 64 {
		t.Fatalf("unexpected keyID length %d", len(keyID))
	}
	return priv, privPEM, pubPEM, keyID
}

func testPayload() Payload {
	return Payload{
		Schema:            SchemaVersion,
		WorkspaceID:       "ws-1",
		CaseID:            "case-1",
		ChangeID:          "chg-1",
		HostID:            "host-1",
		SnapshotID:        "snap-1",
		HostRevision:      3,
		MemberHash:        testMemberHash,
		EvidenceHash:      testEvidenceHash,
		PredicateVersion:  2,
		VerifierVersion:   "1.0.0",
		ObservedAtMs:      1700000000000,
		VerifiedAtMs:      1700000001000,
		GovernanceEventID: "evt-1",
		Result:            "passed",
		Predicates: []PredicateResult{
			{
				ID: "pred-b", Family: "network", Status: "passed", ReasonCode: "ok",
				EvidenceRefs: []EvidenceRef{
					{Kind: "port", Collector: "network", ID: "2", Hash: testRefHash2},
					{Kind: "file", Collector: "c", ID: "1", Hash: testRefHash1},
				},
			},
			{
				ID: "pred-a", Family: "auth", Status: "passed",
				EvidenceRefs: []EvidenceRef{
					{Kind: "package_inventory", Collector: "packages", ID: "pkg-1", Hash: testRefHash1},
				},
			},
		},
	}
}

func TestKeyPairRoundTripAndKeyID(t *testing.T) {
	priv, privPEM, pubPEM, keyID := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	gotID, err := KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	if gotID != keyID {
		t.Fatalf("keyID mismatch: %s != %s", gotID, keyID)
	}
	if !bytes.Contains(privPEM, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("expected PKCS#8 PEM")
	}
	if _, err := KeyID(&priv.PublicKey); err != nil {
		t.Fatalf("KeyID from private: %v", err)
	}
}

func TestParsePrivateKeySEC1(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	got, err := ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM SEC1: %v", err)
	}
	if got.D.Cmp(priv.D) != 0 {
		t.Fatalf("scalar mismatch")
	}
}

func TestLoadKeysBoundsAndTypes(t *testing.T) {
	_, privPEM, pubPEM, _ := generatedKey(t)
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(privPath); err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	if _, err := LoadPublicKey(pubPath); err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	if _, err := LoadPrivateKey(pubPath); err == nil {
		t.Fatalf("expected LoadPrivateKey to reject public PEM")
	}
	if _, err := LoadPublicKey(dir); err == nil {
		t.Fatalf("expected LoadPublicKey to reject directory")
	}
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, bytes.Repeat([]byte("A"), MaxKeyFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKey(big); err == nil {
		t.Fatalf("expected oversized key rejection")
	}
	if _, err := ParsePublicKeyPEM(append(append([]byte{}, pubPEM...), []byte("junk")...)); err == nil {
		t.Fatalf("expected trailing data rejection")
	}
	if _, err := ParsePrivateKeyPEM([]byte{}); err == nil {
		t.Fatalf("expected empty key rejection")
	}
	if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("bad")})); err == nil {
		t.Fatalf("expected invalid DER rejection")
	}
}

func TestInvalidPublicAndPrivateKeys(t *testing.T) {
	g, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := KeyID(nil); err == nil {
		t.Fatalf("expected nil pub rejection")
	}
	if _, err := KeyID(&ecdsa.PublicKey{Curve: elliptic.P256()}); err == nil {
		t.Fatalf("expected nil coords rejection")
	}
	badCurve := g.PublicKey
	badCurve.Curve = elliptic.P384()
	if _, err := KeyID(&badCurve); err == nil {
		t.Fatalf("expected wrong curve rejection")
	}
	if _, err := Sign(testPayload(), nil); err == nil {
		t.Fatalf("expected nil priv rejection")
	}
	badPriv := *g
	badPriv.D = nil
	if _, err := Sign(testPayload(), &badPriv); err == nil {
		t.Fatalf("expected nil scalar rejection")
	}
}

func TestCanonicalizeDeterministic(t *testing.T) {
	p := testPayload()
	_, canonicalA, hashA, err := CanonicalizePayload(p)
	if err != nil {
		t.Fatalf("CanonicalizePayload: %v", err)
	}
	reversed := testPayload()
	reversed.Predicates = []PredicateResult{reversed.Predicates[1], reversed.Predicates[0]}
	reversed.Predicates[1].EvidenceRefs = []EvidenceRef{
		reversed.Predicates[1].EvidenceRefs[1],
		reversed.Predicates[1].EvidenceRefs[0],
	}
	normalized, canonicalB, hashB, err := CanonicalizePayload(reversed)
	if err != nil {
		t.Fatalf("CanonicalizePayload reversed: %v", err)
	}
	if !bytes.Equal(canonicalA, canonicalB) {
		t.Fatalf("canonical bytes differ:\n%s\n%s", canonicalA, canonicalB)
	}
	if hashA != hashB {
		t.Fatalf("hash differs")
	}
	if normalized.Predicates[0].ID != "pred-a" || normalized.Predicates[1].ID != "pred-b" {
		t.Fatalf("predicates not sorted: %+v", normalized.Predicates)
	}
	if normalized.Predicates[1].EvidenceRefs[0].Kind != "file" {
		t.Fatalf("evidence refs not sorted")
	}
	sum := sha256.Sum256(canonicalA)
	if sum != hashA {
		t.Fatalf("hash mismatch")
	}
	// Original payload must not be mutated by sorting.
	if p.Predicates[0].ID != "pred-b" {
		t.Fatalf("input payload mutated")
	}
}

func TestCanonicalizeRejectsInvalid(t *testing.T) {
	cases := map[string]func(*Payload){
		"schema":          func(p *Payload) { p.Schema = "v0" },
		"workspace":       func(p *Payload) { p.WorkspaceID = "" },
		"case":            func(p *Payload) { p.CaseID = " " },
		"change":          func(p *Payload) { p.ChangeID = "" },
		"host":            func(p *Payload) { p.HostID = "" },
		"snapshot":        func(p *Payload) { p.SnapshotID = "" },
		"verifier":        func(p *Payload) { p.VerifierVersion = "" },
		"governance":      func(p *Payload) { p.GovernanceEventID = "" },
		"host_revision":   func(p *Payload) { p.HostRevision = 0 },
		"predicate_ver":   func(p *Payload) { p.PredicateVersion = 0 },
		"observed":        func(p *Payload) { p.ObservedAtMs = 0 },
		"verified":        func(p *Payload) { p.VerifiedAtMs = -1 },
		"result":          func(p *Payload) { p.Result = "failed" },
		"member_hash":     func(p *Payload) { p.MemberHash = "sha256:XYZ" },
		"evidence_hash":   func(p *Payload) { p.EvidenceHash = strings.ToUpper(testEvidenceHash) },
		"no_predicates":   func(p *Payload) { p.Predicates = nil },
		"predicate_id":    func(p *Payload) { p.Predicates[0].ID = "" },
		"predicate_fam":   func(p *Payload) { p.Predicates[0].Family = "" },
		"predicate_stat":  func(p *Payload) { p.Predicates[0].Status = "failed" },
		"predicate_stat2": func(p *Payload) { p.Predicates[1].Status = "skipped" },
	}
	for name, mutate := range cases {
		p := testPayload()
		mutate(&p)
		if _, _, _, err := CanonicalizePayload(p); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}
}

func TestCanonicalizePayloadBounds(t *testing.T) {
	p := testPayload()
	p.Predicates = nil
	for i := 0; i < 2000; i++ {
		p.Predicates = append(p.Predicates, PredicateResult{
			ID:     "pred-" + strings.Repeat("x", 20) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)}),
			Family: "fam", Status: "passed", ReasonCode: strings.Repeat("r", 16),
			EvidenceRefs: []EvidenceRef{{Kind: "package_inventory", Collector: "packages", ID: "pkg-1", Hash: testRefHash1}},
		})
	}
	if _, _, _, err := CanonicalizePayload(p); err == nil {
		t.Fatalf("expected oversized payload rejection")
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	priv, _, pubPEM, keyID := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.Algorithm != SignatureAlg || signed.SigningKeyID != keyID {
		t.Fatalf("unexpected metadata: %+v", signed)
	}
	if signed.PayloadJSON == "" || len(signed.PayloadJSON) > MaxPayloadBytes {
		t.Fatalf("bad payload json size")
	}
	expectedHash := sha256.Sum256([]byte(signed.PayloadJSON))
	if signed.PayloadHash != expectedHash || signed.PayloadHex != hex.EncodeToString(expectedHash[:]) {
		t.Fatalf("payload hash mismatch")
	}
	got, hash, err := Verify([]byte(signed.PayloadJSON), signed.SignatureDER, pub)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if hash != signed.PayloadHash {
		t.Fatalf("verify hash mismatch")
	}
	if got.CaseID != "case-1" || got.Predicates[0].ID != "pred-a" {
		t.Fatalf("unexpected payload: %+v", got)
	}
	// Outer whitespace padding is NOT canonical and must be rejected.
	padded := append(append([]byte(" \n"), signed.PayloadJSON...), []byte("\n ")...)
	if _, _, err := Verify(padded, signed.SignatureDER, pub); err == nil {
		t.Fatalf("Verify with outer whitespace: expected rejection")
	}
}

func TestVerifyRejectsTamperAndNonCanonical(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(signed.PayloadJSON)
	if _, _, err := Verify(payload, signed.SignatureDER, &other.PublicKey); err == nil {
		t.Fatalf("expected wrong key rejection")
	}
	tampered := bytes.Replace(payload, []byte(`"case_id":"case-1"`), []byte(`"case_id":"case-2"`), 1)
	if _, _, err := Verify(tampered, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected tamper rejection")
	}
	sig := append([]byte{}, signed.SignatureDER...)
	sig[len(sig)-1] ^= 0xff
	if _, _, err := Verify(payload, sig, pub); err == nil {
		t.Fatalf("expected signature tamper rejection")
	}
	// Non-canonical key ordering must be rejected even though it parses.
	nonCanonical := bytes.Replace(payload, []byte(`{"schema":"vulnfrog.proof.v1"`), []byte(`{"schema" : "vulnfrog.proof.v1"`), 1)
	if _, _, err := Verify(nonCanonical, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected non-canonical JSON rejection")
	}
	unknown := bytes.Replace(payload, []byte(`"result":"passed"`), []byte(`"result":"passed","extra":1`), 1)
	if _, _, err := Verify(unknown, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected unknown field rejection")
	}
	if _, _, err := Verify(payload, signed.SignatureDER, pub); err != nil {
		t.Fatalf("baseline verify failed: %v", err)
	}
	// Duplicate key must be rejected (non-canonical).
	dup := bytes.Replace(payload, []byte(`"result":"passed"`), []byte(`"result":"passed","result":"passed"`), 1)
	if dup == nil {
		t.Fatal("replace failed")
	}
	if _, _, err := Verify(dup, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected duplicate key rejection")
	}
}

func TestVerifyInputBoundsAndTrailing(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(nil, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected empty payload rejection")
	}
	if _, _, err := Verify([]byte(signed.PayloadJSON), nil, pub); err == nil {
		t.Fatalf("expected empty signature rejection")
	}
	oversized := bytes.Repeat([]byte(" "), MaxPayloadBytes+1)
	if _, _, err := Verify(oversized, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected oversized payload rejection")
	}
	trailing := append([]byte(signed.PayloadJSON), []byte(`{}`)...)
	if _, _, err := Verify(trailing, signed.SignatureDER, pub); err == nil {
		t.Fatalf("expected trailing data rejection")
	}
	if _, _, err := Verify([]byte(signed.PayloadJSON), signed.SignatureDER, nil); err == nil {
		t.Fatalf("expected nil pub rejection")
	}
}

func makeEnvelope(t *testing.T, priv *ecdsa.PrivateKey) OfflineEnvelope {
	t.Helper()
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return OfflineEnvelope{
		Schema:       SchemaVersion,
		Algorithm:    SignatureAlg,
		SigningKeyID: signed.SigningKeyID,
		PayloadJSON:  signed.PayloadJSON,
		PayloadHash:  "sha256:" + signed.PayloadHex,
		SignatureB64: signed.SignatureB64,
	}
}

func TestVerifyEnvelopeOffline(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	env := makeEnvelope(t, priv)
	got, err := VerifyEnvelope(env, pub, nil)
	if err != nil {
		t.Fatalf("VerifyEnvelope without checkpoint: %v", err)
	}
	if got.WorkspaceID != "ws-1" {
		t.Fatalf("unexpected payload")
	}
	// Untagged payload hash is accepted.
	untagged := env
	untagged.PayloadHash = strings.TrimPrefix(env.PayloadHash, "sha256:")
	if _, err := VerifyEnvelope(untagged, pub, nil); err != nil {
		t.Fatalf("VerifyEnvelope untagged hash: %v", err)
	}
	// JSON serialization of the envelope round-trips offline.
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var parsed OfflineEnvelope
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Schema != env.Schema || parsed.Algorithm != env.Algorithm ||
		parsed.SigningKeyID != env.SigningKeyID || parsed.PayloadJSON != env.PayloadJSON ||
		parsed.PayloadHash != env.PayloadHash || parsed.SignatureB64 != env.SignatureB64 ||
		parsed.GovernanceSeq != env.GovernanceSeq || parsed.GovernanceEntryHash != env.GovernanceEntryHash ||
		parsed.GovernanceReceipt != nil || env.GovernanceReceipt != nil {
		t.Fatalf("envelope round-trip mismatch")
	}
	if _, err := VerifyEnvelope(parsed, pub, nil); err != nil {
		t.Fatalf("VerifyEnvelope parsed: %v", err)
	}
}

func TestVerifyEnvelopeRejectsTamper(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	env := makeEnvelope(t, priv)
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*OfflineEnvelope){
		"schema":         func(e *OfflineEnvelope) { e.Schema = "v0" },
		"alg":            func(e *OfflineEnvelope) { e.Algorithm = "none" },
		"key_id":         func(e *OfflineEnvelope) { e.SigningKeyID = strings.Repeat("0", 64) },
		"sig_empty":      func(e *OfflineEnvelope) { e.SignatureB64 = "" },
		"sig_whitespace": func(e *OfflineEnvelope) { e.SignatureB64 = " " + e.SignatureB64 },
		"sig_bad_b64":    func(e *OfflineEnvelope) { e.SignatureB64 = "!!!" },
		"payload_hash":   func(e *OfflineEnvelope) { e.PayloadHash = "sha256:" + strings.Repeat("0", 64) },
		"hash_bad_fmt":   func(e *OfflineEnvelope) { e.PayloadHash = "sha256:XYZ" },
		"payload":        func(e *OfflineEnvelope) { e.PayloadJSON = strings.Replace(e.PayloadJSON, "ws-1", "ws-2", 1) },
		"sig_tamper": func(e *OfflineEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.SignatureB64)
			b[len(b)-1] ^= 0xff
			e.SignatureB64 = base64.StdEncoding.EncodeToString(b)
		},
	}
	for name, mutate := range cases {
		e := env
		mutate(&e)
		if _, err := VerifyEnvelope(e, pub, nil); err == nil {
			t.Errorf("expected rejection for %s", name)
		}
	}
	// Signature produced by a different key with matching env key_id still fails verification.
	otherEnv := makeEnvelope(t, otherPriv)
	otherEnv.SigningKeyID = env.SigningKeyID
	if _, err := VerifyEnvelope(otherEnv, pub, nil); err == nil {
		t.Fatalf("expected mismatched signature rejection")
	}
}

func TestVerifyEnvelopeCheckpoint(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	const entryHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	env := makeEnvelope(t, priv)
	env.GovernanceSeq = 7
	env.GovernanceEntryHash = entryHash
	cp := &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 7, EntryHash: entryHash}
	result, err := VerifyEnvelopeDetailed(env, pub, cp)
	if err != nil {
		t.Fatalf("VerifyEnvelope with matching checkpoint: %v", err)
	}
	if !result.SignatureVerified || !result.CheckpointMatched || result.GovernanceReceiptVerified {
		t.Fatalf("unexpected verify result: %+v", result)
	}
	if _, err := VerifyEnvelope(env, pub, cp); err != nil {
		t.Fatalf("VerifyEnvelope compatibility wrapper: %v", err)
	}

	// Incomplete or malformed checkpoints must be rejected immediately.
	badCases := map[string]struct {
		env OfflineEnvelope
		cp  *GovernanceCheckpoint
	}{
		"workspace":            {env, &GovernanceCheckpoint{WorkspaceID: "ws-2", Seq: 7, EntryHash: entryHash}},
		"seq_mismatch":         {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 8, EntryHash: entryHash}},
		"entry_hash":           {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 7, EntryHash: strings.Repeat("a", 64)}},
		"missing_seq":          {func() OfflineEnvelope { e := env; e.GovernanceSeq = 0; return e }(), cp},
		"negative_seq":         {func() OfflineEnvelope { e := env; e.GovernanceSeq = -1; return e }(), cp},
		"missing_entry_hash":   {func() OfflineEnvelope { e := env; e.GovernanceEntryHash = ""; return e }(), cp},
		"malformed_env_hash":   {func() OfflineEnvelope { e := env; e.GovernanceEntryHash = "entry-abc"; return e }(), cp},
		"checkpoint_no_ws":     {env, &GovernanceCheckpoint{Seq: 7, EntryHash: entryHash}},
		"checkpoint_zero_seq":  {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", EntryHash: entryHash}},
		"checkpoint_no_hash":   {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 7}},
		"checkpoint_non_hex":   {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 7, EntryHash: "entry-abc"}},
		"checkpoint_upper_hex": {env, &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: 7, EntryHash: strings.ToUpper(entryHash)}},
	}
	for name, tc := range badCases {
		if _, err := VerifyEnvelope(tc.env, pub, tc.cp); err == nil {
			t.Errorf("expected checkpoint rejection for %s", name)
		}
	}
}

func TestVerifyEnvelopeGovernanceReceipt(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	prevHex := strings.Repeat("ab", 32)
	auditHex := strings.Repeat("cd", 32)
	prevHash, ok := decodeLowerHex32(prevHex)
	if !ok {
		t.Fatal("bad prev hash fixture")
	}
	auditHash, ok := decodeLowerHex32(auditHex)
	if !ok {
		t.Fatal("bad audit hash fixture")
	}
	const seq = int64(7)
	const eventTimeMs = int64(1700000002000)
	entryHash := computeGovernanceEntryHash("ws-1", seq, prevHash, "evt-1", eventTimeMs, auditHash)
	entryHex := hex.EncodeToString(entryHash[:])

	env := makeEnvelope(t, priv)
	env.GovernanceSeq = seq
	env.GovernanceEntryHash = entryHex
	env.GovernanceReceipt = &GovernanceReceipt{
		PrevHash:         prevHex,
		EventTimeMs:      eventTimeMs,
		AuditPayloadHash: auditHex,
	}
	cp := &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: seq, EntryHash: entryHex}

	result, err := VerifyEnvelopeDetailed(env, pub, cp)
	if err != nil {
		t.Fatalf("VerifyEnvelopeDetailed with valid receipt: %v", err)
	}
	if !result.GovernanceReceiptVerified || !result.CheckpointMatched || !result.SignatureVerified {
		t.Fatalf("unexpected verify result: %+v", result)
	}

	// JSON round-trip preserves the receipt.
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var parsed OfflineEnvelope
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.GovernanceReceipt == nil || *parsed.GovernanceReceipt != *env.GovernanceReceipt {
		t.Fatalf("receipt round-trip mismatch: %+v", parsed.GovernanceReceipt)
	}
	if res, err := VerifyEnvelopeDetailed(parsed, pub, cp); err != nil || !res.GovernanceReceiptVerified {
		t.Fatalf("parsed receipt verification failed: res=%+v err=%v", res, err)
	}

	badCases := map[string]func(*OfflineEnvelope){
		"prev_hash_tamper": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: strings.Repeat("0", 64), EventTimeMs: eventTimeMs, AuditPayloadHash: auditHex}
		},
		"event_time_tamper": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: prevHex, EventTimeMs: eventTimeMs + 1, AuditPayloadHash: auditHex}
		},
		"audit_hash_tamper": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: prevHex, EventTimeMs: eventTimeMs, AuditPayloadHash: strings.Repeat("0", 64)}
		},
		"prev_hash_malformed": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: "not-hex", EventTimeMs: eventTimeMs, AuditPayloadHash: auditHex}
		},
		"event_time_nonpositive": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: prevHex, EventTimeMs: 0, AuditPayloadHash: auditHex}
		},
		"audit_hash_malformed": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: prevHex, EventTimeMs: eventTimeMs, AuditPayloadHash: "xyz"}
		},
		"receipt_uppercase_hash": func(e *OfflineEnvelope) {
			e.GovernanceReceipt = &GovernanceReceipt{PrevHash: strings.ToUpper(prevHex), EventTimeMs: eventTimeMs, AuditPayloadHash: auditHex}
		},
	}
	for name, mutate := range badCases {
		e := env
		receiptCopy := *env.GovernanceReceipt
		e.GovernanceReceipt = &receiptCopy
		mutate(&e)
		if _, err := VerifyEnvelopeDetailed(e, pub, cp); err == nil {
			t.Errorf("expected receipt rejection for %s", name)
		}
	}
}

func TestSigningDigestDomainSeparation(t *testing.T) {
	payload := []byte(`{"a":1}`)
	digest := SigningDigest(payload)
	direct := sha256.Sum256(payload)
	if digest == direct {
		t.Fatalf("domain separator not applied")
	}
	want := sha256.Sum256(append([]byte(DomainSeparator), payload...))
	if digest != want {
		t.Fatalf("unexpected digest")
	}
}

func TestStrictEvidenceRefsAndDuplicateIDsRejected(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	validSigned, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Payload){
		"empty_refs":             func(p *Payload) { p.Predicates[0].EvidenceRefs = []EvidenceRef{} },
		"nil_refs":               func(p *Payload) { p.Predicates[0].EvidenceRefs = nil },
		"ref_no_kind":            func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Kind = "" },
		"ref_blank_kind":         func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Kind = "  " },
		"ref_padded_kind":        func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Kind = " port" },
		"ref_no_collector":       func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Collector = "" },
		"ref_padded_collector":   func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Collector = "network " },
		"ref_no_id":              func(p *Payload) { p.Predicates[0].EvidenceRefs[0].ID = "" },
		"ref_padded_id":          func(p *Payload) { p.Predicates[0].EvidenceRefs[0].ID = " 2" },
		"ref_hash_untagged":      func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Hash = strings.Repeat("1", 64) },
		"ref_hash_short":         func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Hash = "sha256:" + strings.Repeat("1", 63) },
		"ref_hash_upper":         func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Hash = "sha256:" + strings.Repeat("A", 64) },
		"ref_hash_junk":          func(p *Payload) { p.Predicates[0].EvidenceRefs[0].Hash = "h1" },
		"duplicate_predicate_id": func(p *Payload) { p.Predicates[1].ID = p.Predicates[0].ID },
	}
	for name, mutate := range cases {
		p := testPayload()
		mutate(&p)
		if _, err := Sign(p, priv); err == nil {
			t.Errorf("Sign accepted %s", name)
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		if _, _, err := Verify(raw, validSigned.SignatureDER, pub); err == nil {
			t.Errorf("Verify accepted %s", name)
		}
		env := makeEnvelope(t, priv)
		env.PayloadJSON = string(raw)
		if _, err := VerifyEnvelopeDetailed(env, pub, nil); err == nil {
			t.Errorf("VerifyEnvelopeDetailed accepted %s", name)
		}
	}
}

func TestNewOfflineEnvelopeNormalizesHashes(t *testing.T) {
	priv, _, pubPEM, _ := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	prevHex := strings.Repeat("ab", 32)
	auditHex := strings.Repeat("cd", 32)
	prevHash, ok := decodeLowerHex32(prevHex)
	if !ok {
		t.Fatal("bad prev hash fixture")
	}
	auditHash, ok := decodeLowerHex32(auditHex)
	if !ok {
		t.Fatal("bad audit hash fixture")
	}
	const seq = int64(9)
	const eventTimeMs = int64(1700000003000)
	entryHash := computeGovernanceEntryHash("ws-1", seq, prevHash, "evt-1", eventTimeMs, auditHash)
	entryHex := hex.EncodeToString(entryHash[:])
	receipt := &GovernanceReceipt{PrevHash: prevHex, EventTimeMs: eventTimeMs, AuditPayloadHash: auditHex}
	cp := &GovernanceCheckpoint{WorkspaceID: "ws-1", Seq: seq, EntryHash: entryHex}

	env := NewOfflineEnvelope(
		signed.SigningKeyID,
		signed.PayloadJSON,
		"sha256:"+signed.PayloadHex,
		signed.SignatureB64,
		seq,
		"sha256:"+entryHex,
		receipt,
	)
	if env.PayloadHash != "sha256:"+signed.PayloadHex {
		t.Fatalf("payload hash not normalized: %q", env.PayloadHash)
	}
	if env.GovernanceEntryHash != entryHex {
		t.Fatalf("governance entry hash kept sha256 prefix: %q", env.GovernanceEntryHash)
	}
	if env.Schema != SchemaVersion || env.Algorithm != SignatureAlg {
		t.Fatalf("envelope metadata mismatch: %+v", env)
	}
	result, err := VerifyEnvelopeDetailed(env, pub, cp)
	if err != nil {
		t.Fatalf("VerifyEnvelopeDetailed: %v", err)
	}
	if !result.SignatureVerified || !result.CheckpointMatched || !result.GovernanceReceiptVerified {
		t.Fatalf("unexpected verify result: %+v", result)
	}

	untagged := NewOfflineEnvelope(
		signed.SigningKeyID,
		signed.PayloadJSON,
		signed.PayloadHex,
		signed.SignatureB64,
		seq,
		entryHex,
		receipt,
	)
	if untagged.PayloadHash != "sha256:"+signed.PayloadHex || untagged.GovernanceEntryHash != entryHex {
		t.Fatalf("untagged normalization mismatch: %+v", untagged)
	}
	if _, err := VerifyEnvelopeDetailed(untagged, pub, cp); err != nil {
		t.Fatalf("VerifyEnvelopeDetailed untagged: %v", err)
	}
}

func TestDigestEnvelopeRoundTripAndRejections(t *testing.T) {
	priv, _, pubPEM, keyID := generatedKey(t)
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	const (
		domain = "vulnfrog.test_digest.v1\x00"
		schema = "vulnfrog.test_digest_sig.v1"
	)
	digest := sha256.Sum256([]byte("manifest-bytes"))
	env, err := SignDigest(domain, schema, digest, priv)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	if env.Schema != schema || env.Algorithm != SignatureAlg || env.SigningKeyID != keyID {
		t.Fatalf("unexpected envelope metadata: %+v", env)
	}
	if env.PayloadDigestHex != hex.EncodeToString(digest[:]) {
		t.Fatalf("payload digest hex = %q", env.PayloadDigestHex)
	}
	if len(env.SignatureDER) == 0 || base64.StdEncoding.EncodeToString(env.SignatureDER) != env.SignatureB64 {
		t.Fatalf("signature encoding mismatch")
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "signature_der") || strings.Contains(string(raw), "payload_digest_hex\":\"") == false {
		t.Fatalf("unexpected digest envelope JSON: %s", raw)
	}
	verifiedKeyID, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, pub)
	if err != nil {
		t.Fatalf("VerifyDigest: %v", err)
	}
	if verifiedKeyID != keyID {
		t.Fatalf("verified key id = %q, want %q", verifiedKeyID, keyID)
	}

	if _, err := VerifyDigest("other.domain\x00", schema, env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected wrong domain separator rejection")
	}
	if _, err := VerifyDigest(domain, "other.schema", env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected wrong schema rejection")
	}
	if _, err := VerifyDigest(domain, schema, env.Schema, "ECDSA-P384-SHA384-DER", env.SigningKeyID, env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected wrong algorithm rejection")
	}
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, strings.Repeat("0", 64), env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected wrong key id rejection")
	}
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, " "+env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected whitespace signature rejection")
	}
	for _, badB64 := range []string{
		base64.RawStdEncoding.EncodeToString([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}),
		"AR==",
	} {
		if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, badB64, digest, pub); err == nil {
			t.Fatalf("expected non-canonical base64 rejection for %q", badB64)
		}
	}
	otherDigest := digest
	otherDigest[0] ^= 0xff
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, otherDigest, pub); err == nil {
		t.Fatal("expected tampered digest rejection")
	}
	tamperedDER := append([]byte(nil), env.SignatureDER...)
	tamperedDER[len(tamperedDER)-1] ^= 0xff
	tamperedB64 := base64.StdEncoding.EncodeToString(tamperedDER)
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, tamperedB64, digest, pub); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("tampered signature error = %v", err)
	}
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, nil); err == nil {
		t.Fatal("expected nil public key rejection")
	}
	wrongCurve := *pub
	wrongCurve.Curve = elliptic.P384()
	if _, err := VerifyDigest(domain, schema, env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, &wrongCurve); err == nil {
		t.Fatal("expected wrong curve public key rejection")
	}
	if _, err := SignDigest(domain, schema, digest, nil); err == nil {
		t.Fatal("expected nil private key rejection")
	}
	if _, err := SignDigest(domain, "", digest, priv); err == nil {
		t.Fatal("expected empty schema rejection")
	}
	if _, err := VerifyDigest(domain, "", env.Schema, env.Algorithm, env.SigningKeyID, env.SignatureB64, digest, pub); err == nil {
		t.Fatal("expected empty expected schema rejection")
	}
}

func TestDigestSigningInputAndCanonicalSignatureDecode(t *testing.T) {
	payload := []byte(`{"hello":"world"}`)
	if DigestSigningInput(DomainSeparator, payload) != SigningDigest(payload) {
		t.Fatal("DigestSigningInput does not match SigningDigest")
	}
	if DigestSigningInput("a\x00", payload) == DigestSigningInput("b\x00", payload) {
		t.Fatal("domain separator did not change digest")
	}

	der := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}
	encoded := base64.StdEncoding.EncodeToString(der)
	decoded, err := DecodeCanonicalSignatureB64(encoded)
	if err != nil || !bytes.Equal(decoded, der) {
		t.Fatalf("DecodeCanonicalSignatureB64 canonical = %x err=%v", decoded, err)
	}
	for name, bad := range map[string]string{
		"empty":        "",
		"whitespace":   " " + encoded,
		"newline":      encoded + "\n",
		"invalid":      "!!!",
		"noncanonical": strings.TrimRight(encoded, "="),
	} {
		if _, err := DecodeCanonicalSignatureB64(bad); err == nil {
			t.Errorf("DecodeCanonicalSignatureB64 accepted %s value %q", name, bad)
		}
	}
}

func TestDecodeAndValidatePayload(t *testing.T) {
	priv, _, _, _ := generatedKey(t)
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		t.Fatal(err)
	}
	payload, hash, err := DecodeAndValidatePayload([]byte(signed.PayloadJSON))
	if err != nil {
		t.Fatalf("DecodeAndValidatePayload: %v", err)
	}
	if hash != signed.PayloadHash || payload.CaseID != "case-1" {
		t.Fatalf("unexpected decoded payload: %+v", payload)
	}
	if _, _, err := DecodeAndValidatePayload(append([]byte(" "), signed.PayloadJSON...)); err == nil {
		t.Fatal("expected non-canonical payload rejection")
	}
}
