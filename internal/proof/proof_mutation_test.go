package proof

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPublicKeyErrorPaths(t *testing.T) {
	dir := t.TempDir()
	_, _, pubPEM, _ := generatedKey(t)
	validPath := filepath.Join(dir, "valid.pem")
	if err := os.WriteFile(validPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write valid key: %v", err)
	}
	pub, err := LoadPublicKey(validPath)
	if err != nil || pub == nil {
		t.Fatalf("expected LoadPublicKey to return non-nil key on valid PEM, got pub=%v err=%v", pub, err)
	}
	if _, err := LoadPublicKey(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected LoadPublicKey to fail on missing file")
	}
	oversized := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("A"), MaxKeyFileBytes+1), 0o600); err != nil {
		t.Fatalf("write oversized key: %v", err)
	}
	if _, err := LoadPublicKey(oversized); err == nil {
		t.Fatal("expected LoadPublicKey to fail on oversized file")
	}
}

func TestCanonicalizeAndDecodeExactBoundaries(t *testing.T) {
	p := testPayload()
	p.HostRevision = 1
	p.PredicateVersion = 1
	if _, canonical, _, err := CanonicalizePayload(p); err != nil {
		t.Fatalf("expected HostRevision=1 and PredicateVersion=1 to pass: %v", err)
	} else if _, _, err := DecodeAndValidatePayload(canonical); err != nil {
		t.Fatalf("DecodeAndValidatePayload valid min boundaries: %v", err)
	}

	pZeroVerified := testPayload()
	pZeroVerified.VerifiedAtMs = 0
	if _, _, _, err := CanonicalizePayload(pZeroVerified); err == nil {
		t.Fatal("expected VerifiedAtMs=0 to fail")
	}

	// Build a canonical payload of exact length MaxPayloadBytes to verify strict > bound.
	base := testPayload()
	base.Predicates = base.Predicates[:1]
	base.Predicates[0].EvidenceRefs = base.Predicates[0].EvidenceRefs[:1]
	_, baseJSON, _, err := CanonicalizePayload(base)
	if err != nil {
		t.Fatalf("CanonicalizePayload base: %v", err)
	}
	padNeeded := MaxPayloadBytes - len(baseJSON)
	if padNeeded <= 0 {
		t.Fatalf("unexpected base payload size %d", len(baseJSON))
	}
	exact := base
	exact.Predicates[0].ReasonCode = base.Predicates[0].ReasonCode + strings.Repeat("x", padNeeded)
	_, exactJSON, _, err := CanonicalizePayload(exact)
	if err != nil {
		t.Fatalf("expected exact MaxPayloadBytes payload to pass CanonicalizePayload: %v", err)
	}
	if len(exactJSON) != MaxPayloadBytes {
		t.Fatalf("exact payload length = %d, want %d", len(exactJSON), MaxPayloadBytes)
	}
	if _, _, err := DecodeAndValidatePayload(exactJSON); err != nil {
		t.Fatalf("expected exact MaxPayloadBytes payload to pass DecodeAndValidatePayload: %v", err)
	}

	tooBig := exact
	tooBig.Predicates[0].ReasonCode += "x"
	if _, _, _, err := CanonicalizePayload(tooBig); err == nil {
		t.Fatal("expected MaxPayloadBytes+1 payload to fail CanonicalizePayload")
	}
}

func TestCanonicalizeSortingTieBreakers(t *testing.T) {
	// Deliberately craft non-monotonic secondary fields so flipping any comparison changes order.
	p := testPayload()
	p.Predicates = []PredicateResult{
		{
			ID:     "pred-b",
			Family: "aaa",
			Status: "passed",
			EvidenceRefs: []EvidenceRef{
				{Kind: "k2", Collector: "c1", ID: "id1", Hash: testRefHash1},
				{Kind: "k1", Collector: "c2", ID: "id1", Hash: testRefHash1},
				{Kind: "k1", Collector: "c1", ID: "id2", Hash: testRefHash1},
				{Kind: "k1", Collector: "c1", ID: "id1", Hash: testRefHash2},
				{Kind: "k1", Collector: "c1", ID: "id1", Hash: testRefHash1},
				{Kind: "k1", Collector: "c2", ID: "id0", Hash: testRefHash2},
			},
		},
		{
			ID:     "pred-a",
			Family: "zzz",
			Status: "passed",
			EvidenceRefs: []EvidenceRef{
				{Kind: "k1", Collector: "c1", ID: "id1", Hash: testRefHash1},
			},
		},
	}

	out, _, _, err := CanonicalizePayload(p)
	if err != nil {
		t.Fatalf("CanonicalizePayload: %v", err)
	}
	if out.Predicates[0].ID != "pred-a" || out.Predicates[1].ID != "pred-b" {
		t.Fatalf("predicates out of order: %+v", out.Predicates)
	}
	gotRefs := out.Predicates[1].EvidenceRefs
	wantRefs := []EvidenceRef{
		{Kind: "k1", Collector: "c1", ID: "id1", Hash: testRefHash1},
		{Kind: "k1", Collector: "c1", ID: "id1", Hash: testRefHash2},
		{Kind: "k1", Collector: "c1", ID: "id2", Hash: testRefHash1},
		{Kind: "k1", Collector: "c2", ID: "id0", Hash: testRefHash2},
		{Kind: "k1", Collector: "c2", ID: "id1", Hash: testRefHash1},
		{Kind: "k2", Collector: "c1", ID: "id1", Hash: testRefHash1},
	}
	if len(gotRefs) != len(wantRefs) {
		t.Fatalf("got %d refs, want %d", len(gotRefs), len(wantRefs))
	}
	for i := range wantRefs {
		if gotRefs[i] != wantRefs[i] {
			t.Fatalf("ref[%d] = %+v, want %+v", i, gotRefs[i], wantRefs[i])
		}
	}
}

func TestDecodeStrictPayloadRejectsLeadingWhitespaceAndNonObject(t *testing.T) {
	if _, err := decodeStrictPayload([]byte("  {}")); err == nil {
		t.Fatal("expected decodeStrictPayload to reject leading whitespace before object")
	}
	if _, err := decodeStrictPayload([]byte("[]")); err == nil {
		t.Fatal("expected decodeStrictPayload to reject JSON array")
	}
}

func TestVerifyEnvelopeBoundaryAndGenesisReceiptValidation(t *testing.T) {
	priv, _, _, _ := generatedKey(t)
	p := testPayload()
	signed, err := Sign(p, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var zeroPrev [32]byte
	auditPayloadBytes, err := hex.DecodeString(strings.Repeat("22", 32))
	if err != nil {
		t.Fatalf("decode audit payload hash: %v", err)
	}
	var auditPayloadHash [32]byte
	copy(auditPayloadHash[:], auditPayloadBytes)

	entryHash := computeGovernanceEntryHash(
		signed.Payload.WorkspaceID,
		1,
		zeroPrev,
		signed.Payload.GovernanceEventID,
		1700000002000,
		auditPayloadHash,
	)
	entryHex := hex.EncodeToString(entryHash[:])

	validEnv := NewOfflineEnvelope(
		signed.SigningKeyID,
		signed.PayloadJSON,
		signed.PayloadHex,
		signed.SignatureB64,
		1,
		entryHex,
		&GovernanceReceipt{
			PrevHash:         strings.Repeat("0", 64),
			EventTimeMs:      1700000002000,
			AuditPayloadHash: strings.Repeat("22", 32),
		},
	)
	cp := &GovernanceCheckpoint{
		WorkspaceID: signed.Payload.WorkspaceID,
		Seq:         1,
		EntryHash:   entryHex,
	}
	res, err := VerifyEnvelopeDetailed(validEnv, &priv.PublicKey, cp)
	if err != nil {
		t.Fatalf("expected Seq=1 checkpoint and genesis receipt to verify: %v", err)
	}
	if !res.CheckpointMatched || !res.GovernanceReceiptVerified {
		t.Fatalf("expected checkpoint and receipt verified, got %+v", res)
	}

	// Malformed prev_hash must not silently fall back to zeroPrev and pass genesis hash check.
	badPrevEnv := validEnv
	badPrevReceipt := *validEnv.GovernanceReceipt
	badPrevReceipt.PrevHash = "NOT_HEX"
	badPrevEnv.GovernanceReceipt = &badPrevReceipt
	if _, err := VerifyEnvelopeDetailed(badPrevEnv, &priv.PublicKey, nil); err == nil {
		t.Fatal("expected malformed receipt prev_hash to fail even for genesis entry hash")
	}

	// Compute matching entry hashes for EventTimeMs=0 and GovernanceSeq=0 so boundary guards are exercised.
	zeroTimeHash := computeGovernanceEntryHash(
		signed.Payload.WorkspaceID,
		1,
		zeroPrev,
		signed.Payload.GovernanceEventID,
		0,
		auditPayloadHash,
	)
	zeroTimeEnv := validEnv
	zeroTimeEnv.GovernanceEntryHash = hex.EncodeToString(zeroTimeHash[:])
	zeroTimeReceipt := *validEnv.GovernanceReceipt
	zeroTimeReceipt.EventTimeMs = 0
	zeroTimeEnv.GovernanceReceipt = &zeroTimeReceipt
	if _, err := VerifyEnvelopeDetailed(zeroTimeEnv, &priv.PublicKey, nil); err == nil {
		t.Fatal("expected receipt event_time_ms=0 to fail even with matching hash")
	}

	zeroSeqHash := computeGovernanceEntryHash(
		signed.Payload.WorkspaceID,
		0,
		zeroPrev,
		signed.Payload.GovernanceEventID,
		1700000002000,
		auditPayloadHash,
	)
	zeroSeqEnv := validEnv
	zeroSeqEnv.GovernanceSeq = 0
	zeroSeqEnv.GovernanceEntryHash = hex.EncodeToString(zeroSeqHash[:])
	if _, err := VerifyEnvelopeDetailed(zeroSeqEnv, &priv.PublicKey, nil); err == nil {
		t.Fatal("expected governance_seq=0 with receipt to fail even with matching hash")
	}
}
