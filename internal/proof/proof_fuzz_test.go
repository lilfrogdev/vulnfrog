package proof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func FuzzDecodeAndValidateProof(f *testing.F) {
	privPEM, pubPEM, _, err := GenerateKeyPair()
	if err != nil {
		f.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		f.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		f.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	keyID, err := KeyID(pub)
	if err != nil {
		f.Fatalf("KeyID: %v", err)
	}
	signed, err := Sign(testPayload(), priv)
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}

	canonical := []byte(signed.PayloadJSON)
	pretty, err := json.MarshalIndent(testPayload(), "", "  ")
	if err != nil {
		f.Fatalf("MarshalIndent: %v", err)
	}
	unsorted, err := json.Marshal(testPayload())
	if err != nil {
		f.Fatalf("Marshal: %v", err)
	}
	upperMember := []byte(strings.Replace(string(canonical), testMemberHash,
		"sha256:"+strings.ToUpper(strings.TrimPrefix(testMemberHash, "sha256:")), 1))
	upperEvidence := []byte(strings.Replace(string(canonical), testEvidenceHash,
		"sha256:"+strings.ToUpper(strings.TrimPrefix(testEvidenceHash, "sha256:")), 1))
	upperRef := []byte(strings.Replace(string(canonical), testRefHash2,
		"sha256:"+strings.ToUpper(strings.TrimPrefix(testRefHash2, "sha256:")), 1))

	dupPayload := testPayload()
	dupPayload.Predicates[1].ID = dupPayload.Predicates[0].ID
	dupRaw, err := json.Marshal(dupPayload)
	if err != nil {
		f.Fatalf("marshal duplicate predicates: %v", err)
	}
	badSchemaPayload := testPayload()
	badSchemaPayload.Schema = "v0"
	badSchemaRaw, err := json.Marshal(badSchemaPayload)
	if err != nil {
		f.Fatalf("marshal bad schema: %v", err)
	}

	tamperedSig := append([]byte{}, signed.SignatureDER...)
	if len(tamperedSig) > 0 {
		tamperedSig[len(tamperedSig)-1] ^= 0xff
	}

	f.Add(canonical, signed.SignatureDER)
	f.Add(canonical, []byte(nil))
	f.Add(canonical, []byte{})
	f.Add(canonical, []byte("not a signature"))
	f.Add(canonical, tamperedSig)
	f.Add(pretty, signed.SignatureDER)
	f.Add(unsorted, signed.SignatureDER)
	f.Add([]byte(strings.Replace(string(canonical), "{", `{"extra":1,`, 1)), signed.SignatureDER)
	f.Add(append(append([]byte{}, canonical...), []byte(`{}`)...), signed.SignatureDER)
	f.Add(append(append([]byte{}, canonical...), '\n'), signed.SignatureDER)
	f.Add(append([]byte(" \n"), canonical...), signed.SignatureDER)
	f.Add(upperMember, signed.SignatureDER)
	f.Add(upperEvidence, signed.SignatureDER)
	f.Add(upperRef, signed.SignatureDER)
	f.Add(badSchemaRaw, signed.SignatureDER)
	f.Add(dupRaw, signed.SignatureDER)
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte{}, []byte(nil))
	f.Add([]byte("{}"), signed.SignatureDER)
	f.Add([]byte(`{"schema":`), signed.SignatureDER)
	f.Add([]byte("not json"), signed.SignatureDER)
	f.Add([]byte{0xff, 0x00, 0x01, 0x02}, []byte{0xfe, 0xed})
	f.Add(bytes.Repeat([]byte(" "), MaxPayloadBytes+1), signed.SignatureDER)

	f.Fuzz(func(t *testing.T, rawPayload, rawSig []byte) {
		payload, hash, err := DecodeAndValidatePayload(rawPayload)
		_, _, verr := Verify(rawPayload, rawSig, pub)
		if err != nil {
			if verr == nil {
				t.Fatalf("Verify succeeded while DecodeAndValidatePayload failed: %v", err)
			}
		} else {
			if len(rawPayload) > MaxPayloadBytes {
				t.Fatalf("accepted payload of %d bytes", len(rawPayload))
			}
			if payload == nil {
				t.Fatalf("accepted payload returned nil")
			}
			_, canonicalBytes, canonicalHash, cerr := CanonicalizePayload(*payload)
			if cerr != nil {
				t.Fatalf("CanonicalizePayload failed on accepted payload: %v", cerr)
			}
			if !bytes.Equal(canonicalBytes, rawPayload) {
				t.Fatalf("accepted payload is not canonical: %q", rawPayload)
			}
			if hash != canonicalHash {
				t.Fatalf("hash mismatch: %x != %x", hash, canonicalHash)
			}
			if !isSHA256Tagged(payload.MemberHash) || !isSHA256Tagged(payload.EvidenceHash) {
				t.Fatalf("accepted payload has untagged hash fields")
			}
			for _, pred := range payload.Predicates {
				for _, ref := range pred.EvidenceRefs {
					if !isSHA256Tagged(ref.Hash) {
						t.Fatalf("accepted payload has invalid evidence ref hash %q", ref.Hash)
					}
				}
			}
			digest := SigningDigest(rawPayload)
			wantVerify := len(rawSig) > 0 && ecdsa.VerifyASN1(pub, digest[:], rawSig)
			if (verr == nil) != wantVerify {
				t.Fatalf("Verify result mismatch: err=%v wantVerify=%v", verr, wantVerify)
			}
			if verr == nil {
				spacedPayload := append(append([]byte{}, rawPayload...), ' ')
				if _, _, e := Verify(spacedPayload, rawSig, pub); e == nil {
					t.Fatalf("Verify accepted payload with trailing byte")
				}
				appendedSig := append(append([]byte{}, rawSig...), 0x00)
				if _, _, e := Verify(rawPayload, appendedSig, pub); e == nil {
					t.Fatalf("Verify accepted tampered signature")
				}
				flippedSig := append([]byte{}, rawSig...)
				flippedSig[len(flippedSig)-1] ^= 0x01
				if _, _, e := Verify(rawPayload, flippedSig, pub); e == nil {
					t.Fatalf("Verify accepted bit-flipped signature")
				}
			}
		}

		sum := sha256.Sum256(rawPayload)
		lowerHash := hex.EncodeToString(sum[:])
		baseEnv := OfflineEnvelope{
			Schema:       SchemaVersion,
			Algorithm:    SignatureAlg,
			SigningKeyID: keyID,
			PayloadJSON:  string(rawPayload),
			PayloadHash:  "sha256:" + lowerHash,
			SignatureB64: base64.StdEncoding.EncodeToString(rawSig),
		}

		e := baseEnv
		e.SignatureB64 = " " + base64.StdEncoding.EncodeToString(rawSig)
		if _, err := VerifyEnvelopeDetailed(e, pub, nil); err == nil {
			t.Fatalf("VerifyEnvelopeDetailed accepted non-canonical base64")
		}

		wrongKeyID := "0" + keyID[1:]
		if keyID[0] == '0' {
			wrongKeyID = "1" + keyID[1:]
		}
		e = baseEnv
		e.SigningKeyID = wrongKeyID
		if _, err := VerifyEnvelopeDetailed(e, pub, nil); err == nil {
			t.Fatalf("VerifyEnvelopeDetailed accepted wrong signing_key_id")
		}

		upperHash := "sha256:" + strings.ToUpper(lowerHash)
		if upperHash == "sha256:"+lowerHash {
			upperHash = "sha256:A" + strings.ToUpper(lowerHash)[1:]
		}
		e = baseEnv
		e.PayloadHash = upperHash
		if _, err := VerifyEnvelopeDetailed(e, pub, nil); err == nil {
			t.Fatalf("VerifyEnvelopeDetailed accepted uppercase payload hash")
		}

		e = baseEnv
		e.GovernanceSeq = int64(len(rawSig)) + 1
		e.GovernanceEntryHash = lowerHash
		e.GovernanceReceipt = &GovernanceReceipt{
			PrevHash:         "not-hex-" + string(rawSig),
			EventTimeMs:      int64(len(rawPayload)) + 1,
			AuditPayloadHash: "sha256:" + strings.ToUpper(lowerHash),
		}
		if _, err := VerifyEnvelopeDetailed(e, pub, nil); err == nil {
			t.Fatalf("VerifyEnvelopeDetailed accepted bad governance receipt")
		}

		fuzzed := OfflineEnvelope{
			Schema:              string(rawPayload),
			Algorithm:           string(rawSig),
			SigningKeyID:        wrongKeyID,
			PayloadJSON:         string(rawPayload),
			PayloadHash:         upperHash,
			SignatureB64:        string(rawSig),
			GovernanceSeq:       int64(len(rawSig)),
			GovernanceEntryHash: string(rawPayload),
			GovernanceReceipt: &GovernanceReceipt{
				PrevHash:         string(rawSig),
				EventTimeMs:      int64(len(rawPayload)),
				AuditPayloadHash: string(rawPayload),
			},
		}
		_, _ = VerifyEnvelopeDetailed(fuzzed, pub, &GovernanceCheckpoint{
			WorkspaceID: string(rawPayload),
			Seq:         int64(len(rawSig)),
			EntryHash:   string(rawSig),
		})
	})
}
