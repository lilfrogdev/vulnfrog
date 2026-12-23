package proof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

const (
	SchemaVersion     = "vulnfrog.proof.v1"
	DomainSeparator   = "vulnfrog.proof.v1\x00"
	SignatureAlg      = "ECDSA-P256-SHA256-DER"
	MaxPayloadBytes   = 32 << 10
	MaxKeyFileBytes   = 64 << 10
	MaxProofFileBytes = 64 << 10
)

type EvidenceRef struct {
	Kind      string `json:"kind"`
	Collector string `json:"collector,omitempty"`
	ID        string `json:"id,omitempty"`
	Hash      string `json:"hash,omitempty"`
}

type PredicateResult struct {
	ID           string        `json:"id"`
	Family       string        `json:"family"`
	Status       string        `json:"status"`
	ReasonCode   string        `json:"reason_code,omitempty"`
	EvidenceRefs []EvidenceRef `json:"evidence_refs,omitempty"`
}

type Payload struct {
	Schema            string            `json:"schema"`
	WorkspaceID       string            `json:"workspace_id"`
	CaseID            string            `json:"case_id"`
	ChangeID          string            `json:"change_id"`
	HostID            string            `json:"host_id"`
	SnapshotID        string            `json:"snapshot_id"`
	HostRevision      int64             `json:"host_revision"`
	MemberHash        string            `json:"member_hash"`
	EvidenceHash      string            `json:"evidence_hash"`
	PredicateVersion  int               `json:"predicate_version"`
	VerifierVersion   string            `json:"verifier_version"`
	ObservedAtMs      int64             `json:"observed_at_ms"`
	VerifiedAtMs      int64             `json:"verified_at_ms"`
	GovernanceEventID string            `json:"governance_event_id"`
	Result            string            `json:"result"`
	Predicates        []PredicateResult `json:"predicates"`
}

type SignedProof struct {
	Payload      Payload  `json:"payload"`
	PayloadJSON  string   `json:"payload_json"`
	PayloadHash  [32]byte `json:"-"`
	PayloadHex   string   `json:"payload_hash"`
	SignatureDER []byte   `json:"-"`
	SignatureB64 string   `json:"signature_b64"`
	SigningKeyID string   `json:"signing_key_id"`
	Algorithm    string   `json:"alg"`
}

type GovernanceReceipt struct {
	PrevHash         string `json:"prev_hash"`          // 64 lowercase hex
	EventTimeMs      int64  `json:"event_time_ms"`      // UTC Unix ms
	AuditPayloadHash string `json:"audit_payload_hash"` // 64 lowercase hex
}

type OfflineEnvelope struct {
	Schema              string             `json:"schema"`
	Algorithm           string             `json:"alg"`
	SigningKeyID        string             `json:"signing_key_id"`
	PayloadJSON         string             `json:"payload_json"`
	PayloadHash         string             `json:"payload_hash"`
	SignatureB64        string             `json:"signature_b64"`
	GovernanceSeq       int64              `json:"governance_seq,omitempty"`
	GovernanceEntryHash string             `json:"governance_entry_hash,omitempty"`
	GovernanceReceipt   *GovernanceReceipt `json:"governance_receipt,omitempty"`
}

type GovernanceCheckpoint struct {
	WorkspaceID string `json:"workspace_id"`
	Seq         int64  `json:"seq"`
	EntryHash   string `json:"entry_hash"`
}

type VerifyResult struct {
	Payload                   *Payload
	SignatureVerified         bool
	CheckpointMatched         bool
	GovernanceReceiptVerified bool
}

func GenerateKeyPair() (privPEM, pubPEM []byte, keyID string, err error) {
	return keymaterial.GenerateP256KeyPair("proof")
}

func KeyID(pub *ecdsa.PublicKey) (string, error) {
	return keymaterial.KeyID(pub, "proof")
}

func validatePublicKey(pub *ecdsa.PublicKey) error {
	return keymaterial.ValidatePublicKey(pub, "proof")
}

func validatePrivateKey(priv *ecdsa.PrivateKey) error {
	return keymaterial.ValidatePrivateKey(priv, "proof")
}

func ParsePrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	return keymaterial.ParsePrivateKeyPEM(pemBytes, "proof", MaxKeyFileBytes)
}

func LoadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := readBoundedFile(path, MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPEM(data)
}

func ParsePublicKeyPEM(pemBytes []byte) (*ecdsa.PublicKey, error) {
	return keymaterial.ParsePublicKeyPEM(pemBytes, "proof", MaxKeyFileBytes)
}

func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := readBoundedFile(path, MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ParsePublicKeyPEM(data)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	return keymaterial.ReadRegularFileBounded(path, maxBytes)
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

func isSHA256Tagged(s string) bool {
	rest, ok := strings.CutPrefix(s, "sha256:")
	return ok && isLowerHex64(rest)
}

func CanonicalizePayload(p Payload) (Payload, []byte, [32]byte, error) {
	var zero [32]byte
	if p.Schema != SchemaVersion {
		return Payload{}, nil, zero, fmt.Errorf("unsupported proof schema %q", p.Schema)
	}
	required := []struct {
		name  string
		value string
	}{
		{"workspace_id", p.WorkspaceID},
		{"case_id", p.CaseID},
		{"change_id", p.ChangeID},
		{"host_id", p.HostID},
		{"snapshot_id", p.SnapshotID},
		{"verifier_version", p.VerifierVersion},
		{"governance_event_id", p.GovernanceEventID},
	}
	for _, f := range required {
		if strings.TrimSpace(f.value) == "" {
			return Payload{}, nil, zero, fmt.Errorf("proof payload %s is required", f.name)
		}
	}
	if p.HostRevision < 1 {
		return Payload{}, nil, zero, errors.New("proof payload host_revision must be >= 1")
	}
	if p.PredicateVersion < 1 {
		return Payload{}, nil, zero, errors.New("proof payload predicate_version must be >= 1")
	}
	if p.ObservedAtMs <= 0 {
		return Payload{}, nil, zero, errors.New("proof payload observed_at_ms must be > 0")
	}
	if p.VerifiedAtMs <= 0 {
		return Payload{}, nil, zero, errors.New("proof payload verified_at_ms must be > 0")
	}
	if p.Result != "passed" {
		return Payload{}, nil, zero, errors.New("proof payload result must be passed")
	}
	if !isSHA256Tagged(p.MemberHash) {
		return Payload{}, nil, zero, errors.New("proof payload member_hash must be sha256:<64 lowercase hex>")
	}
	if !isSHA256Tagged(p.EvidenceHash) {
		return Payload{}, nil, zero, errors.New("proof payload evidence_hash must be sha256:<64 lowercase hex>")
	}
	if len(p.Predicates) == 0 {
		return Payload{}, nil, zero, errors.New("proof payload must contain at least one predicate")
	}
	out := p
	out.Predicates = make([]PredicateResult, len(p.Predicates))
	for i, pred := range p.Predicates {
		if strings.TrimSpace(pred.ID) == "" {
			return Payload{}, nil, zero, errors.New("proof predicate id is required")
		}
		if strings.TrimSpace(pred.Family) == "" {
			return Payload{}, nil, zero, errors.New("proof predicate family is required")
		}
		if pred.Status != "passed" {
			return Payload{}, nil, zero, fmt.Errorf("proof predicate %q status must be passed", pred.ID)
		}
		if len(pred.EvidenceRefs) == 0 {
			return Payload{}, nil, zero, fmt.Errorf("proof predicate %q must contain at least one evidence reference", pred.ID)
		}
		refs := make([]EvidenceRef, len(pred.EvidenceRefs))
		for j, ref := range pred.EvidenceRefs {
			if strings.TrimSpace(ref.Kind) == "" {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference kind is required", pred.ID)
			}
			if ref.Kind != strings.TrimSpace(ref.Kind) {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference kind must not contain surrounding whitespace", pred.ID)
			}
			if strings.TrimSpace(ref.Collector) == "" {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference collector is required", pred.ID)
			}
			if ref.Collector != strings.TrimSpace(ref.Collector) {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference collector must not contain surrounding whitespace", pred.ID)
			}
			if strings.TrimSpace(ref.ID) == "" {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference id is required", pred.ID)
			}
			if ref.ID != strings.TrimSpace(ref.ID) {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference id must not contain surrounding whitespace", pred.ID)
			}
			if !isSHA256Tagged(ref.Hash) {
				return Payload{}, nil, zero, fmt.Errorf("proof predicate %q evidence reference hash must be sha256:<64 lowercase hex>", pred.ID)
			}
			refs[j] = ref
		}
		sort.Slice(refs, func(a, b int) bool {
			if refs[a].Kind != refs[b].Kind {
				return refs[a].Kind < refs[b].Kind
			}
			if refs[a].Collector != refs[b].Collector {
				return refs[a].Collector < refs[b].Collector
			}
			if refs[a].ID != refs[b].ID {
				return refs[a].ID < refs[b].ID
			}
			return refs[a].Hash < refs[b].Hash
		})
		cp := pred
		cp.EvidenceRefs = refs
		out.Predicates[i] = cp
	}
	sort.Slice(out.Predicates, func(a, b int) bool {
		if out.Predicates[a].ID != out.Predicates[b].ID {
			return out.Predicates[a].ID < out.Predicates[b].ID
		}
		return out.Predicates[a].Family < out.Predicates[b].Family
	})
	for i := 1; i < len(out.Predicates); i++ {
		if out.Predicates[i].ID == out.Predicates[i-1].ID {
			return Payload{}, nil, zero, fmt.Errorf("proof payload contains duplicate predicate id %q", out.Predicates[i].ID)
		}
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return Payload{}, nil, zero, fmt.Errorf("marshal proof payload: %w", err)
	}
	if len(canonical) > MaxPayloadBytes {
		return Payload{}, nil, zero, fmt.Errorf("proof payload exceeds %d bytes", MaxPayloadBytes)
	}
	hash := sha256.Sum256(canonical)
	return out, canonical, hash, nil
}

func SigningDigest(canonicalPayload []byte) [32]byte {
	buf := make([]byte, 0, len(DomainSeparator)+len(canonicalPayload))
	buf = append(buf, DomainSeparator...)
	buf = append(buf, canonicalPayload...)
	return sha256.Sum256(buf)
}

func Sign(p Payload, priv *ecdsa.PrivateKey) (*SignedProof, error) {
	if err := validatePrivateKey(priv); err != nil {
		return nil, err
	}
	canonicalPayload, canonical, hash, err := CanonicalizePayload(p)
	if err != nil {
		return nil, err
	}
	digest := SigningDigest(canonical)
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign proof payload: %w", err)
	}
	keyID, err := KeyID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &SignedProof{
		Payload:      canonicalPayload,
		PayloadJSON:  string(canonical),
		PayloadHash:  hash,
		PayloadHex:   hex.EncodeToString(hash[:]),
		SignatureDER: sigDER,
		SignatureB64: base64.StdEncoding.EncodeToString(sigDER),
		SigningKeyID: keyID,
		Algorithm:    SignatureAlg,
	}, nil
}

func decodeStrictPayload(payloadJSON []byte) (Payload, error) {
	var p Payload
	if len(payloadJSON) == 0 || payloadJSON[0] != '{' {
		return p, errors.New("proof payload must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(payloadJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("parse proof payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return p, errors.New("proof payload has trailing data")
	}
	return p, nil
}

func DecodeAndValidatePayload(payloadJSON []byte) (*Payload, [32]byte, error) {
	var zero [32]byte
	if len(payloadJSON) == 0 {
		return nil, zero, errors.New("proof payload is empty")
	}
	if len(payloadJSON) > MaxPayloadBytes {
		return nil, zero, fmt.Errorf("proof payload exceeds %d bytes", MaxPayloadBytes)
	}
	decoded, err := decodeStrictPayload(payloadJSON)
	if err != nil {
		return nil, zero, err
	}
	canonicalPayload, canonical, hash, err := CanonicalizePayload(decoded)
	if err != nil {
		return nil, zero, err
	}
	if !bytes.Equal(payloadJSON, canonical) {
		return nil, zero, errors.New("proof payload is not canonical JSON")
	}
	return &canonicalPayload, hash, nil
}

func Verify(payloadJSON []byte, sigDER []byte, pub *ecdsa.PublicKey) (*Payload, [32]byte, error) {
	var zero [32]byte
	if err := validatePublicKey(pub); err != nil {
		return nil, zero, err
	}
	if len(sigDER) == 0 {
		return nil, zero, errors.New("proof signature is empty")
	}
	payload, hash, err := DecodeAndValidatePayload(payloadJSON)
	if err != nil {
		return nil, zero, err
	}
	digest := SigningDigest(payloadJSON)
	if !ecdsa.VerifyASN1(pub, digest[:], sigDER) {
		return nil, zero, errors.New("proof signature verification failed")
	}
	return payload, hash, nil
}

const governanceAuditDomainSeparator = "vulnfrog/audit/v1\x00"

// computeGovernanceEntryHash recomputes the canonical audit chain entry hash.
func computeGovernanceEntryHash(workspaceID string, seq int64, prevHash [32]byte, eventID string, eventTimeMs int64, payloadHash [32]byte) [32]byte {
	buf := make([]byte, 0, len(governanceAuditDomainSeparator)+4+len(workspaceID)+8+32+4+len(eventID)+8+32)
	buf = append(buf, governanceAuditDomainSeparator...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(workspaceID)))
	buf = append(buf, workspaceID...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(seq))
	buf = append(buf, prevHash[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(eventID)))
	buf = append(buf, eventID...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(eventTimeMs))
	buf = append(buf, payloadHash[:]...)
	return sha256.Sum256(buf)
}

func decodeLowerHex32(s string) ([32]byte, bool) {
	var out [32]byte
	if !isLowerHex64(s) {
		return out, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

func NewOfflineEnvelope(signingKeyID, payloadJSON, payloadHashHex, signatureB64 string, governanceSeq int64, governanceEntryHashHex string, receipt *GovernanceReceipt) OfflineEnvelope {
	payloadHashHex = strings.TrimPrefix(strings.TrimSpace(payloadHashHex), "sha256:")
	payloadHash := ""
	if payloadHashHex != "" {
		payloadHash = "sha256:" + payloadHashHex
	}
	governanceEntryHashHex = strings.TrimPrefix(strings.TrimSpace(governanceEntryHashHex), "sha256:")
	return OfflineEnvelope{
		Schema:              SchemaVersion,
		Algorithm:           SignatureAlg,
		SigningKeyID:        signingKeyID,
		PayloadJSON:         payloadJSON,
		PayloadHash:         payloadHash,
		SignatureB64:        signatureB64,
		GovernanceSeq:       governanceSeq,
		GovernanceEntryHash: governanceEntryHashHex,
		GovernanceReceipt:   receipt,
	}
}

func VerifyEnvelope(env OfflineEnvelope, pub *ecdsa.PublicKey, checkpoint *GovernanceCheckpoint) (*Payload, error) {
	result, err := VerifyEnvelopeDetailed(env, pub, checkpoint)
	if err != nil {
		return nil, err
	}
	return result.Payload, nil
}

func VerifyEnvelopeDetailed(env OfflineEnvelope, pub *ecdsa.PublicKey, checkpoint *GovernanceCheckpoint) (*VerifyResult, error) {
	if env.Schema != SchemaVersion {
		return nil, fmt.Errorf("unsupported proof envelope schema %q", env.Schema)
	}
	if env.Algorithm != SignatureAlg {
		return nil, fmt.Errorf("unsupported proof envelope algorithm %q", env.Algorithm)
	}
	expectedKeyID, err := KeyID(pub)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(env.SigningKeyID), []byte(expectedKeyID)) != 1 {
		return nil, errors.New("proof signing_key_id does not match public key")
	}
	if env.SignatureB64 == "" {
		return nil, errors.New("proof signature is empty")
	}
	if strings.ContainsAny(env.SignatureB64, " \t\r\n") {
		return nil, errors.New("proof signature contains whitespace")
	}
	sigDER, err := base64.StdEncoding.Strict().DecodeString(env.SignatureB64)
	if err != nil {
		return nil, fmt.Errorf("decode proof signature: %w", err)
	}
	if len(sigDER) == 0 {
		return nil, errors.New("proof signature is empty")
	}
	if base64.StdEncoding.EncodeToString(sigDER) != env.SignatureB64 {
		return nil, errors.New("proof signature base64 is not canonical")
	}
	payload, hash, err := Verify([]byte(env.PayloadJSON), sigDER, pub)
	if err != nil {
		return nil, err
	}
	gotHash := env.PayloadHash
	if rest, ok := strings.CutPrefix(gotHash, "sha256:"); ok {
		gotHash = rest
	}
	expectedHash := hex.EncodeToString(hash[:])
	if !isLowerHex64(gotHash) || subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		return nil, errors.New("proof payload_hash does not match payload")
	}

	result := &VerifyResult{
		Payload:           payload,
		SignatureVerified: true,
	}

	if checkpoint != nil {
		if strings.TrimSpace(checkpoint.WorkspaceID) == "" {
			return nil, errors.New("governance checkpoint workspace_id is required")
		}
		if checkpoint.Seq < 1 {
			return nil, errors.New("governance checkpoint seq must be >= 1")
		}
		if !isLowerHex64(checkpoint.EntryHash) {
			return nil, errors.New("governance checkpoint entry_hash must be 64 lowercase hex")
		}
		if subtle.ConstantTimeCompare([]byte(checkpoint.WorkspaceID), []byte(payload.WorkspaceID)) != 1 {
			return nil, errors.New("proof payload workspace_id does not match checkpoint")
		}
		if env.GovernanceSeq != checkpoint.Seq {
			return nil, errors.New("proof envelope governance_seq does not match checkpoint")
		}
		if !isLowerHex64(env.GovernanceEntryHash) {
			return nil, errors.New("proof envelope governance_entry_hash must be 64 lowercase hex")
		}
		if subtle.ConstantTimeCompare([]byte(env.GovernanceEntryHash), []byte(checkpoint.EntryHash)) != 1 {
			return nil, errors.New("proof envelope governance_entry_hash does not match checkpoint")
		}
		result.CheckpointMatched = true
	}

	if env.GovernanceReceipt != nil {
		receipt := env.GovernanceReceipt
		prevHash, ok := decodeLowerHex32(receipt.PrevHash)
		if !ok {
			return nil, errors.New("governance receipt prev_hash must be 64 lowercase hex")
		}
		if receipt.EventTimeMs <= 0 {
			return nil, errors.New("governance receipt event_time_ms must be > 0")
		}
		auditPayloadHash, ok := decodeLowerHex32(receipt.AuditPayloadHash)
		if !ok {
			return nil, errors.New("governance receipt audit_payload_hash must be 64 lowercase hex")
		}
		if env.GovernanceSeq <= 0 {
			return nil, errors.New("proof envelope governance_seq must be > 0 for governance receipt")
		}
		if !isLowerHex64(env.GovernanceEntryHash) {
			return nil, errors.New("proof envelope governance_entry_hash must be 64 lowercase hex")
		}
		computed := computeGovernanceEntryHash(
			payload.WorkspaceID,
			env.GovernanceSeq,
			prevHash,
			payload.GovernanceEventID,
			receipt.EventTimeMs,
			auditPayloadHash,
		)
		computedHex := hex.EncodeToString(computed[:])
		if subtle.ConstantTimeCompare([]byte(computedHex), []byte(env.GovernanceEntryHash)) != 1 {
			return nil, errors.New("governance receipt does not match governance_entry_hash")
		}
		result.GovernanceReceiptVerified = true
	}

	return result, nil
}
