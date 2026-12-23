package proof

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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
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
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate proof key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal proof private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal proof public key: %w", err)
	}
	sum := sha256.Sum256(pubDER)
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, hex.EncodeToString(sum[:]), nil
}

func KeyID(pub *ecdsa.PublicKey) (string, error) {
	if err := validatePublicKey(pub); err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal proof public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

func validatePublicKey(pub *ecdsa.PublicKey) error {
	if pub == nil {
		return errors.New("proof public key is nil")
	}
	if pub.Curve != elliptic.P256() {
		return errors.New("proof public key must use curve P-256")
	}
	if pub.X == nil || pub.Y == nil {
		return errors.New("proof public key coordinates are nil")
	}
	if _, err := pub.ECDH(); err != nil {
		return fmt.Errorf("invalid proof public key: %w", err)
	}
	return nil
}

func validatePrivateKey(priv *ecdsa.PrivateKey) error {
	if priv == nil {
		return errors.New("proof private key is nil")
	}
	if priv.Curve != elliptic.P256() {
		return errors.New("proof private key must use curve P-256")
	}
	if priv.D == nil || priv.D.Sign() <= 0 {
		return errors.New("invalid proof private key scalar")
	}
	if err := validatePublicKey(&priv.PublicKey); err != nil {
		return err
	}
	if _, err := priv.ECDH(); err != nil {
		return fmt.Errorf("invalid proof private key: %w", err)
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

func validateSPKIDER(der []byte) error {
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

func ParsePrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("proof private key is empty")
	}
	if len(pemBytes) > MaxKeyFileBytes {
		return nil, fmt.Errorf("proof private key exceeds %d bytes", MaxKeyFileBytes)
	}
	block, err := decodeSinglePEMBlock(pemBytes, "proof private key")
	if err != nil {
		return nil, err
	}
	var priv *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse proof private key: %w", err)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("proof private key must be ECDSA, got %T", parsed)
		}
		if err := validatePrivateKey(key); err != nil {
			return nil, err
		}
		if err := validatePKCS8PrivateKeyDER(block.Bytes, key); err != nil {
			return nil, errors.New("parse proof private key: invalid PKCS#8 structure")
		}
		priv = key
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse proof private key: %w", err)
		}
		if err := validatePrivateKey(key); err != nil {
			return nil, err
		}
		if err := validateECPrivateKeyDER(block.Bytes, key); err != nil {
			return nil, errors.New("parse proof private key: invalid DER")
		}
		priv = key
	case "EC PARAMETERS":
		return nil, errors.New("proof private key PEM contains EC PARAMETERS; use PKCS#8 or generate with openssl ecparam -genkey -noout")
	default:
		return nil, errors.New("unsupported proof private key PEM block type")
	}
	return priv, nil
}

func LoadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := readBoundedFile(path, MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPEM(data)
}

func ParsePublicKeyPEM(pemBytes []byte) (*ecdsa.PublicKey, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("proof public key is empty")
	}
	if len(pemBytes) > MaxKeyFileBytes {
		return nil, fmt.Errorf("proof public key exceeds %d bytes", MaxKeyFileBytes)
	}
	block, err := decodeSinglePEMBlock(pemBytes, "proof public key")
	if err != nil {
		return nil, err
	}
	if block.Type != "PUBLIC KEY" {
		return nil, errors.New("proof public key PEM block must be PUBLIC KEY")
	}
	if err := validateSPKIDER(block.Bytes); err != nil {
		return nil, errors.New("parse proof public key: invalid DER")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse proof public key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("proof public key must be ECDSA, got %T", parsed)
	}
	if err := validatePublicKey(pub); err != nil {
		return nil, err
	}
	canonicalSPKI, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal proof public key: %w", err)
	}
	if !bytes.Equal(block.Bytes, canonicalSPKI) {
		return nil, errors.New("parse proof public key: non-canonical DER")
	}
	return pub, nil
}

func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := readBoundedFile(path, MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return ParsePublicKeyPEM(data)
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
