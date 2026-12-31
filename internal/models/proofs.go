package models

import "time"

const (
	VerificationStatusPassed  = "passed"
	VerificationStatusFailed  = "failed"
	VerificationStatusUnknown = "unknown"
)

const MaxProofClosureFindingsJSONBytes = 64 << 10

type EvidenceRef struct {
	Kind      string `json:"kind"`
	Collector string `json:"collector,omitempty"`
	ID        string `json:"id,omitempty"`
	Hash      string `json:"hash,omitempty"`
}

type VerificationResult struct {
	Status       string        `json:"status"`
	ReasonCode   string        `json:"reason_code,omitempty"`
	EvidenceRefs []EvidenceRef `json:"evidence_refs,omitempty"`
}

type PackageFixRequirement struct {
	AdvisoryID             string `json:"advisory_id"`
	Ecosystem              string `json:"ecosystem"`
	Comparator             string `json:"comparator,omitempty"`
	PackageName            string `json:"package_name"`
	CaseSensitive          bool   `json:"case_sensitive,omitempty"`
	Manager                string `json:"manager,omitempty"`
	Arch                   string `json:"arch,omitempty"`
	ImageID                string `json:"image_id,omitempty"`
	ApplicableRange        string `json:"applicable_range,omitempty"`
	RequiredFixedVersion   string `json:"required_fixed_version"`
	AdvisorySourceIdentity string `json:"advisory_source_identity,omitempty"`
}

type PortPredicateSpec struct {
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	NetNamespace string `json:"net_namespace,omitempty"`
	BindScope    string `json:"bind_scope,omitempty"`
}

type SSHPredicateSpec struct {
	Directive string `json:"directive"`
	Expected  string `json:"expected"`
	RuleID    string `json:"rule_id,omitempty"`
	ConfigID  string `json:"config_id,omitempty"`
}

type TLSPredicateSpec struct {
	Source        string `json:"source"`
	Endpoint      string `json:"endpoint"`
	RequireMinTLS string `json:"require_min_tls,omitempty"`
	RequireNoWeak bool   `json:"require_no_weak,omitempty"`
	RequirePQCKex bool   `json:"require_pqc_kex,omitempty"`
	RequireValid  bool   `json:"require_valid,omitempty"`
	MinDaysValid  int    `json:"min_days_valid,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
}

type FrozenPredicate struct {
	ID                string                  `json:"id"`
	Family            string                  `json:"family"`
	FindingID         string                  `json:"finding_id,omitempty"`
	RuleID            string                  `json:"rule_id,omitempty"`
	Package           []PackageFixRequirement `json:"package_fixes,omitempty"`
	Port              *PortPredicateSpec      `json:"port,omitempty"`
	SSH               *SSHPredicateSpec       `json:"ssh,omitempty"`
	TLS               *TLSPredicateSpec       `json:"tls,omitempty"`
	UnsupportedReason string                  `json:"unsupported_reason,omitempty"`
}

type FrozenPredicateSet struct {
	Version    int               `json:"version"`
	CaseKind   CaseKind          `json:"case_kind"`
	Predicates []FrozenPredicate `json:"predicates"`
}

type CaseProofClosureFinding struct {
	FindingID   string          `json:"finding_id"`
	Fingerprint string          `json:"fingerprint"`
	RuleID      string          `json:"rule_id"`
	Category    FindingCategory `json:"category"`
	Title       string          `json:"title"`
	Severity    Severity        `json:"severity"`
	CVEs        []string        `json:"cves,omitempty"`
	FirstSeenAt time.Time       `json:"first_seen_at"`
	HostID      string          `json:"host_id"`
	Hostname    string          `json:"hostname"`
}

type CaseProof struct {
	WorkspaceID         string `json:"workspace_id"`
	ID                  string `json:"id"`
	CaseID              string `json:"case_id"`
	ChangeID            string `json:"change_id"`
	SnapshotID          string `json:"snapshot_id"`
	HostRevision        int64  `json:"host_revision"`
	PredicateVersion    int    `json:"predicate_version"`
	VerifierVersion     string `json:"verifier_version"`
	ObservedMs          int64  `json:"observed_ms"`
	VerifiedMs          int64  `json:"verified_ms"`
	MemberHash          []byte `json:"-"`
	MemberHashHex       string `json:"member_hash,omitempty"`
	EvidenceHash        []byte `json:"-"`
	EvidenceHashHex     string `json:"evidence_hash,omitempty"`
	PayloadJSON         string `json:"payload_json"`
	PayloadHash         []byte `json:"-"`
	PayloadHashHex      string `json:"payload_hash,omitempty"`
	SignatureDER        []byte `json:"-"`
	SignatureB64        string `json:"signature_b64,omitempty"`
	SigningKeyID        string `json:"signing_key_id"`
	GovernanceEventID   string `json:"governance_event_id"`
	GovernanceSeq       int64  `json:"governance_seq"`
	GovernanceEntryHash []byte `json:"-"`
	GovernanceEntryHex  string `json:"governance_entry_hash,omitempty"`
	ClosureFindingsJSON string `json:"-"`
}
