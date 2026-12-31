package models

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	DeliveryKindSIEMExport = "siem_export"
	DeliveryKindTicketSync = "ticket_sync"
)

type SIEMSinkKind string

const (
	SIEMSinkSplunkHEC    SIEMSinkKind = "splunk_hec"
	SIEMSinkSentinel     SIEMSinkKind = "sentinel"
	SIEMSinkGoogleSecOps SIEMSinkKind = "google_secops"
	SIEMSinkDatadog      SIEMSinkKind = "datadog"
	SIEMSinkElastic      SIEMSinkKind = "elastic"
	SIEMSinkSyslogCEF    SIEMSinkKind = "syslog_cef"
)

type SIEMExportSink struct {
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	Name            string            `json:"name"`
	Kind            SIEMSinkKind      `json:"kind"`
	Enabled         bool              `json:"enabled"`
	MinSeverity     Severity          `json:"min_severity"`
	EventTypes      []string          `json:"event_types"`
	Config          map[string]string `json:"config"`
	LastDeliveredAt *time.Time        `json:"last_delivered_at,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

type TicketProvider string

const (
	TicketProviderJira       TicketProvider = "jira"
	TicketProviderGitHub     TicketProvider = "github"
	TicketProviderGitLab     TicketProvider = "gitlab"
	TicketProviderLinear     TicketProvider = "linear"
	TicketProviderServiceNow TicketProvider = "servicenow"
)

type TicketIntegration struct {
	ID          string            `json:"id"`
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name"`
	Provider    TicketProvider    `json:"provider"`
	Enabled     bool              `json:"enabled"`
	Config      map[string]string `json:"config"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

type TicketLink struct {
	ID                 string     `json:"id"`
	WorkspaceID        string     `json:"workspace_id"`
	IntegrationID      string     `json:"integration_id"`
	DedupeKey          string     `json:"dedupe_key"`
	EntityType         string     `json:"entity_type"`
	EntityID           string     `json:"entity_id"`
	Fingerprint        string     `json:"fingerprint"`
	FindingFirstSeenMs int64      `json:"finding_first_seen_ms"`
	ExternalID         string     `json:"external_id"`
	ExternalURL        string     `json:"external_url"`
	Status             string     `json:"status"`
	SyncState          string     `json:"sync_state"`
	AttemptVersion     int64      `json:"attempt_version"`
	CommentPosted      bool       `json:"comment_posted"`
	RemoteClosed       bool       `json:"remote_closed"`
	OwnerTag           string     `json:"owner_tag"`
	SLADueAt           *time.Time `json:"sla_due_at,omitempty"`
	VerifiedProofID    string     `json:"verified_proof_id"`
	LastError          string     `json:"last_error"`
	LastSyncedAt       *time.Time `json:"last_synced_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type ChatOpsProvider string

const (
	ChatOpsProviderSlack ChatOpsProvider = "slack"
	ChatOpsProviderTeams ChatOpsProvider = "teams"
)

type ChatOpsIntegration struct {
	ID                      string          `json:"id"`
	WorkspaceID             string          `json:"workspace_id"`
	Name                    string          `json:"name"`
	Provider                ChatOpsProvider `json:"provider"`
	Enabled                 bool            `json:"enabled"`
	ExternalTenantID        string          `json:"external_tenant_id"`
	SigningSecret           string          `json:"-"`
	SigningSecretConfigured bool            `json:"signing_secret_configured"`
	SigningSecretMasked     string          `json:"signing_secret_masked,omitempty"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

type ChatOpsUserLink struct {
	WorkspaceID      string          `json:"workspace_id"`
	IntegrationID    string          `json:"integration_id"`
	Provider         ChatOpsProvider `json:"provider"`
	ExternalTenantID string          `json:"external_tenant_id"`
	ExternalUserID   string          `json:"external_user_id"`
	UserID           string          `json:"user_id"`
	CreatedAt        time.Time       `json:"created_at"`
}

type SAMLProvider struct {
	ID               string            `json:"id"`
	WorkspaceID      string            `json:"workspace_id"`
	Name             string            `json:"name"`
	Enabled          bool              `json:"enabled"`
	SPEntityID       string            `json:"sp_entity_id"`
	IDPEntityID      string            `json:"idp_entity_id"`
	IDPSSOURL        string            `json:"idp_sso_url"`
	IDPSSOBinding    string            `json:"idp_sso_binding"`
	IDPCertsPEM      string            `json:"idp_certs_pem"`
	NameIDFormat     string            `json:"nameid_format"`
	GroupAttribute   string            `json:"group_attribute"`
	EmailAttribute   string            `json:"email_attribute"`
	RoleMappings     map[string]string `json:"role_mappings"`
	DefaultRole      string            `json:"default_role"`
	AutoProvision    bool              `json:"auto_provision"`
	AllowedDomains   []string          `json:"allowed_domains"`
	ClockSkewSeconds int               `json:"clock_skew_seconds"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

type SAMLAuthnRequest struct {
	RequestID      string     `json:"request_id"`
	WorkspaceID    string     `json:"workspace_id"`
	ProviderID     string     `json:"provider_id"`
	RelayStateHash string     `json:"relay_state_hash"`
	CSRFNonceHash  string     `json:"csrf_nonce_hash"`
	ReturnTo       string     `json:"return_to"`
	ACSURL         string     `json:"acs_url"`
	ExpiresAt      time.Time  `json:"expires_at"`
	ConsumedAt     *time.Time `json:"consumed_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type SAMLIdentity struct {
	WorkspaceID string    `json:"workspace_id"`
	ProviderID  string    `json:"provider_id"`
	IDPEntityID string    `json:"idp_entity_id"`
	Subject     string    `json:"subject"`
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type SCIMToken struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Name        string     `json:"name"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	CreatedBy   string     `json:"created_by,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type SCIMUser struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	UserID      string     `json:"user_id"`
	ExternalID  string     `json:"external_id,omitempty"`
	UserName    string     `json:"user_name"`
	Email       string     `json:"email,omitempty"`
	DisplayName string     `json:"display_name,omitempty"`
	Active      bool       `json:"active"`
	DeletedAt   *time.Time `json:"deleted_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type SCIMGroup struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	ExternalID  string    `json:"external_id,omitempty"`
	DisplayName string    `json:"display_name"`
	MappedRole  string    `json:"mapped_role,omitempty"`
	MemberIDs   []string  `json:"member_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type CredentialRevocationSummary struct {
	SessionsRevoked    int64 `json:"sessions_revoked"`
	OAuthTokensRevoked int64 `json:"oauth_tokens_revoked"`
	OAuthCodesRevoked  int64 `json:"oauth_codes_revoked"`
	APIKeysRevoked     int64 `json:"api_keys_revoked"`
}

type RiskAcceptanceTargetType string

const (
	RiskAcceptanceTargetFinding     RiskAcceptanceTargetType = "finding"
	RiskAcceptanceTargetCVE         RiskAcceptanceTargetType = "cve"
	RiskAcceptanceTargetFingerprint RiskAcceptanceTargetType = "fingerprint"
)

type RiskAcceptanceStatus string

const (
	RiskAcceptanceStatusActive  RiskAcceptanceStatus = "active"
	RiskAcceptanceStatusRevoked RiskAcceptanceStatus = "revoked"
	RiskAcceptanceStatusExpired RiskAcceptanceStatus = "expired"
)

type RiskAcceptance struct {
	ID                string                   `json:"id"`
	WorkspaceID       string                   `json:"workspace_id"`
	TargetType        RiskAcceptanceTargetType `json:"target_type"`
	TargetValue       string                   `json:"target_value"`
	HostID            string                   `json:"host_id,omitempty"`
	Owner             string                   `json:"owner"`
	ApproverID        string                   `json:"approver_id"`
	ApproverEmail     string                   `json:"approver_email,omitempty"`
	JustificationCode string                   `json:"justification_code,omitempty"`
	Justification     string                   `json:"justification"`
	VEXStatus         string                   `json:"vex_status"`
	ImpactStatement   string                   `json:"impact_statement,omitempty"`
	Status            RiskAcceptanceStatus     `json:"status"`
	ExpiresAt         time.Time                `json:"expires_at"`
	RevokedAt         *time.Time               `json:"revoked_at,omitempty"`
	RevokedBy         string                   `json:"revoked_by,omitempty"`
	RevokeReason      string                   `json:"revoke_reason,omitempty"`
	CreatedAt         time.Time                `json:"created_at"`
	UpdatedAt         time.Time                `json:"updated_at"`
}

type RiskAcceptanceCoverage struct {
	WorkspaceID    string `json:"workspace_id"`
	AcceptanceID   string `json:"acceptance_id"`
	Fingerprint    string `json:"fingerprint"`
	HostID         string `json:"host_id"`
	CVEID          string `json:"cve_id"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	Ecosystem      string `json:"ecosystem"`
	ProductID      string `json:"product_id"`
}

func CanonicalProductID(ecosystem, name, version string) string {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" || version == "" {
		return ""
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	if eco == "" {
		eco = "generic"
	}
	return "pkg:" + eco + "/" + name + "@" + version
}

func evidenceStringField(evidence map[string]any, keys ...string) string {
	if len(evidence) == 0 {
		return ""
	}
	for _, key := range keys {
		raw, ok := evidence[key]
		if !ok || raw == nil {
			continue
		}
		switch typed := raw.(type) {
		case string:
			if trimmed := strings.TrimSpace(typed); trimmed != "" {
				return trimmed
			}
		case json.Number:
			if trimmed := strings.TrimSpace(typed.String()); trimmed != "" {
				return trimmed
			}
		case fmt.Stringer:
			if trimmed := strings.TrimSpace(typed.String()); trimmed != "" {
				return trimmed
			}
		case int:
			return strconv.Itoa(typed)
		case int64:
			return strconv.FormatInt(typed, 10)
		case float64:
			return strconv.FormatFloat(typed, 'f', -1, 64)
		}
	}
	return ""
}

func ExtractFindingProductIdentity(f Finding) (pkgName, pkgVersion, ecosystem, productID string) {
	pkgName = evidenceStringField(f.Evidence, "package_name", "package", "pkg", "name")
	pkgVersion = evidenceStringField(f.Evidence, "package_version", "installed_version", "version", "pkg_version")
	ecosystem = evidenceStringField(f.Evidence, "ecosystem", "package_ecosystem", "osv_ecosystem")
	if pkgName == "" {
		pkgName = strings.TrimSpace(f.Service)
	}
	productID = evidenceStringField(f.Evidence, "product_id", "productId", "purl", "package_url", "packageUrl")
	if productID == "" {
		productID = CanonicalProductID(ecosystem, pkgName, pkgVersion)
	}
	return pkgName, pkgVersion, ecosystem, productID
}

func appendUniqueCVE(out []string, seen map[string]struct{}, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	key := strings.ToUpper(trimmed)
	if _, ok := seen[key]; ok {
		return out
	}
	seen[key] = struct{}{}
	return append(out, trimmed)
}

func extractEvidenceCVEs(out []string, seen map[string]struct{}, val any) []string {
	switch typed := val.(type) {
	case string:
		return appendUniqueCVE(out, seen, typed)
	case []string:
		for _, item := range typed {
			out = appendUniqueCVE(out, seen, item)
		}
	case []any:
		for _, item := range typed {
			switch elem := item.(type) {
			case string:
				out = appendUniqueCVE(out, seen, elem)
			case map[string]any:
				out = appendUniqueCVE(out, seen, evidenceStringField(elem, "cve_id", "cveID", "cveId", "cve", "id", "advisory_id"))
			}
		}
	}
	return out
}

func ExtractFindingCVEs(f Finding) []string {
	seen := make(map[string]struct{}, len(f.CVEIDs))
	out := make([]string, 0, len(f.CVEIDs))
	for _, raw := range f.CVEIDs {
		out = appendUniqueCVE(out, seen, raw)
	}
	if len(f.Evidence) > 0 {
		for _, key := range []string{"cve", "cve_id", "cveID", "cveId", "cves", "cve_ids", "advisories", "vulnerabilities"} {
			if raw, ok := f.Evidence[key]; ok && raw != nil {
				out = extractEvidenceCVEs(out, seen, raw)
			}
		}
	}
	return out
}
