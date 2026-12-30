package models

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrNotFound = errors.New("record not found")

const DefaultWorkspaceID = "ws_default"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func ValidAlertSeverity(s Severity) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	default:
		return false
	}
}

type FindingStatus string

const (
	FindingStatusOpen       FindingStatus = "open"
	FindingStatusSuppressed FindingStatus = "suppressed"
	FindingStatusResolved   FindingStatus = "resolved"
)

type FindingCategory string

const (
	CategoryExposure   FindingCategory = "exposure"
	CategoryToxicCombo FindingCategory = "toxic_combo"
	CategorySSH        FindingCategory = "ssh"
	CategoryFirewall   FindingCategory = "firewall"
	CategoryDocker     FindingCategory = "docker"
	CategoryCVE        FindingCategory = "cve"
	CategoryTLS        FindingCategory = "tls"
	CategoryCompliance FindingCategory = "compliance"
	CategoryFIM        FindingCategory = "fim"
	CategoryLogs       FindingCategory = "logs"
	CategoryRuntime    FindingCategory = "runtime"
)

const (
	BaselineStandard        = "standard"
	BaselineFedRAMPModerate = "fedramp_moderate"
	BaselineFedRAMPHigh     = "fedramp_high"
	BaselineSTIG            = "stig"
)

func ValidComplianceBaseline(baseline string) bool {
	switch baseline {
	case BaselineStandard, BaselineFedRAMPModerate, BaselineFedRAMPHigh, BaselineSTIG:
		return true
	default:
		return false
	}
}

const (
	FapolicydPolicyOff      = "off"
	FapolicydPolicyAuto     = "auto"
	FapolicydPolicyRequired = "required"
)

func ValidFapolicydPolicy(policy string) bool {
	switch policy {
	case FapolicydPolicyOff, FapolicydPolicyAuto, FapolicydPolicyRequired:
		return true
	default:
		return false
	}
}

const (
	SLAStatusOnTrack   = "on_track"
	SLAStatusDueSoon   = "due_soon"
	SLAStatusOverdue   = "overdue"
	SLAStatusKEVUrgent = "kev_urgent"
)

type HostStatus string

const (
	HostStatusOnline                HostStatus = "online"
	HostStatusDegraded              HostStatus = "degraded"
	HostStatusOffline               HostStatus = "offline"
	HostStatusAwaitingFirstSnapshot HostStatus = "awaiting_first_snapshot"
)

type Workspace struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type User struct {
	ID           string    `json:"id"`
	WorkspaceID  string    `json:"workspace_id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	AuthProvider string    `json:"auth_provider,omitempty"`
	OIDCIssuer   string    `json:"oidc_issuer,omitempty"`
	OIDCSubject  string    `json:"oidc_subject,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type Host struct {
	ID                 string            `json:"id"`
	WorkspaceID        string            `json:"workspace_id"`
	Hostname           string            `json:"hostname"`
	OS                 string            `json:"os"`
	Distro             string            `json:"distro"`
	DistroVersion      string            `json:"distro_version"`
	Kernel             string            `json:"kernel"`
	Arch               string            `json:"arch"`
	UptimeSeconds      int64             `json:"uptime_seconds"`
	AgentUptimeSeconds int64             `json:"agent_uptime_seconds,omitempty"`
	IPs                []string          `json:"ips"`
	AgentVersion       string            `json:"agent_version"`
	AgentTokenHash     string            `json:"-"`
	Tags               map[string]string `json:"tags,omitempty"`
	TagSources         map[string]string `json:"-"`
	Status             HostStatus        `json:"status"`
	PostureScore       int               `json:"posture_score"`
	FindingCounts      SeverityCounts    `json:"finding_counts"`
	LatestSnapshotID   string            `json:"latest_snapshot_id,omitempty"`
	Revision           int64             `json:"revision"`
	LastHeartbeatAt    time.Time         `json:"last_heartbeat_at"`
	LastSnapshotAt     *time.Time        `json:"last_snapshot_at,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
}

func (h Host) AwaitingFirstSnapshot() bool {
	return strings.TrimSpace(h.LatestSnapshotID) == ""
}

func (h Host) ServerOriginTags() map[string]string {
	if len(h.Tags) == 0 || len(h.TagSources) == 0 {
		return nil
	}
	var out map[string]string
	for k, v := range h.Tags {
		if h.TagSources[k] != TagSourceServer {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[k] = v
	}
	return out
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type EnrollmentToken struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Label       string     `json:"label"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	UsedByHost  string     `json:"used_by_host,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Snapshot struct {
	ID          string            `json:"id"`
	WorkspaceID string            `json:"workspace_id"`
	HostID      string            `json:"host_id"`
	CollectedAt time.Time         `json:"collected_at"`
	CreatedAt   time.Time         `json:"created_at"`
	Tags        map[string]string `json:"tags,omitempty"`
	Facts       SnapshotFacts     `json:"facts"`
}

const (
	MaxHostTags        = 32
	MaxHostTagKeyLen   = 64
	MaxHostTagValueLen = 128
	TagSourceAgent     = "agent"
	TagSourceServer    = "server"
)

func ValidateHostTagKey(key string) error {
	if key == "" {
		return errors.New("host tag key is required")
	}
	if len(key) > MaxHostTagKeyLen {
		return fmt.Errorf("host tag key exceeds %d characters", MaxHostTagKeyLen)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '.', '_', ':', '/', '+', '-':
			continue
		}
		return fmt.Errorf("host tag key %q contains invalid character %q", key, c)
	}
	return nil
}

func ValidateHostTagValue(value string) error {
	if !utf8.ValidString(value) {
		return errors.New("host tag value is not valid UTF-8")
	}
	if utf8.RuneCountInString(value) > MaxHostTagValueLen {
		return fmt.Errorf("host tag value exceeds %d characters", MaxHostTagValueLen)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return errors.New("host tag value contains control characters")
		}
	}
	return nil
}

func ValidateHostTags(tags map[string]string) error {
	if len(tags) > MaxHostTags {
		return fmt.Errorf("host has %d tags, maximum is %d", len(tags), MaxHostTags)
	}
	for k, v := range tags {
		if err := ValidateHostTagKey(k); err != nil {
			return err
		}
		if err := ValidateHostTagValue(v); err != nil {
			return fmt.Errorf("host tag %q: %w", k, err)
		}
	}
	return nil
}

func ParseTagPairs(pairs []string) (map[string]string, error) {
	tags := map[string]string{}
	for _, pair := range pairs {
		key, value, _ := strings.Cut(pair, "=")
		if err := ValidateHostTagKey(key); err != nil {
			return nil, err
		}
		if err := ValidateHostTagValue(value); err != nil {
			return nil, fmt.Errorf("host tag %q: %w", key, err)
		}
		tags[key] = value
	}
	if err := ValidateHostTags(tags); err != nil {
		return nil, err
	}
	return tags, nil
}

func MatchHostTags(hostTags, filter map[string]string) bool {
	if len(filter) == 0 {
		return true
	}
	for key, value := range filter {
		hostValue, ok := hostTags[key]
		if !ok {
			return false
		}
		if value != "" && hostValue != value {
			return false
		}
	}
	return true
}

const (
	SnapshotModeFull = "full"
	SnapshotModeFast = "fast"
)

type SnapshotFacts struct {
	Host                  HostMetadata               `json:"host"`
	Ports                 []ListeningSocket          `json:"ports"`
	Firewall              FirewallPosture            `json:"firewall"`
	SSH                   SSHConfig                  `json:"ssh"`
	Docker                DockerPosture              `json:"docker"`
	Packages              []PackageInfo              `json:"packages"`
	TLSCerts              []TLSCertInfo              `json:"tls_certs"`
	Processes             []ProcessInfo              `json:"processes,omitempty"`
	Services              []ServiceInfo              `json:"services,omitempty"`
	ContainerPackages     []ContainerPackageInfo     `json:"container_packages,omitempty"`
	StaleLibraries        []StaleLibraryProcess      `json:"stale_libraries,omitempty"`
	LoadedLibraries       []LoadedLibrary            `json:"loaded_libraries,omitempty"`
	CryptoAssets          *CryptoAssetEvidence       `json:"crypto_assets,omitempty"`
	Compliance            *CompliancePosture         `json:"compliance,omitempty"`
	FIM                   []FIMEntry                 `json:"fim,omitempty"`
	RuntimeSensor         *RuntimeSensorStatus       `json:"runtime_sensor,omitempty"`
	SnapshotMode          string                     `json:"snapshot_mode,omitempty"`
	CollectionMode        string                     `json:"collection_mode,omitempty"`
	EvidenceEpoch         string                     `json:"evidence_epoch,omitempty"`
	InventoryHash         string                     `json:"inventory_hash,omitempty"`
	Collectors            []CollectorStatus          `json:"collectors,omitempty"`
	CollectorReports      map[string]CollectorReport `json:"collector_reports,omitempty"`
	EvidenceSchemaVersion int                        `json:"evidence_schema_version,omitempty"`
	AgentCapabilities     []string                   `json:"agent_capabilities,omitempty"`
}

const (
	CollectorStatusComplete    = "complete"
	CollectorStatusPartial     = "partial"
	CollectorStatusUnavailable = "unavailable"
	CollectorStatusUnsupported = "unsupported"
	CollectorStatusSkipped     = "skipped"
)

type CollectorReport struct {
	Status                string       `json:"status"`
	Error                 string       `json:"error,omitempty"`
	StartedAt             time.Time    `json:"started_at,omitempty"`
	CollectedAt           time.Time    `json:"collected_at,omitempty"`
	Authoritative         bool         `json:"authoritative"`
	CoverageVersion       int          `json:"coverage_version,omitempty"`
	Truncated             bool         `json:"truncated,omitempty"`
	PortsCompleteFamilies *bool        `json:"ports_complete_families,omitempty"`
	SchemaVersion         int          `json:"schema_version,omitempty"`
	Observation           *Observation `json:"observation,omitempty"`
	Capabilities          []string     `json:"capabilities,omitempty"`
}

func isSlowCollector(name string) bool {
	switch name {
	case "packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets":
		return true
	default:
		return false
	}
}

// CollectorReportFor resolves collector completeness, treating legacy snapshots without reports as complete unless marked failed.
func (f SnapshotFacts) CollectorReportFor(name string) CollectorReport {
	if rep, ok := f.CollectorReports[name]; ok {
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		if status == "" {
			if rep.Authoritative {
				status = CollectorStatusComplete
			} else {
				status = CollectorStatusUnavailable
			}
		}
		if status == CollectorStatusComplete && rep.Observation.IsCarriedInventory() {
			status = CollectorStatusPartial
		}
		rep.Status = status
		rep.Authoritative = status == CollectorStatusComplete
		return rep
	}
	for _, st := range f.Collectors {
		if st.Name == name {
			if !st.OK {
				return CollectorReport{
					Status:        CollectorStatusUnavailable,
					Error:         st.Error,
					Authoritative: false,
				}
			}
			return CollectorReport{
				Status:        CollectorStatusComplete,
				Authoritative: true,
			}
		}
	}
	if f.SnapshotMode == SnapshotModeFast && isSlowCollector(name) {
		return CollectorReport{
			Status:        CollectorStatusSkipped,
			Authoritative: false,
		}
	}
	return CollectorReport{
		Status:        CollectorStatusComplete,
		Authoritative: true,
	}
}

func (f SnapshotFacts) CollectorAuthoritative(name string) bool {
	return f.CollectorReportFor(name).Authoritative
}

type CompliancePosture struct {
	FIPSEnabled           bool            `json:"fips_enabled"`
	CryptoPolicy          string          `json:"crypto_policy,omitempty"`
	WeakSSHCrypto         []string        `json:"weak_ssh_crypto,omitempty"`
	AuditdActive          bool            `json:"auditd_active"`
	AuditRuleCount        int             `json:"audit_rule_count"`
	AuditMaxLogAction     string          `json:"audit_max_log_action,omitempty"`
	AuditSpaceLeftAction  string          `json:"audit_space_left_action,omitempty"`
	MACFramework          string          `json:"mac_framework"`
	MACMode               string          `json:"mac_mode"`
	Sysctls               SysctlHardening `json:"sysctls"`
	ExtraUID0Accounts     []string        `json:"extra_uid0_accounts,omitempty"`
	EmptyPasswordAccounts int             `json:"empty_password_accounts"`
	PassMaxDays           int             `json:"pass_max_days,omitempty"`
	PassMinLen            int             `json:"pass_min_len,omitempty"`
	TimeSyncActive        bool            `json:"time_sync_active"`
	TimeSyncService       string          `json:"time_sync_service,omitempty"`
	AutoUpdatesEnabled    bool            `json:"auto_updates_enabled"`
	AutoUpdatesService    string          `json:"auto_updates_service,omitempty"`
	SSHKexAlgorithms      []string        `json:"ssh_kex_algorithms,omitempty"`
	SSHPQCKex             bool            `json:"ssh_pqc_kex,omitempty"`
	FapolicydMode         string          `json:"fapolicyd_mode,omitempty"`
	FapolicydIntegrity    string          `json:"fapolicyd_integrity,omitempty"`
	PasswdObserved        bool            `json:"passwd_observed,omitempty"`
	ShadowObserved        bool            `json:"shadow_observed,omitempty"`
	LoginDefsObserved     bool            `json:"login_defs_observed,omitempty"`
	AuditdConfObserved    bool            `json:"auditd_conf_observed,omitempty"`
	AuditRulesObserved    bool            `json:"audit_rules_observed,omitempty"`
	SSHCryptoObserved     bool            `json:"ssh_crypto_observed,omitempty"`
}

type SysctlHardening struct {
	ASLR            *int `json:"aslr,omitempty"`
	IPForward       *int `json:"ip_forward,omitempty"`
	RPFilter        *int `json:"rp_filter,omitempty"`
	AcceptRedirects *int `json:"accept_redirects,omitempty"`
	TCPSyncookies   *int `json:"tcp_syncookies,omitempty"`
	SUIDDumpable    *int `json:"suid_dumpable,omitempty"`
	DmesgRestrict   *int `json:"dmesg_restrict,omitempty"`
}

type ProcessInfo struct {
	PID               int          `json:"pid"`
	PPID              int          `json:"ppid"`
	User              string       `json:"user"`
	Comm              string       `json:"comm"`
	Args              string       `json:"args"`
	StartTimeTicks    uint64       `json:"start_time_ticks,omitempty"`
	Exe               string       `json:"exe,omitempty"`
	ExeDeleted        bool         `json:"exe_deleted,omitempty"`
	ExeMemfd          bool         `json:"exe_memfd,omitempty"`
	InContainerNS     bool         `json:"in_container_ns,omitempty"`
	NamespaceObserved bool         `json:"namespace_observed,omitempty"`
	ExeObservation    *Observation `json:"exe_observation,omitempty"`
}

type ServiceInfo struct {
	Unit        string `json:"unit"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state,omitempty"`
	Description string `json:"description,omitempty"`
	PID         int    `json:"pid,omitempty"`
	Process     string `json:"process,omitempty"`
	User        string `json:"user,omitempty"`
}

type StaleLibraryProcess struct {
	PID            int      `json:"pid"`
	Comm           string   `json:"comm"`
	User           string   `json:"user,omitempty"`
	Service        string   `json:"service,omitempty"`
	ListeningPorts []int    `json:"listening_ports,omitempty"`
	DeletedLibs    []string `json:"deleted_libs"`
}

type ContainerPackageInfo struct {
	ContainerID   string `json:"container_id"`
	ContainerName string `json:"container_name"`
	Image         string `json:"image"`
	ImageDigest   string `json:"image_digest,omitempty"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	Ecosystem     string `json:"ecosystem"`
	Manager       string `json:"manager"`
	Origin        string `json:"origin,omitempty"`
}

type CollectorStatus struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

type HostMetadata struct {
	Hostname          string               `json:"hostname"`
	OS                string               `json:"os"`
	Distro            string               `json:"distro"`
	DistroVersion     string               `json:"distro_version"`
	Kernel            string               `json:"kernel"`
	Arch              string               `json:"arch"`
	UptimeSeconds     int64                `json:"uptime_seconds"`
	IPs               []string             `json:"ips"`
	AgentVersion      string               `json:"agent_version"`
	KernelVersion     string               `json:"kernel_version,omitempty"`
	KernelBuild       string               `json:"kernel_build,omitempty"`
	KernelLivepatch   *KernelLivepatchInfo `json:"kernel_livepatch,omitempty"`
	KernelObservation *Observation         `json:"kernel_observation,omitempty"`
}

type ListeningSocket struct {
	Protocol      string `json:"protocol"`
	BindAddress   string `json:"bind_address"`
	Port          int    `json:"port"`
	PID           int    `json:"pid,omitempty"`
	Process       string `json:"process,omitempty"`
	User          string `json:"user,omitempty"`
	Public        bool   `json:"public"`
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
}

type FirewallPosture struct {
	Backend         string         `json:"backend"`
	Active          bool           `json:"active"`
	DefaultInbound  string         `json:"default_inbound"`
	DefaultOutbound string         `json:"default_outbound,omitempty"`
	Rules           []FirewallRule `json:"rules"`
}

type FirewallRule struct {
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	Port      string `json:"port"`
	From      string `json:"from"`
	Family    string `json:"family,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

type SSHConfig struct {
	Present                bool     `json:"present"`
	Port                   int      `json:"port"`
	PermitRootLogin        string   `json:"permit_root_login"`
	PasswordAuthentication string   `json:"password_authentication"`
	PubkeyAuthentication   string   `json:"pubkey_authentication"`
	PermitEmptyPasswords   string   `json:"permit_empty_passwords"`
	MaxAuthTries           int      `json:"max_auth_tries"`
	X11Forwarding          string   `json:"x11_forwarding"`
	AllowUsers             []string `json:"allow_users,omitempty"`
	ConfigFiles            []string `json:"config_files,omitempty"`
	EffectiveObserved      bool     `json:"effective_observed,omitempty"`
	HasMatchBlocks         bool     `json:"has_match_blocks,omitempty"`
	UnreadableIncludes     []string `json:"unreadable_includes,omitempty"`
	ExplicitDirectives     []string `json:"explicit_directives,omitempty"`
}

type DockerPosture struct {
	Available          bool              `json:"available"`
	Containers         []DockerContainer `json:"containers"`
	UnsupportedRuntime string            `json:"unsupported_runtime,omitempty"`
}

type DockerContainer struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Image              string              `json:"image"`
	ImageID            string              `json:"image_id,omitempty"`
	ImageDigest        string              `json:"image_digest,omitempty"`
	ReadOnlyRootfs     bool                `json:"read_only_rootfs,omitempty"`
	State              string              `json:"state"`
	User               string              `json:"user"`
	RunningAsRoot      bool                `json:"running_as_root"`
	Privileged         bool                `json:"privileged"`
	DockerSock         bool                `json:"docker_sock"`
	HostNetwork        bool                `json:"host_network"`
	HostPID            bool                `json:"host_pid"`
	HostIPC            bool                `json:"host_ipc"`
	Mounts             []string            `json:"mounts,omitempty"`
	Ports              []DockerPortBinding `json:"ports,omitempty"`
	FullID             string              `json:"full_id,omitempty"`
	Runtime            string              `json:"runtime,omitempty"`
	PreloadObservation *Observation        `json:"preload_observation,omitempty"`
	PreloadSHA256      string              `json:"preload_sha256,omitempty"`
	PreloadTruncated   bool                `json:"preload_truncated,omitempty"`
}

type DockerPortBinding struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type PackageInfo struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	Arch             string `json:"arch,omitempty"`
	Ecosystem        string `json:"ecosystem"`
	Manager          string `json:"manager"`
	Source           string `json:"source,omitempty"`
	Origin           string `json:"origin,omitempty"`
	RPMDistroRefined bool   `json:"rpm_distro_refined,omitempty"`
}

type TLSCertInfo struct {
	Source             string    `json:"source"`
	Target             string    `json:"target"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SANs               []string  `json:"sans,omitempty"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	SelfSigned         bool      `json:"self_signed"`
	Expired            bool      `json:"expired"`
	Error              string    `json:"error,omitempty"`
	TLSVersion         string    `json:"tls_version,omitempty"`
	CipherSuite        string    `json:"cipher_suite,omitempty"`
	KeyExchange        string    `json:"key_exchange,omitempty"`
	PQCKeyExchange     bool      `json:"pqc_key_exchange,omitempty"`
	PublicKeyAlgo      string    `json:"public_key_algo,omitempty"`
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	SignatureAlgo      string    `json:"signature_algo,omitempty"`
	TrustVerified      *bool     `json:"trust_verified,omitempty"`
	TrustError         string    `json:"trust_error,omitempty"`
	VerifiedServerName string    `json:"verified_server_name,omitempty"`
}

type Finding struct {
	ID             string                `json:"id"`
	WorkspaceID    string                `json:"workspace_id"`
	HostID         string                `json:"host_id"`
	Hostname       string                `json:"hostname,omitempty"`
	SnapshotID     string                `json:"snapshot_id"`
	Fingerprint    string                `json:"fingerprint"`
	RuleID         string                `json:"rule_id"`
	Category       FindingCategory       `json:"category"`
	Severity       Severity              `json:"severity"`
	Status         FindingStatus         `json:"status"`
	Title          string                `json:"title"`
	Description    string                `json:"description"`
	Evidence       map[string]any        `json:"evidence,omitempty"`
	Remediation    string                `json:"remediation"`
	RemediationCmd string                `json:"remediation_cmd,omitempty"`
	ToxicFactors   []string              `json:"toxic_factors,omitempty"`
	CVEIDs         []string              `json:"cve_ids,omitempty"`
	Controls       []string              `json:"controls,omitempty"`
	SLADays        int                   `json:"sla_days,omitempty"`
	SLADueAt       *time.Time            `json:"sla_due_at,omitempty"`
	SLAStatus      string                `json:"sla_status,omitempty"`
	KEV            bool                  `json:"kev,omitempty"`
	Port           int                   `json:"port,omitempty"`
	Service        string                `json:"service,omitempty"`
	FirstSeenAt    time.Time             `json:"first_seen_at"`
	LastSeenAt     time.Time             `json:"last_seen_at"`
	ResolvedAt     *time.Time            `json:"resolved_at,omitempty"`
	Suppression    *Suppression          `json:"suppression,omitempty"`
	Reachability   *ReachabilityDecision `json:"reachability,omitempty"`
}

type Suppression struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	HostID      string     `json:"host_id,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Reason      string     `json:"reason"`
	CreatedBy   string     `json:"created_by"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type AttackSurfaceEntry struct {
	HostID         string     `json:"host_id"`
	Hostname       string     `json:"hostname"`
	HostStatus     HostStatus `json:"host_status"`
	Protocol       string     `json:"protocol"`
	BindAddress    string     `json:"bind_address"`
	Port           int        `json:"port"`
	Process        string     `json:"process"`
	PID            int        `json:"pid,omitempty"`
	ContainerName  string     `json:"container_name,omitempty"`
	ContainerImage string     `json:"container_image,omitempty"`
	Public         bool       `json:"public"`
	FirewallStatus string     `json:"firewall_status"`
	ExposureRisk   Severity   `json:"exposure_risk"`
	Toxic          bool       `json:"toxic"`
	FindingIDs     []string   `json:"finding_ids"`
	FindingCount   int        `json:"finding_count"`
	Summary        string     `json:"summary"`
}

type DriftEvent struct {
	ID             string         `json:"id"`
	WorkspaceID    string         `json:"workspace_id"`
	HostID         string         `json:"host_id"`
	Hostname       string         `json:"hostname,omitempty"`
	PrevSnapshotID string         `json:"prev_snapshot_id,omitempty"`
	CurrSnapshotID string         `json:"curr_snapshot_id,omitempty"`
	Kind           string         `json:"kind"`
	Severity       Severity       `json:"severity"`
	Title          string         `json:"title"`
	Detail         string         `json:"detail"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

type AlertChannelType string

const (
	AlertChannelDiscord   AlertChannelType = "discord"
	AlertChannelSlack     AlertChannelType = "slack"
	AlertChannelTelegram  AlertChannelType = "telegram"
	AlertChannelEmail     AlertChannelType = "email"
	AlertChannelPagerDuty AlertChannelType = "pagerduty"
	AlertChannelWebhook   AlertChannelType = "webhook"
)

type AlertChannel struct {
	RouteOptions    `yaml:",inline"`
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	Name            string            `json:"name"`
	Type            AlertChannelType  `json:"type"`
	Enabled         bool              `json:"enabled"`
	MinSeverity     Severity          `json:"min_severity"`
	CooldownMinutes *int              `json:"cooldown_minutes,omitempty" yaml:"cooldown_minutes,omitempty"`
	Config          map[string]string `json:"config"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

type AlertEvent struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	ChannelID   string    `json:"channel_id"`
	ChannelName string    `json:"channel_name,omitempty"`
	HostID      string    `json:"host_id,omitempty"`
	Hostname    string    `json:"hostname,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	Severity    Severity  `json:"severity"`
	Title       string    `json:"title"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`
	SentAt      time.Time `json:"sent_at"`
}

type APIKey struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	UserID      string     `json:"user_id,omitempty"`
	Name        string     `json:"name"`
	KeyHash     string     `json:"-"`
	KeyPrefix   string     `json:"key_prefix"`
	Scopes      []string   `json:"scopes"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Policy struct {
	PolicyOptions        `yaml:",inline"`
	WorkspaceID          string    `json:"workspace_id"`
	MinAlertSeverity     Severity  `json:"min_alert_severity"`
	DefaultAlertSeverity Severity  `json:"default_alert_severity"`
	AlertCooldownMinutes int       `json:"alert_cooldown_minutes"`
	CertWarnDays         int       `json:"cert_warn_days"`
	CertHighDays         int       `json:"cert_high_days"`
	HeartbeatOfflineMins int       `json:"heartbeat_offline_mins"`
	EnableOSV            bool      `json:"enable_osv"`
	FedRAMPMode          bool      `json:"fedramp_mode"`
	ComplianceBaseline   string    `json:"compliance_baseline"`
	FapolicydPolicy      string    `json:"fapolicyd_policy,omitempty"`
	RuntimeAllowlist     []string  `json:"runtime_allowlist"`
	DefaultTriagePrompt  string    `json:"default_triage_prompt"`
	CanaryPaths          []string  `json:"canary_paths"`
	UpdatedAt            time.Time `json:"updated_at"`
}

func (p Policy) EffectiveDefaultAlertSeverity() Severity {
	if ValidAlertSeverity(p.DefaultAlertSeverity) {
		return p.DefaultAlertSeverity
	}
	return SeverityHigh
}

func DefaultPolicy(workspaceID string) Policy {
	return Policy{
		WorkspaceID:          workspaceID,
		MinAlertSeverity:     SeverityHigh,
		DefaultAlertSeverity: SeverityHigh,
		AlertCooldownMinutes: 60,
		CertWarnDays:         14,
		CertHighDays:         7,
		HeartbeatOfflineMins: 5,
		EnableOSV:            true,
		FedRAMPMode:          false,
		ComplianceBaseline:   BaselineStandard,
		FapolicydPolicy:      FapolicydPolicyAuto,
		RuntimeAllowlist:     []string{},
		CanaryPaths:          []string{},
		UpdatedAt:            time.Now().UTC(),
	}
}

type WorkspaceHint struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	HostCount int    `json:"host_count"`
}

type FleetOverview struct {
	PostureScore          int                 `json:"posture_score"`
	HostCount             int                 `json:"host_count"`
	OnlineHosts           int                 `json:"online_hosts"`
	OfflineHosts          int                 `json:"offline_hosts"`
	AwaitingFirstSnapshot int                 `json:"awaiting_first_snapshot"`
	AnalysisPending       int                 `json:"analysis_pending,omitempty"`
	FindingCounts         SeverityCounts      `json:"finding_counts"`
	ExposedPortCount      int                 `json:"exposed_port_count"`
	ToxicComboCount       int                 `json:"toxic_combo_count"`
	Hosts                 []Host              `json:"hosts"`
	TopToxicFindings      []Finding           `json:"top_toxic_findings"`
	RecentDrift           []DriftEvent        `json:"recent_drift"`
	EvidenceConfidence    *EvidenceConfidence `json:"evidence_confidence,omitempty"`
	OtherWorkspaces       []WorkspaceHint     `json:"other_workspaces,omitempty"`
}

type InventoryPackage struct {
	WorkspaceID   string    `json:"workspace_id"`
	HostID        string    `json:"host_id"`
	Hostname      string    `json:"hostname"`
	Source        string    `json:"source"`
	ContainerName string    `json:"container_name,omitempty"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	Arch          string    `json:"arch,omitempty"`
	Ecosystem     string    `json:"ecosystem"`
	Manager       string    `json:"manager"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type InventoryContainer struct {
	WorkspaceID   string              `json:"workspace_id"`
	HostID        string              `json:"host_id"`
	Hostname      string              `json:"hostname"`
	ContainerID   string              `json:"container_id"`
	Name          string              `json:"name"`
	Image         string              `json:"image"`
	State         string              `json:"state"`
	RunningAsRoot bool                `json:"running_as_root"`
	Privileged    bool                `json:"privileged"`
	DockerSock    bool                `json:"docker_sock"`
	HostNetwork   bool                `json:"host_network"`
	Ports         []DockerPortBinding `json:"ports"`
	Public        bool                `json:"public"`
	UpdatedAt     time.Time           `json:"updated_at"`
}

type InventoryService struct {
	WorkspaceID string    `json:"workspace_id"`
	HostID      string    `json:"host_id"`
	Hostname    string    `json:"hostname"`
	UnitName    string    `json:"unit_name"`
	ProcessName string    `json:"process_name"`
	UserName    string    `json:"user_name"`
	Active      bool      `json:"active"`
	Public      bool      `json:"public"`
	Ports       []int     `json:"ports"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type PosturePoint struct {
	ID            string    `json:"id"`
	WorkspaceID   string    `json:"workspace_id"`
	RecordedAt    time.Time `json:"recorded_at"`
	PostureScore  int       `json:"posture_score"`
	CriticalCount int       `json:"critical_count"`
	HighCount     int       `json:"high_count"`
	MediumCount   int       `json:"medium_count"`
	LowCount      int       `json:"low_count"`
	HostsOnline   int       `json:"hosts_online"`
	HostsTotal    int       `json:"hosts_total"`
	ToxicCount    int       `json:"toxic_count"`
}

type TriageVerdict string

const (
	VerdictExploitableNow   TriageVerdict = "exploitable_now"
	VerdictInternalOnly     TriageVerdict = "internal_only"
	VerdictPresentMitigated TriageVerdict = "present_mitigated"
	VerdictUnknown          TriageVerdict = "unknown"
	VerdictNotAffected      TriageVerdict = "not_affected"
)

type TriageRequest struct {
	CVEID     string `json:"cve_id,omitempty"`
	Package   string `json:"package,omitempty"`
	VersionLT string `json:"version_lt,omitempty"`
	Image     string `json:"image,omitempty"`
	Service   string `json:"service,omitempty"`
	Port      int    `json:"port,omitempty"`
}

type AdvisoryAffectedPackage struct {
	Name         string   `json:"name"`
	Ecosystem    string   `json:"ecosystem,omitempty"`
	RangeType    string   `json:"range_type,omitempty"`
	Introduced   string   `json:"introduced,omitempty"`
	Fixed        string   `json:"fixed,omitempty"`
	LastAffected string   `json:"last_affected,omitempty"`
	Limit        string   `json:"limit,omitempty"`
	Versions     []string `json:"versions,omitempty"`
}

type TriageAdvisory struct {
	ID               string                    `json:"id"`
	Aliases          []string                  `json:"aliases,omitempty"`
	Summary          string                    `json:"summary"`
	Severity         Severity                  `json:"severity"`
	CVSSScore        float64                   `json:"cvss_score,omitempty"`
	CVSSVector       string                    `json:"cvss_vector,omitempty"`
	AttackVector     string                    `json:"attack_vector,omitempty"`
	KEV              bool                      `json:"kev"`
	KEVDateAdded     string                    `json:"kev_date_added,omitempty"`
	EPSSScore        float64                   `json:"epss_score,omitempty"`
	EPSSPercentile   float64                   `json:"epss_percentile,omitempty"`
	FixedVersions    []string                  `json:"fixed_versions,omitempty"`
	AffectedPackages []AdvisoryAffectedPackage `json:"affected_packages,omitempty"`
	Source           string                    `json:"source,omitempty"`
	AuthGated        bool                      `json:"auth_gated,omitempty"`
}

type TriageMatchedAsset struct {
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	FixedVersion  string `json:"fixed_version,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	Image         string `json:"image,omitempty"`
	Port          int    `json:"port,omitempty"`
	BindAddress   string `json:"bind_address,omitempty"`
	Firewall      string `json:"firewall,omitempty"`
}

type TriageHostResult struct {
	HostID          string                `json:"host_id"`
	Hostname        string                `json:"hostname"`
	HostStatus      HostStatus            `json:"host_status"`
	Distro          string                `json:"distro,omitempty"`
	Verdict         TriageVerdict         `json:"verdict"`
	Reasons         []string              `json:"reasons"`
	MatchedAssets   []TriageMatchedAsset  `json:"matched_assets"`
	Amplifiers      []string              `json:"amplifiers,omitempty"`
	Remediation     string                `json:"remediation,omitempty"`
	Reachability    *ReachabilityDecision `json:"reachability,omitempty"`
	PriorityScore   int                   `json:"priority_score,omitempty"`
	PriorityVersion string                `json:"priority_version,omitempty"`
}

type TriageSummary struct {
	TotalHosts       int `json:"total_hosts"`
	ExploitableNow   int `json:"exploitable_now"`
	InternalOnly     int `json:"internal_only"`
	PresentMitigated int `json:"present_mitigated"`
	Unknown          int `json:"unknown,omitempty"`
	NotAffected      int `json:"not_affected"`
}

type TriageResponse struct {
	Mode        string             `json:"mode"`
	Query       TriageRequest      `json:"query"`
	Advisory    *TriageAdvisory    `json:"advisory,omitempty"`
	Summary     TriageSummary      `json:"summary"`
	Hosts       []TriageHostResult `json:"hosts"`
	EvaluatedAt time.Time          `json:"evaluated_at"`
	Warnings    []string           `json:"warnings,omitempty"`
}

const (
	ControlOutcomePass          = "pass"
	ControlOutcomeFail          = "fail"
	ControlOutcomeUnknown       = "unknown"
	ControlOutcomeNotApplicable = "not_applicable"

	AssessmentStatusAssessed             = "assessed"
	AssessmentStatusPartialEvidence      = "partial_evidence"
	AssessmentStatusInsufficientEvidence = "insufficient_evidence"
)

type ComplianceControlAssessment struct {
	ControlID    string `json:"control_id"`
	Family       string `json:"family"`
	Status       string `json:"status"`
	OpenFindings int    `json:"open_findings"`
}

type ComplianceControlFamilySummary struct {
	Family                string   `json:"family"`
	Name                  string   `json:"name"`
	OpenFindings          int      `json:"open_findings"`
	Critical              int      `json:"critical"`
	High                  int      `json:"high"`
	Medium                int      `json:"medium"`
	Low                   int      `json:"low"`
	Info                  int      `json:"info"`
	Status                string   `json:"status"`
	PassedControls        int      `json:"passed_controls"`
	FailedControls        int      `json:"failed_controls"`
	UnknownControls       int      `json:"unknown_controls"`
	NotApplicableControls int      `json:"not_applicable_controls"`
	Controls              []string `json:"controls"`
}

type ComplianceSLABreakdown struct {
	TotalOpen int `json:"total_open"`
	Overdue   int `json:"overdue"`
	DueSoon   int `json:"due_soon"`
	OnTrack   int `json:"on_track"`
	KEVOpen   int `json:"kev_open"`
}

type ComplianceSLAItem struct {
	POAMID        string          `json:"poam_id"`
	FindingID     string          `json:"finding_id"`
	HostID        string          `json:"host_id"`
	Hostname      string          `json:"hostname"`
	RuleID        string          `json:"rule_id"`
	Category      FindingCategory `json:"category"`
	Severity      Severity        `json:"severity"`
	Status        FindingStatus   `json:"status"`
	Title         string          `json:"title"`
	Controls      []string        `json:"controls"`
	KEV           bool            `json:"kev"`
	FirstSeenAt   time.Time       `json:"first_seen_at"`
	SLADays       int             `json:"sla_days"`
	SLADueAt      time.Time       `json:"sla_due_at"`
	DaysRemaining int             `json:"days_remaining"`
	SLAStatus     string          `json:"sla_status"`
	Remediation   string          `json:"remediation"`
	DeviationNote string          `json:"deviation_note,omitempty"`
}

type ComplianceHostMatrixRow struct {
	HostID             string     `json:"host_id"`
	Hostname           string     `json:"hostname"`
	HostStatus         HostStatus `json:"host_status"`
	Distro             string     `json:"distro,omitempty"`
	Collected          bool       `json:"collected"`
	FIPSEnabled        bool       `json:"fips_enabled"`
	CryptoPolicy       string     `json:"crypto_policy,omitempty"`
	AuditdActive       bool       `json:"auditd_active"`
	AuditRuleCount     int        `json:"audit_rule_count"`
	MACFramework       string     `json:"mac_framework"`
	MACMode            string     `json:"mac_mode"`
	ASLR               *int       `json:"aslr,omitempty"`
	TimeSyncActive     bool       `json:"time_sync_active"`
	TimeSyncService    string     `json:"time_sync_service,omitempty"`
	AutoUpdatesEnabled bool       `json:"auto_updates_enabled"`
	FapolicydMode      string     `json:"fapolicyd_mode,omitempty"`
	FapolicydIntegrity string     `json:"fapolicyd_integrity,omitempty"`
	OpenFindings       int        `json:"open_findings"`
	OverdueFindings    int        `json:"overdue_findings"`
	PassCount          int        `json:"pass_count"`
	TotalChecks        int        `json:"total_checks"`
}

type ComplianceSummary struct {
	Baseline              string                           `json:"baseline"`
	FedRAMPMode           bool                             `json:"fedramp_mode"`
	AssessmentStatus      string                           `json:"assessment_status"`
	ReadinessScore        int                              `json:"readiness_score"`
	ControlPassRate       int                              `json:"control_pass_rate"`
	ObservedHosts         int                              `json:"observed_hosts"`
	TotalHosts            int                              `json:"total_hosts"`
	CoveragePercent       float64                          `json:"coverage_percent"`
	PassedControls        int                              `json:"passed_controls"`
	FailedControls        int                              `json:"failed_controls"`
	UnknownControls       int                              `json:"unknown_controls"`
	NotApplicableControls int                              `json:"not_applicable_controls"`
	FleetFIPSReady        int                              `json:"fleet_fips_ready"`
	FleetAuditdReady      int                              `json:"fleet_auditd_ready"`
	ControlFamilies       []ComplianceControlFamilySummary `json:"control_families"`
	ControlAssessments    []ComplianceControlAssessment    `json:"control_assessments,omitempty"`
	SLA                   ComplianceSLABreakdown           `json:"sla"`
	SLAItems              []ComplianceSLAItem              `json:"sla_items"`
	HostMatrix            []ComplianceHostMatrixRow        `json:"host_matrix"`
	GeneratedAt           time.Time                        `json:"generated_at"`
}

type FIMEntry struct {
	Path          string       `json:"path"`
	SHA256        string       `json:"sha256,omitempty"`
	Size          int64        `json:"size"`
	Mode          string       `json:"mode,omitempty"`
	UID           int          `json:"uid"`
	GID           int          `json:"gid"`
	ModTime       time.Time    `json:"mod_time,omitempty"`
	Exists        bool         `json:"exists"`
	MissingReason string       `json:"missing_reason,omitempty"`
	Observation   *Observation `json:"observation,omitempty"`
}

type SecurityLogEvent struct {
	ID          string            `json:"id"`
	WorkspaceID string            `json:"workspace_id"`
	HostID      string            `json:"host_id"`
	Hostname    string            `json:"hostname"`
	Timestamp   time.Time         `json:"timestamp"`
	Source      string            `json:"source"`
	Category    string            `json:"category"`
	Severity    Severity          `json:"severity"`
	Actor       string            `json:"actor,omitempty"`
	SrcIP       string            `json:"src_ip,omitempty"`
	Process     string            `json:"process,omitempty"`
	Message     string            `json:"message"`
	Fields      map[string]string `json:"fields,omitempty"`
}

type LogQuery struct {
	HostID        string    `json:"host_id,omitempty"`
	Source        string    `json:"source,omitempty"`
	ExcludeSource string    `json:"exclude_source,omitempty"`
	Category      string    `json:"category,omitempty"`
	Severity      Severity  `json:"severity,omitempty"`
	Actor         string    `json:"actor,omitempty"`
	Query         string    `json:"q,omitempty"`
	Since         time.Time `json:"since,omitempty"`
	Until         time.Time `json:"until,omitempty"`
	Limit         int       `json:"limit,omitempty"`
	Cursor        string    `json:"cursor,omitempty"`
}

type LogStoreStats struct {
	Driver          string     `json:"driver"`
	TotalEvents     int64      `json:"total_events"`
	PartitionCount  int        `json:"partition_count"`
	DiskBytes       int64      `json:"disk_bytes"`
	OldestTimestamp *time.Time `json:"oldest_timestamp,omitempty"`
	NewestTimestamp *time.Time `json:"newest_timestamp,omitempty"`
	PendingUploads  int        `json:"pending_uploads,omitempty"`
	FailedUploads   int        `json:"failed_uploads,omitempty"`
}

type LogQueryResult struct {
	Events        []SecurityLogEvent `json:"events"`
	Total         int                `json:"total"`
	ReturnedCount int                `json:"returned_count"`
	MatchedCount  int                `json:"matched_count"`
	ScannedCount  int                `json:"scanned_count"`
	Truncated     bool               `json:"truncated"`
	Partial       bool               `json:"partial"`
	NextCursor    string             `json:"next_cursor,omitempty"`
	Warnings      []string           `json:"warnings,omitempty"`
	Stats         LogStoreStats      `json:"stats"`
}

type FIMFileStatus struct {
	HostID        string     `json:"host_id"`
	Hostname      string     `json:"hostname"`
	Path          string     `json:"path"`
	SHA256        string     `json:"sha256,omitempty"`
	Size          int64      `json:"size"`
	Mode          string     `json:"mode,omitempty"`
	UID           int        `json:"uid"`
	GID           int        `json:"gid"`
	ModTime       *time.Time `json:"mod_time,omitempty"`
	Exists        bool       `json:"exists"`
	MissingReason string     `json:"missing_reason,omitempty"`
	Status        string     `json:"status"`
	LastChange    string     `json:"last_change,omitempty"`
}

type FIMHostSummary struct {
	HostID         string     `json:"host_id"`
	Hostname       string     `json:"hostname"`
	HostStatus     HostStatus `json:"host_status"`
	MonitoredFiles int        `json:"monitored_files"`
	VerifiedFiles  int        `json:"verified_files"`
	ChangedFiles   int        `json:"changed_files"`
	AlertFiles     int        `json:"alert_files"`
	MissingFiles   int        `json:"missing_files"`
	LastCheckedAt  *time.Time `json:"last_checked_at,omitempty"`
}

type FIMSummary struct {
	TotalHosts     int `json:"total_hosts"`
	MonitoredFiles int `json:"monitored_files"`
	VerifiedFiles  int `json:"verified_files"`
	ChangedFiles   int `json:"changed_files"`
	AlertFiles     int `json:"alert_files"`
	RecentChanges  int `json:"recent_changes"`
}

type FIMStatusResponse struct {
	Summary       FIMSummary       `json:"summary"`
	Hosts         []FIMHostSummary `json:"hosts"`
	Entries       []FIMFileStatus  `json:"entries"`
	RecentChanges []DriftEvent     `json:"recent_changes"`
}

const (
	RuntimeModeCoreEBPF      = "core_ebpf"
	RuntimeModeDisabled      = "disabled"
	RuntimeModeUnavailable   = "unavailable"
	RuntimeModeUnsupportedOS = "unsupported_os"
)

const (
	RuntimeKindExec       = "exec"
	RuntimeKindNetConnect = "net_connect"
	RuntimeKindFileOpen   = "file_open"
	RuntimeKindPrivEsc    = "priv_esc"
	RuntimeKindNetBind    = "net_bind"
)

type RuntimeSensorStatus struct {
	Enabled         bool      `json:"enabled"`
	Active          bool      `json:"active"`
	Mode            string    `json:"mode"`
	KernelVersion   string    `json:"kernel_version,omitempty"`
	BTFAvailable    bool      `json:"btf_available"`
	ProbesAttached  []string  `json:"probes_attached,omitempty"`
	EventsCaptured  int64     `json:"events_captured"`
	EventsDropped   int64     `json:"events_dropped"`
	DeliveryDropped int64     `json:"delivery_dropped,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

type RuntimeEvent struct {
	ID             string    `json:"id"`
	WorkspaceID    string    `json:"workspace_id"`
	HostID         string    `json:"host_id"`
	Hostname       string    `json:"hostname"`
	Timestamp      time.Time `json:"timestamp"`
	Kind           string    `json:"kind"`
	Severity       Severity  `json:"severity"`
	RuleID         string    `json:"rule_id,omitempty"`
	RuleTitle      string    `json:"rule_title,omitempty"`
	MITRETechnique string    `json:"mitre_technique,omitempty"`
	PID            uint32    `json:"pid"`
	PPID           uint32    `json:"ppid"`
	UID            uint32    `json:"uid"`
	Comm           string    `json:"comm"`
	Exe            string    `json:"exe,omitempty"`
	ExeDeleted     bool      `json:"exe_deleted,omitempty"`
	Args           string    `json:"args,omitempty"`
	ContainerID    string    `json:"container_id,omitempty"`
	PodName        string    `json:"pod_name,omitempty"`
	PodNamespace   string    `json:"pod_namespace,omitempty"`
	ContainerName  string    `json:"container_name,omitempty"`
	ImageDigest    string    `json:"image_digest,omitempty"`
	DestIP         string    `json:"dest_ip,omitempty"`
	DestPort       uint16    `json:"dest_port,omitempty"`
	FilePath       string    `json:"file_path,omitempty"`
	OpenFlags      uint32    `json:"open_flags,omitempty"`
	SensorMode     string    `json:"sensor_mode,omitempty"`
}

type RuntimeHostSensorSummary struct {
	HostID         string              `json:"host_id"`
	Hostname       string              `json:"hostname"`
	HostStatus     HostStatus          `json:"host_status"`
	OS             string              `json:"os"`
	Kernel         string              `json:"kernel"`
	Sensor         RuntimeSensorStatus `json:"sensor"`
	OpenDetections int                 `json:"open_detections"`
}

type RuntimeMITRECount struct {
	Technique string   `json:"technique"`
	RuleID    string   `json:"rule_id"`
	RuleTitle string   `json:"rule_title"`
	Count     int      `json:"count"`
	Severity  Severity `json:"severity"`
}

type RuntimeSummaryResponse struct {
	TotalHosts       int                        `json:"total_hosts"`
	ActiveSensors    int                        `json:"active_sensors"`
	LogDriver        string                     `json:"log_driver"`
	TotalEvents      int                        `json:"total_events"`
	SeverityCounts   SeverityCounts             `json:"severity_counts"`
	MITREBreakdown   []RuntimeMITRECount        `json:"mitre_breakdown"`
	Hosts            []RuntimeHostSensorSummary `json:"hosts"`
	RecentDetections []RuntimeEvent             `json:"recent_detections"`
	Truncated        bool                       `json:"truncated,omitempty"`
	Partial          bool                       `json:"partial,omitempty"`
	Warnings         []string                   `json:"warnings,omitempty"`
}

type RuntimeEventsResponse struct {
	Events        []RuntimeEvent `json:"events"`
	Total         int            `json:"total"`
	ReturnedCount int            `json:"returned_count"`
	MatchedCount  int            `json:"matched_count"`
	ScannedCount  int            `json:"scanned_count"`
	Truncated     bool           `json:"truncated"`
	Partial       bool           `json:"partial"`
	NextCursor    string         `json:"next_cursor,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
	Stats         LogStoreStats  `json:"stats"`
}

type PairingStatus string

const (
	PairingStatusPending  PairingStatus = "pending"
	PairingStatusApproved PairingStatus = "approved"
	PairingStatusRejected PairingStatus = "rejected"
	PairingStatusConsumed PairingStatus = "consumed"
)

type HostPairing struct {
	ID            string            `json:"id"`
	PairingCode   string            `json:"pairing_code"`
	SecretHash    string            `json:"-"`
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Distro        string            `json:"distro"`
	DistroVersion string            `json:"distro_version,omitempty"`
	Kernel        string            `json:"kernel,omitempty"`
	Arch          string            `json:"arch"`
	IPs           []string          `json:"ips"`
	AgentVersion  string            `json:"agent_version"`
	Tags          map[string]string `json:"tags,omitempty"`
	Status        PairingStatus     `json:"status"`
	WorkspaceID   string            `json:"workspace_id,omitempty"`
	ApprovedBy    string            `json:"approved_by,omitempty"`
	HostID        string            `json:"host_id,omitempty"`
	ExpiresAt     time.Time         `json:"expires_at"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

type WakeupTargetType string

const (
	WakeupTargetOpenClaw     WakeupTargetType = "openclaw"
	WakeupTargetHermes       WakeupTargetType = "hermes"
	WakeupTargetAgentWebhook WakeupTargetType = "agent_webhook"
)

const (
	WakeupEventRuntimeDetection = "runtime_detection"
	WakeupEventAttackPath       = "attack_path"
	WakeupEventFIMChange        = "fim_change"
	WakeupEventKEVCVE           = "kev_cve"
	WakeupEventKEVPromoted      = "kev_promoted"
	WakeupEventEPSSSpike        = "epss_spike"
	WakeupEventFindingOpened    = "finding_opened"
)

const (
	WakeupRepeatCooldown = "cooldown"
	WakeupRepeatOnce     = "once"
)

type AgentWakeup struct {
	RouteOptions    `yaml:",inline"`
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	Name            string            `json:"name"`
	TargetType      WakeupTargetType  `json:"target_type"`
	Enabled         bool              `json:"enabled"`
	MinSeverity     Severity          `json:"min_severity"`
	Events          []string          `json:"events"`
	CooldownMinutes int               `json:"cooldown_minutes"`
	MaxPerHour      int               `json:"max_per_hour"`
	IncludeMCPToken bool              `json:"include_mcp_token"`
	RepeatMode      string            `json:"repeat_mode"`
	Config          map[string]string `json:"config"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`

	DelegatedByUserID string   `json:"-"`
	DelegatedByType   string   `json:"-"`
	DelegatedByKeyID  string   `json:"-"`
	DelegatedPerms    []string `json:"-"`
}

const (
	WakeupDelegatorSession     = "session"
	WakeupDelegatorAPIKey      = "api_key"
	WakeupDelegatorOAuth       = "oauth"
	WakeupDelegatorDeclarative = "declarative"
)

type AuthSession struct {
	ID             string     `json:"id"`
	UserID         string     `json:"user_id"`
	WorkspaceID    string     `json:"workspace_id,omitempty"`
	WorkspaceBound bool       `json:"workspace_bound,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

type WakeupEvent struct {
	ID           string    `json:"id"`
	WorkspaceID  string    `json:"workspace_id"`
	WakeupID     string    `json:"wakeup_id"`
	WakeupName   string    `json:"wakeup_name,omitempty"`
	HostID       string    `json:"host_id,omitempty"`
	Hostname     string    `json:"hostname,omitempty"`
	TriggerEvent string    `json:"trigger_event"`
	Fingerprint  string    `json:"fingerprint"`
	Severity     Severity  `json:"severity"`
	Title        string    `json:"title"`
	Status       string    `json:"status"`
	HTTPStatus   int       `json:"http_status,omitempty"`
	ResponseID   string    `json:"response_id,omitempty"`
	Error        string    `json:"error,omitempty"`
	SentAt       time.Time `json:"sent_at"`
}

type CryptoEndpointSummary struct {
	HostID         string `json:"host_id"`
	Hostname       string `json:"hostname"`
	Source         string `json:"source"`
	Target         string `json:"target"`
	Subject        string `json:"subject,omitempty"`
	TLSVersion     string `json:"tls_version,omitempty"`
	CipherSuite    string `json:"cipher_suite,omitempty"`
	KeyExchange    string `json:"key_exchange,omitempty"`
	PQCKeyExchange bool   `json:"pqc_key_exchange"`
	PublicKeyAlgo  string `json:"public_key_algo,omitempty"`
	PublicKeyBits  int    `json:"public_key_bits,omitempty"`
	SignatureAlgo  string `json:"signature_algo,omitempty"`
	LegacyTLS      bool   `json:"legacy_tls,omitempty"`
	WeakKey        bool   `json:"weak_key,omitempty"`
	DaysRemaining  int    `json:"days_remaining"`
	Expired        bool   `json:"expired,omitempty"`
}

type PQCMetric struct {
	Ready    int      `json:"ready"`
	Assessed int      `json:"assessed"`
	Unknown  int      `json:"unknown"`
	Pct      *float64 `json:"pct"`
}

type HostCryptoSummary struct {
	HostID           string     `json:"host_id"`
	Hostname         string     `json:"hostname"`
	HostStatus       HostStatus `json:"host_status"`
	FIPSEnabled      bool       `json:"fips_enabled"`
	CryptoPolicy     string     `json:"crypto_policy,omitempty"`
	TLSEndpoints     int        `json:"tls_endpoints"`
	TLSPQCEnabled    int        `json:"tls_pqc_enabled"`
	TLSLegacyCount   int        `json:"tls_legacy_count"`
	WeakCertCount    int        `json:"weak_cert_count"`
	SSHKexAlgorithms []string   `json:"ssh_kex_algorithms,omitempty"`
	SSHPQCKex        bool       `json:"ssh_pqc_kex"`
	KEXReady         *bool      `json:"kex_ready"`
	SignatureReady   *bool      `json:"signature_ready"`
	LibraryReady     *bool      `json:"library_ready"`
	KEXBasis         string     `json:"kex_basis,omitempty"`
	SignatureBasis   string     `json:"signature_basis,omitempty"`
	LibraryBasis     string     `json:"library_basis,omitempty"`
}

type CryptoPostureResponse struct {
	PQCReadinessPct   float64                 `json:"pqc_readiness_pct"`
	KEXReady          PQCMetric               `json:"kex_ready"`
	SignatureReady    PQCMetric               `json:"signature_ready"`
	LibraryReady      PQCMetric               `json:"library_ready"`
	TLSEndpointsTotal int                     `json:"tls_endpoints_total"`
	TLSPQCEnabled     int                     `json:"tls_pqc_enabled"`
	TLSLegacyCount    int                     `json:"tls_legacy_count"`
	WeakCertCount     int                     `json:"weak_cert_count"`
	SSHPQCHosts       int                     `json:"ssh_pqc_hosts"`
	SSHTotalHosts     int                     `json:"ssh_total_hosts"`
	TLSVersionCounts  map[string]int          `json:"tls_version_counts"`
	Hosts             []HostCryptoSummary     `json:"hosts"`
	Endpoints         []CryptoEndpointSummary `json:"endpoints"`
}

const (
	GraphNodeInternet      = "internet"
	GraphNodeHost          = "host"
	GraphNodePort          = "port"
	GraphNodeService       = "service"
	GraphNodePackage       = "package"
	GraphNodeCVE           = "cve"
	GraphNodeMisconfig     = "misconfig"
	GraphNodeRuntimeSignal = "runtime_signal"
	GraphNodeContainer     = "container"
	GraphNodeK8sPod        = "k8s_pod"
	GraphNodeK8sSA         = "k8s_sa"
	GraphNodeK8sRBAC       = "k8s_rbac"
	GraphNodeOCIImage      = "oci_image"
)

const (
	GraphEdgeExposes         = "exposes"
	GraphEdgeRuns            = "runs"
	GraphEdgeBinds           = "binds"
	GraphEdgeDependsOn       = "depends_on"
	GraphEdgeVulnerableTo    = "vulnerable_to"
	GraphEdgeWeakenedBy      = "weakened_by"
	GraphEdgeTriggeredBy     = "triggered_by"
	GraphEdgeProbedBy        = "probed_by"
	GraphEdgeUsesSA          = "uses_sa"
	GraphEdgeGrantsRBAC      = "grants_rbac"
	GraphEdgeRunsImage       = "runs_image"
	GraphEdgeContainsPackage = "contains_package"
)

const (
	AttackPathInternetCVE       = "internet_cve_chain"
	AttackPathInternetRuntime   = "internet_runtime_chain"
	AttackPathExposedMisconfig  = "exposed_misconfig_chain"
	AttackPathStaleLibrary      = "stale_library_chain"
	AttackPathActiveIntrusion   = "active_intrusion_chain"
	AttackPathK8sRBACEscalation = "k8s_rbac_escalation_chain"
	AttackPathK8sExposedImage   = "k8s_exposed_image_chain"
	AttackPathK8sRuntimePod     = "k8s_runtime_pod_chain"
)

type GraphNode struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Label    string         `json:"label"`
	Severity Severity       `json:"severity,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type GraphEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

type AttackPath struct {
	ID              string                `json:"id"`
	HostID          string                `json:"host_id"`
	Hostname        string                `json:"hostname"`
	HostTags        map[string]string     `json:"host_tags,omitempty"`
	Severity        Severity              `json:"severity"`
	Score           int                   `json:"score"`
	PriorityScore   int                   `json:"priority_score,omitempty"`
	PriorityVersion string                `json:"priority_version,omitempty"`
	Kind            string                `json:"kind"`
	Title           string                `json:"title"`
	Summary         string                `json:"summary"`
	BlastRadius     string                `json:"blast_radius"`
	Nodes           []GraphNode           `json:"nodes"`
	Edges           []GraphEdge           `json:"edges"`
	FindingIDs      []string              `json:"finding_ids"`
	Remediation     []string              `json:"remediation"`
	Reachability    *ReachabilityDecision `json:"reachability,omitempty"`
}

type HostRiskExplanation struct {
	HostID         string       `json:"host_id"`
	Hostname       string       `json:"hostname"`
	PostureScore   int          `json:"posture_score"`
	RiskLevel      Severity     `json:"risk_level"`
	Summary        string       `json:"summary"`
	AttackPaths    []AttackPath `json:"attack_paths"`
	Nodes          []GraphNode  `json:"nodes"`
	Edges          []GraphEdge  `json:"edges"`
	TopRemediation []string     `json:"top_remediation"`
}

type AttackPathsResponse struct {
	WorkspaceID   string       `json:"workspace_id"`
	GeneratedAt   time.Time    `json:"generated_at"`
	TotalHosts    int          `json:"total_hosts"`
	AffectedHosts int          `json:"affected_hosts"`
	TotalPaths    int          `json:"total_paths"`
	CriticalPaths int          `json:"critical_paths"`
	HighPaths     int          `json:"high_paths"`
	Paths         []AttackPath `json:"paths"`
}

type AdvisoryRefreshResult struct {
	WorkspaceID       string    `json:"workspace_id,omitempty"`
	RefreshedAt       time.Time `json:"refreshed_at"`
	WorkspacesScanned int       `json:"workspaces_scanned"`
	HostsEvaluated    int       `json:"hosts_evaluated"`
	PackagesQueried   int       `json:"packages_queried"`
	NewFindings       int       `json:"new_findings"`
	KEVPromotions     int       `json:"kev_promotions"`
	EPSSSpikes        int       `json:"epss_spikes"`
	AlertsDispatched  int       `json:"alerts_dispatched"`
	WakeupsDispatched int       `json:"wakeups_dispatched"`
	KEVModified       bool      `json:"kev_modified"`
	OfflineBundleUsed bool      `json:"offline_bundle_used,omitempty"`
	SkippedReason     string    `json:"skipped_reason,omitempty"`
}

const (
	AnalysisJobStatusPending   = "pending"
	AnalysisJobStatusRunning   = "running"
	AnalysisJobStatusCompleted = "completed"
	AnalysisJobStatusFailed    = "failed"
)

type AnalysisJob struct {
	ID           string     `json:"id"`
	WorkspaceID  string     `json:"workspace_id"`
	HostID       string     `json:"host_id"`
	SnapshotID   string     `json:"snapshot_id"`
	HostRevision int64      `json:"host_revision"`
	Status       string     `json:"status"`
	Attempts     int        `json:"attempts"`
	MaxAttempts  int        `json:"max_attempts"`
	LeaseUntil   *time.Time `json:"lease_until,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	BaseURL      string     `json:"base_url,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

const (
	DeliveryKindAlert  = "alert"
	DeliveryKindWakeup = "wakeup"
	DeliveryKindAudit  = "audit"

	DeliveryStatusPending    = "pending"
	DeliveryStatusLeased     = "leased"
	DeliveryStatusDelivered  = "delivered"
	DeliveryStatusDeadLetter = "dead_letter"
)

type DeliveryOutboxItem struct {
	ID            string     `json:"id"`
	WorkspaceID   string     `json:"workspace_id"`
	Kind          string     `json:"kind"`
	DedupeKey     string     `json:"dedupe_key,omitempty"`
	PayloadJSON   string     `json:"payload_json"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	MaxAttempts   int        `json:"max_attempts"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
	LeaseUntil    *time.Time `json:"lease_until,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
}

type DeliveryOutboxStats struct {
	Pending    int `json:"pending"`
	Leased     int `json:"leased"`
	Delivered  int `json:"delivered"`
	DeadLetter int `json:"dead_letter"`
}

const (
	EvidenceLevelHigh         = "high"
	EvidenceLevelDegraded     = "degraded"
	EvidenceLevelLow          = "low"
	EvidenceLevelInsufficient = "insufficient"

	AdvisoryStatusFresh    = "fresh"
	AdvisoryStatusStale    = "stale"
	AdvisoryStatusDegraded = "degraded"
	AdvisoryStatusDisabled = "disabled"
	AdvisoryStatusAirgap   = "airgap"
)

type AnalysisJobStats struct {
	Pending              int        `json:"pending"`
	Running              int        `json:"running"`
	Failed               int        `json:"failed"`
	OldestPendingAt      *time.Time `json:"oldest_pending_at,omitempty"`
	OldestPendingSeconds int64      `json:"oldest_pending_seconds,omitempty"`
}

type EvidenceConfidence struct {
	Level                  string     `json:"level"`
	ObservedHosts          int        `json:"observed_hosts"`
	TotalHosts             int        `json:"total_hosts"`
	AwaitingFirstSnapshot  int        `json:"awaiting_first_snapshot"`
	StaleHosts             int        `json:"stale_hosts"`
	CollectorGaps          int        `json:"collector_gaps"`
	AnalysisPending        int        `json:"analysis_pending"`
	AnalysisFailed         int        `json:"analysis_failed"`
	OldestPendingSeconds   int64      `json:"oldest_pending_seconds,omitempty"`
	AdvisoryStatus         string     `json:"advisory_status"`
	AdvisoryLastRefreshAt  *time.Time `json:"advisory_last_refresh_at,omitempty"`
	AdvisoryLastError      string     `json:"advisory_last_error,omitempty"`
	RuntimeCaptureDropped  int64      `json:"runtime_capture_dropped,omitempty"`
	RuntimeDeliveryDropped int64      `json:"runtime_delivery_dropped,omitempty"`
	OutboxPending          int        `json:"outbox_pending,omitempty"`
	OutboxDeadLetter       int        `json:"outbox_dead_letter,omitempty"`
	LogUploadPending       int        `json:"log_upload_pending,omitempty"`
	LogUploadFailed        int        `json:"log_upload_failed,omitempty"`
	Reasons                []string   `json:"reasons,omitempty"`
}

const (
	AuditVerifyStatusValid        = "valid"
	AuditVerifyStatusTampered     = "tampered"
	AuditVerifyStatusInconclusive = "inconclusive"
)

type GovernanceChainEntry struct {
	WorkspaceID string `json:"workspace_id"`
	Seq         int64  `json:"seq"`
	EventID     string `json:"event_id"`
	EventTimeMs int64  `json:"event_time_ms"`
	PayloadHash []byte `json:"payload_hash"`
	PrevHash    []byte `json:"prev_hash"`
	EntryHash   []byte `json:"entry_hash"`
}

type GovernanceChainMeta struct {
	WorkspaceID      string    `json:"workspace_id"`
	ChainEnabledAtMs int64     `json:"chain_enabled_at_ms"`
	PrunedBeforeMs   int64     `json:"pruned_before_ms"`
	PrunedThroughSeq int64     `json:"pruned_through_seq"`
	PrunedAtMs       int64     `json:"pruned_at_ms"`
	PruneActive      bool      `json:"prune_active,omitempty"`
	PruneStartedAtMs int64     `json:"prune_started_at_ms,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type AuditCheckpoint struct {
	WorkspaceID string `json:"workspace_id"`
	Seq         int64  `json:"seq"`
	HeadHash    string `json:"head_hash"`
}

type AuditVerifyIssue struct {
	Kind    string `json:"kind"`
	Seq     int64  `json:"seq,omitempty"`
	EventID string `json:"event_id,omitempty"`
	Detail  string `json:"detail"`
}

type AuditVerifyResult struct {
	WorkspaceID           string             `json:"workspace_id"`
	Status                string             `json:"status"`
	Valid                 bool               `json:"valid"`
	Inconclusive          bool               `json:"inconclusive,omitempty"`
	LogDriver             string             `json:"log_driver"`
	HeadSeq               int64              `json:"head_seq"`
	VerifiedCount         int64              `json:"verified_count"`
	PendingDeliveryCount  int64              `json:"pending_delivery_count"`
	DeadLetterCount       int64              `json:"dead_letter_count"`
	PrunedCount           int64              `json:"pruned_count"`
	LegacyUnverifiedCount int64              `json:"legacy_unverified_count"`
	PrunedBefore          *time.Time         `json:"pruned_before,omitempty"`
	ChainEnabledAt        *time.Time         `json:"chain_enabled_at,omitempty"`
	Checkpoint            AuditCheckpoint    `json:"checkpoint"`
	CheckpointVerified    *bool              `json:"checkpoint_verified,omitempty"`
	Issues                []AuditVerifyIssue `json:"issues"`
	Warnings              []string           `json:"warnings,omitempty"`
	VerifiedAt            time.Time          `json:"verified_at"`
}
