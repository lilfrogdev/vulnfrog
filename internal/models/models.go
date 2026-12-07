package models

import "time"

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

type FindingStatus string

const (
	FindingStatusOpen       FindingStatus = "open"
	FindingStatusSuppressed FindingStatus = "suppressed"
	FindingStatusResolved   FindingStatus = "resolved"
)

type FindingCategory string

const (
	CategoryExposure    FindingCategory = "exposure"
	CategoryToxicCombo  FindingCategory = "toxic_combo"
	CategorySSH         FindingCategory = "ssh"
	CategoryFirewall    FindingCategory = "firewall"
	CategoryDocker      FindingCategory = "docker"
	CategoryCVE         FindingCategory = "cve"
	CategoryTLS         FindingCategory = "tls"
)

type HostStatus string

const (
	HostStatusOnline  HostStatus = "online"
	HostStatusDegraded HostStatus = "degraded"
	HostStatusOffline HostStatus = "offline"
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
	CreatedAt    time.Time `json:"created_at"`
}

type Host struct {
	ID               string            `json:"id"`
	WorkspaceID      string            `json:"workspace_id"`
	Hostname         string            `json:"hostname"`
	OS               string            `json:"os"`
	Distro           string            `json:"distro"`
	DistroVersion    string            `json:"distro_version"`
	Kernel           string            `json:"kernel"`
	Arch             string            `json:"arch"`
	UptimeSeconds    int64             `json:"uptime_seconds"`
	IPs              []string          `json:"ips"`
	AgentVersion     string            `json:"agent_version"`
	AgentTokenHash   string            `json:"-"`
	Tags             map[string]string `json:"tags,omitempty"`
	Status           HostStatus        `json:"status"`
	PostureScore     int               `json:"posture_score"`
	FindingCounts    SeverityCounts    `json:"finding_counts"`
	LatestSnapshotID string            `json:"latest_snapshot_id,omitempty"`
	LastHeartbeatAt  time.Time         `json:"last_heartbeat_at"`
	LastSnapshotAt   *time.Time        `json:"last_snapshot_at,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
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
	ID          string        `json:"id"`
	WorkspaceID string        `json:"workspace_id"`
	HostID      string        `json:"host_id"`
	CollectedAt time.Time     `json:"collected_at"`
	CreatedAt   time.Time     `json:"created_at"`
	Facts       SnapshotFacts `json:"facts"`
}

type SnapshotFacts struct {
	Host       HostMetadata      `json:"host"`
	Ports      []ListeningSocket `json:"ports"`
	Firewall   FirewallPosture   `json:"firewall"`
	SSH        SSHConfig         `json:"ssh"`
	Docker     DockerPosture     `json:"docker"`
	Packages   []PackageInfo     `json:"packages"`
	TLSCerts   []TLSCertInfo     `json:"tls_certs"`
	Collectors []CollectorStatus `json:"collectors,omitempty"`
}

type CollectorStatus struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

type HostMetadata struct {
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	Distro        string   `json:"distro"`
	DistroVersion string   `json:"distro_version"`
	Kernel        string   `json:"kernel"`
	Arch          string   `json:"arch"`
	UptimeSeconds int64    `json:"uptime_seconds"`
	IPs           []string `json:"ips"`
	AgentVersion  string   `json:"agent_version"`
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
	Backend        string         `json:"backend"`
	Active         bool           `json:"active"`
	DefaultInbound string         `json:"default_inbound"`
	DefaultOutbound string        `json:"default_outbound,omitempty"`
	Rules          []FirewallRule `json:"rules"`
}

type FirewallRule struct {
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	Port      string `json:"port"`
	From      string `json:"from"`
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
}

type DockerPosture struct {
	Available  bool              `json:"available"`
	Containers []DockerContainer `json:"containers"`
}

type DockerContainer struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	Image         string               `json:"image"`
	State         string               `json:"state"`
	User          string               `json:"user"`
	RunningAsRoot bool                 `json:"running_as_root"`
	Privileged    bool                 `json:"privileged"`
	DockerSock    bool                 `json:"docker_sock"`
	HostNetwork   bool                 `json:"host_network"`
	HostPID       bool                 `json:"host_pid"`
	HostIPC       bool                 `json:"host_ipc"`
	Mounts        []string             `json:"mounts,omitempty"`
	Ports         []DockerPortBinding  `json:"ports,omitempty"`
}

type DockerPortBinding struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type PackageInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Arch      string `json:"arch,omitempty"`
	Ecosystem string `json:"ecosystem"`
	Manager   string `json:"manager"`
}

type TLSCertInfo struct {
	Source         string    `json:"source"`
	Target         string    `json:"target"`
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	SANs           []string  `json:"sans,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	DaysRemaining  int       `json:"days_remaining"`
	SelfSigned     bool      `json:"self_signed"`
	Expired        bool      `json:"expired"`
	Error          string    `json:"error,omitempty"`
}

type Finding struct {
	ID             string          `json:"id"`
	WorkspaceID    string          `json:"workspace_id"`
	HostID         string          `json:"host_id"`
	Hostname       string          `json:"hostname,omitempty"`
	SnapshotID     string          `json:"snapshot_id"`
	Fingerprint    string          `json:"fingerprint"`
	RuleID         string          `json:"rule_id"`
	Category       FindingCategory `json:"category"`
	Severity       Severity        `json:"severity"`
	Status         FindingStatus   `json:"status"`
	Title          string          `json:"title"`
	Description    string          `json:"description"`
	Evidence       map[string]any  `json:"evidence,omitempty"`
	Remediation    string          `json:"remediation"`
	RemediationCmd string          `json:"remediation_cmd,omitempty"`
	ToxicFactors   []string        `json:"toxic_factors,omitempty"`
	CVEIDs         []string        `json:"cve_ids,omitempty"`
	Port           int             `json:"port,omitempty"`
	Service        string          `json:"service,omitempty"`
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	ResolvedAt     *time.Time      `json:"resolved_at,omitempty"`
	Suppression    *Suppression    `json:"suppression,omitempty"`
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
	HostID         string   `json:"host_id"`
	Hostname       string   `json:"hostname"`
	HostStatus     HostStatus `json:"host_status"`
	Protocol       string   `json:"protocol"`
	BindAddress    string   `json:"bind_address"`
	Port           int      `json:"port"`
	Process        string   `json:"process"`
	PID            int      `json:"pid,omitempty"`
	ContainerName  string   `json:"container_name,omitempty"`
	ContainerImage string   `json:"container_image,omitempty"`
	Public         bool     `json:"public"`
	FirewallStatus string   `json:"firewall_status"`
	ExposureRisk   Severity `json:"exposure_risk"`
	Toxic          bool     `json:"toxic"`
	FindingIDs     []string `json:"finding_ids"`
	FindingCount   int      `json:"finding_count"`
	Summary        string   `json:"summary"`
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
	AlertChannelDiscord  AlertChannelType = "discord"
	AlertChannelSlack    AlertChannelType = "slack"
	AlertChannelTelegram AlertChannelType = "telegram"
	AlertChannelEmail    AlertChannelType = "email"
	AlertChannelWebhook  AlertChannelType = "webhook"
)

type AlertChannel struct {
	ID          string            `json:"id"`
	WorkspaceID string            `json:"workspace_id"`
	Name        string            `json:"name"`
	Type        AlertChannelType  `json:"type"`
	Enabled     bool              `json:"enabled"`
	MinSeverity Severity          `json:"min_severity"`
	Config      map[string]string `json:"config"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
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
	Name        string     `json:"name"`
	KeyHash     string     `json:"-"`
	KeyPrefix   string     `json:"key_prefix"`
	Scopes      []string   `json:"scopes"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Policy struct {
	WorkspaceID           string   `json:"workspace_id"`
	MinAlertSeverity      Severity `json:"min_alert_severity"`
	AlertCooldownMinutes  int      `json:"alert_cooldown_minutes"`
	CertWarnDays          int      `json:"cert_warn_days"`
	CertHighDays          int      `json:"cert_high_days"`
	HeartbeatOfflineMins  int      `json:"heartbeat_offline_mins"`
	EnableOSV             bool     `json:"enable_osv"`
	UpdatedAt             time.Time `json:"updated_at"`
}

func DefaultPolicy(workspaceID string) Policy {
	return Policy{
		WorkspaceID:          workspaceID,
		MinAlertSeverity:     SeverityHigh,
		AlertCooldownMinutes: 60,
		CertWarnDays:         14,
		CertHighDays:         7,
		HeartbeatOfflineMins: 5,
		EnableOSV:            true,
		UpdatedAt:            time.Now().UTC(),
	}
}

type FleetOverview struct {
	PostureScore     int            `json:"posture_score"`
	HostCount        int            `json:"host_count"`
	OnlineHosts      int            `json:"online_hosts"`
	OfflineHosts     int            `json:"offline_hosts"`
	FindingCounts    SeverityCounts `json:"finding_counts"`
	ExposedPortCount int            `json:"exposed_port_count"`
	ToxicComboCount  int            `json:"toxic_combo_count"`
	Hosts            []Host         `json:"hosts"`
	TopToxicFindings []Finding      `json:"top_toxic_findings"`
	RecentDrift      []DriftEvent   `json:"recent_drift"`
	DemoMode         bool           `json:"demo_mode"`
}
