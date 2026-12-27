package k8s

import (
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	DefaultPageLimit      = 250
	MaxPageLimit          = 500
	DefaultMaxPages       = 40
	DefaultMaxObjects     = 5000
	DefaultMaxPageBytes   = int64(8 << 20)
	DefaultMaxTotalBytes  = int64(64 << 20)
	DefaultMaxFindings    = 5000
	DefaultMaxWarnings    = 200
	DefaultAuditMaxBytes  = int64(16 << 20)
	DefaultAuditMaxLine   = 512 << 10
	DefaultAuditMaxLines  = 50000
	DefaultAuditMaxEvents = 2000
	maxKubeconfigBytes    = int64(4 << 20)
	maxBase64RawBytes     = 3 << 20
	maxBase64DecodedBytes = 2 << 20
	maxCertFileBytes      = int64(2 << 20)
	maxTokenFileBytes     = int64(1 << 20)
	DefaultInClusterSADir = "/var/run/secrets/kubernetes.io/serviceaccount"
)

type ClientConfig struct {
	ClusterName           string        `json:"cluster_name,omitempty"`
	APIServer             string        `json:"api_server"`
	BearerToken           string        `json:"-"`
	CACertPEM             []byte        `json:"-"`
	ClientCertPEM         []byte        `json:"-"`
	ClientKeyPEM          []byte        `json:"-"`
	TLSMinVersion         uint16        `json:"-"`
	AllowLoopback         bool          `json:"-"`
	AllowPrivate          bool          `json:"-"`
	Timeout               time.Duration `json:"-"`
	PageLimit             int           `json:"-"`
	MaxPagesPerResource   int           `json:"-"`
	MaxObjectsPerResource int           `json:"-"`
	MaxPageBytes          int64         `json:"-"`
	MaxTotalBytes         int64         `json:"-"`
}

type inClusterConfig struct {
	serviceAccountDir string
	host              string
	port              string
	envSet            bool
}

type InClusterOption func(*inClusterConfig)

func WithServiceAccountDir(dir string) InClusterOption {
	return func(c *inClusterConfig) {
		c.serviceAccountDir = dir
	}
}

func WithInClusterEnv(host, port string) InClusterOption {
	return func(c *inClusterConfig) {
		c.host = host
		c.port = port
		c.envSet = true
	}
}

type KubeconfigOptions struct {
	ContextName        string
	BaseDir            string
	AllowAbsoluteFiles bool
	AllowLoopback      bool
	AllowPrivate       bool
	TLSMinVersion      uint16
}

type PostureOptions struct {
	MaxFindings int
	MaxWarnings int
	Now         func() time.Time
}

type AuditParseOptions struct {
	MaxBytes            int64
	MaxLineBytes        int
	MaxLines            int
	MaxEvents           int
	IncludeSystemActors bool
}

func DefaultPostureOptions() PostureOptions {
	return PostureOptions{
		MaxFindings: DefaultMaxFindings,
		MaxWarnings: DefaultMaxWarnings,
		Now:         time.Now,
	}
}

func DefaultAuditParseOptions() AuditParseOptions {
	return AuditParseOptions{
		MaxBytes:     DefaultAuditMaxBytes,
		MaxLineBytes: DefaultAuditMaxLine,
		MaxLines:     DefaultAuditMaxLines,
		MaxEvents:    DefaultAuditMaxEvents,
	}
}

type Namespace struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

type Node struct {
	Name           string            `json:"name"`
	ProviderID     string            `json:"provider_id,omitempty"`
	Region         string            `json:"region,omitempty"`
	KubeletVersion string            `json:"kubelet_version,omitempty"`
	OSImage        string            `json:"os_image,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

type ContainerSecurityContext struct {
	Privileged               *bool    `json:"privileged,omitempty"`
	AllowPrivilegeEscalation *bool    `json:"allow_privilege_escalation,omitempty"`
	ReadOnlyRootFilesystem   *bool    `json:"read_only_root_filesystem,omitempty"`
	RunAsNonRoot             *bool    `json:"run_as_non_root,omitempty"`
	RunAsUser                *int64   `json:"run_as_user,omitempty"`
	AddCapabilities          []string `json:"add_capabilities,omitempty"`
	DropCapabilities         []string `json:"drop_capabilities,omitempty"`
}

type VolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mount_path"`
	ReadOnly  bool   `json:"read_only,omitempty"`
}

type Container struct {
	Name            string                    `json:"name"`
	Image           string                    `json:"image"`
	ImageID         string                    `json:"image_id,omitempty"`
	ImageDigest     string                    `json:"image_digest,omitempty"`
	HostPorts       []int                     `json:"host_ports,omitempty"`
	SecurityContext *ContainerSecurityContext `json:"security_context,omitempty"`
	VolumeMounts    []VolumeMount             `json:"volume_mounts,omitempty"`
}

type Volume struct {
	Name     string `json:"name"`
	HostPath string `json:"host_path,omitempty"`
}

type Pod struct {
	Name                         string            `json:"name"`
	Namespace                    string            `json:"namespace"`
	NodeName                     string            `json:"node_name,omitempty"`
	ServiceAccountName           string            `json:"service_account_name,omitempty"`
	AutomountServiceAccountToken *bool             `json:"automount_service_account_token,omitempty"`
	HostPID                      bool              `json:"host_pid,omitempty"`
	HostNetwork                  bool              `json:"host_network,omitempty"`
	HostIPC                      bool              `json:"host_ipc,omitempty"`
	RunAsNonRoot                 *bool             `json:"run_as_non_root,omitempty"`
	RunAsUser                    *int64            `json:"run_as_user,omitempty"`
	Labels                       map[string]string `json:"labels,omitempty"`
	Containers                   []Container       `json:"containers,omitempty"`
	InitContainers               []Container       `json:"init_containers,omitempty"`
	EphemeralContainers          []Container       `json:"ephemeral_containers,omitempty"`
	Volumes                      []Volume          `json:"volumes,omitempty"`
}

type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Port       int    `json:"port"`
	TargetPort string `json:"target_port,omitempty"`
	NodePort   int    `json:"node_port,omitempty"`
}

type Service struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Type      string            `json:"type"`
	Selector  map[string]string `json:"selector,omitempty"`
	Ports     []ServicePort     `json:"ports,omitempty"`
}

type ServiceAccount struct {
	Name                         string `json:"name"`
	Namespace                    string `json:"namespace"`
	AutomountServiceAccountToken *bool  `json:"automount_service_account_token,omitempty"`
}

type DaemonSet struct {
	Name       string            `json:"name"`
	Namespace  string            `json:"namespace"`
	Labels     map[string]string `json:"labels,omitempty"`
	Privileged bool              `json:"privileged,omitempty"`
	HostPID    bool              `json:"host_pid,omitempty"`
	HostNet    bool              `json:"host_network,omitempty"`
}

type PolicyRule struct {
	APIGroups     []string `json:"api_groups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	Verbs         []string `json:"verbs,omitempty"`
	ResourceNames []string `json:"resource_names,omitempty"`
}

type RBACRole struct {
	Name      string       `json:"name"`
	Namespace string       `json:"namespace,omitempty"`
	Rules     []PolicyRule `json:"rules,omitempty"`
}

type RBACSubject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type RBACBinding struct {
	Name      string        `json:"name"`
	Namespace string        `json:"namespace,omitempty"`
	RoleKind  string        `json:"role_kind"`
	RoleName  string        `json:"role_name"`
	Subjects  []RBACSubject `json:"subjects,omitempty"`
}

type ClusterSnapshot struct {
	ClusterName          string           `json:"cluster_name"`
	APIServer            string           `json:"api_server,omitempty"`
	CollectedAt          time.Time        `json:"collected_at"`
	CloudProvider        string           `json:"cloud_provider,omitempty"`
	Region               string           `json:"region,omitempty"`
	Namespaces           []Namespace      `json:"namespaces,omitempty"`
	Nodes                []Node           `json:"nodes,omitempty"`
	Pods                 []Pod            `json:"pods,omitempty"`
	DaemonSets           []DaemonSet      `json:"daemonsets,omitempty"`
	Services             []Service        `json:"services,omitempty"`
	ServiceAccounts      []ServiceAccount `json:"service_accounts,omitempty"`
	Roles                []RBACRole       `json:"roles,omitempty"`
	ClusterRoles         []RBACRole       `json:"cluster_roles,omitempty"`
	RoleBindings         []RBACBinding    `json:"role_bindings,omitempty"`
	ClusterRoleBindings  []RBACBinding    `json:"cluster_role_bindings,omitempty"`
	Partial              bool             `json:"partial,omitempty"`
	Truncated            bool             `json:"truncated,omitempty"`
	UnavailableResources []string         `json:"unavailable_resources,omitempty"`
	Warnings             []string         `json:"warnings,omitempty"`
}

type PostureFinding struct {
	RuleID      string          `json:"rule_id"`
	Severity    models.Severity `json:"severity"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Namespace   string          `json:"namespace,omitempty"`
	Resource    string          `json:"resource"`
	Kind        string          `json:"kind"`
	Evidence    map[string]any  `json:"evidence,omitempty"`
	Remediation string          `json:"remediation"`
	Controls    []string        `json:"controls,omitempty"`
}

type PostureSummary struct {
	TotalFindings int `json:"total_findings"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	PodsScanned   int `json:"pods_scanned"`
	NodesScanned  int `json:"nodes_scanned"`
}

type PostureReport struct {
	ClusterName   string           `json:"cluster_name"`
	CloudProvider string           `json:"cloud_provider,omitempty"`
	Region        string           `json:"region,omitempty"`
	EvaluatedAt   time.Time        `json:"evaluated_at"`
	Complete      bool             `json:"complete"`
	Truncated     bool             `json:"truncated,omitempty"`
	Summary       PostureSummary   `json:"summary"`
	Findings      []PostureFinding `json:"findings"`
	Warnings      []string         `json:"warnings,omitempty"`
}

type AuditFinding struct {
	AuditID      string          `json:"audit_id,omitempty"`
	Timestamp    time.Time       `json:"timestamp"`
	RuleID       string          `json:"rule_id"`
	Severity     models.Severity `json:"severity"`
	Title        string          `json:"title"`
	Verb         string          `json:"verb"`
	User         string          `json:"user"`
	Groups       []string        `json:"groups,omitempty"`
	Namespace    string          `json:"namespace,omitempty"`
	Resource     string          `json:"resource,omitempty"`
	Subresource  string          `json:"subresource,omitempty"`
	ResourceName string          `json:"resource_name,omitempty"`
	StatusCode   int             `json:"status_code,omitempty"`
	Evidence     map[string]any  `json:"evidence,omitempty"`
}

type AuditReport struct {
	LinesScanned   int            `json:"lines_scanned"`
	MalformedLines int            `json:"malformed_lines,omitempty"`
	Truncated      bool           `json:"truncated,omitempty"`
	Findings       []AuditFinding `json:"findings"`
	Warnings       []string       `json:"warnings,omitempty"`
}
