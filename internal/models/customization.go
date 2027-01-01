package models

import "time"

type RouteOptions struct {
	HostTags          map[string]string `json:"host_tags,omitempty" yaml:"host_tags,omitempty"`
	Categories        []FindingCategory `json:"categories,omitempty" yaml:"categories,omitempty"`
	TimeoutSeconds    *int              `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	PayloadMode       string            `json:"payload_mode,omitempty" yaml:"payload_mode,omitempty"`
	ClearRouteOptions bool              `json:"-" yaml:"-"`
}

func (r RouteOptions) HasUpdate() bool {
	return r.HostTags != nil || r.Categories != nil || r.TimeoutSeconds != nil || r.PayloadMode != "" || r.ClearRouteOptions
}

type StormPolicy struct {
	WindowSeconds int `json:"window_seconds" yaml:"window_seconds"`
	Threshold     int `json:"threshold" yaml:"threshold"`
	PauseSeconds  int `json:"pause_seconds" yaml:"pause_seconds"`
}

type ScanException struct {
	ID          string    `json:"id" yaml:"id"`
	RuleID      string    `json:"rule_id" yaml:"rule_id"`
	PackageName string    `json:"package_name" yaml:"package_name"`
	Ecosystem   string    `json:"ecosystem" yaml:"ecosystem"`
	Reason      string    `json:"reason" yaml:"reason"`
	ExpiresAt   time.Time `json:"expires_at" yaml:"expires_at"`
}

type ScanGatePolicy struct {
	FailOn        Severity        `json:"fail_on" yaml:"fail_on"`
	FailOnKEV     bool            `json:"fail_on_kev" yaml:"fail_on_kev"`
	FailOnUnknown bool            `json:"fail_on_unknown" yaml:"fail_on_unknown"`
	Exceptions    []ScanException `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
}

type SLAPolicy struct {
	KEV      int `json:"kev" yaml:"kev"`
	Critical int `json:"critical" yaml:"critical"`
	High     int `json:"high" yaml:"high"`
	Medium   int `json:"medium" yaml:"medium"`
	Low      int `json:"low" yaml:"low"`
	DueSoon  int `json:"due_soon" yaml:"due_soon"`
}

type RuntimeException struct {
	ID         string            `json:"id,omitempty" yaml:"id,omitempty"`
	RuleID     string            `json:"rule_id" yaml:"rule_id"`
	ExeGlob    string            `json:"exe_glob,omitempty" yaml:"exe_glob,omitempty"`
	ArgsExact  string            `json:"args_exact,omitempty" yaml:"args_exact,omitempty"`
	UID        *uint32           `json:"uid,omitempty" yaml:"uid,omitempty"`
	ParentExe  string            `json:"parent_exe,omitempty" yaml:"parent_exe,omitempty"`
	CgroupUnit string            `json:"cgroup_unit,omitempty" yaml:"cgroup_unit,omitempty"`
	HostIDs    []string          `json:"host_ids,omitempty" yaml:"host_ids,omitempty"`
	HostTags   map[string]string `json:"host_tags,omitempty" yaml:"host_tags,omitempty"`
	Reason     string            `json:"reason" yaml:"reason"`
	ExpiresAt  *time.Time        `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
}

type PolicyOptions struct {
	EnforceMinAlertSeverity      bool               `json:"enforce_min_alert_severity,omitempty" yaml:"enforce_min_alert_severity,omitempty"`
	Storm                        *StormPolicy       `json:"storm,omitempty" yaml:"storm,omitempty"`
	ScanGate                     *ScanGatePolicy    `json:"scan_gate,omitempty" yaml:"scan_gate,omitempty"`
	SLADays                      *SLAPolicy         `json:"sla_days,omitempty" yaml:"sla_days,omitempty"`
	AdditionalSensitivePorts     []int              `json:"additional_sensitive_ports,omitempty" yaml:"additional_sensitive_ports,omitempty"`
	SSHFailedThreshold           *int               `json:"ssh_failed_threshold,omitempty" yaml:"ssh_failed_threshold,omitempty"`
	SSHQuietHours                *int               `json:"ssh_quiet_hours,omitempty" yaml:"ssh_quiet_hours,omitempty"`
	RequireSuppressionReason     bool               `json:"require_suppression_reason,omitempty" yaml:"require_suppression_reason,omitempty"`
	MaxSuppressionHours          *int               `json:"max_suppression_hours,omitempty" yaml:"max_suppression_hours,omitempty"`
	VerificationFreshnessMinutes *int               `json:"verification_freshness_minutes,omitempty" yaml:"verification_freshness_minutes,omitempty"`
	NotificationMaxAttempts      *int               `json:"notification_max_attempts,omitempty" yaml:"notification_max_attempts,omitempty"`
	NotificationRetrySeconds     *int               `json:"notification_retry_seconds,omitempty" yaml:"notification_retry_seconds,omitempty"`
	RuntimeExceptions            []RuntimeException `json:"runtime_exceptions,omitempty" yaml:"runtime_exceptions,omitempty"`
	AllowKnownProviderAgents     *bool              `json:"allow_known_provider_agents,omitempty" yaml:"allow_known_provider_agents,omitempty"`
}

func (o PolicyOptions) AllowKnownProviderAgentsEnabled() bool {
	if o.AllowKnownProviderAgents == nil {
		return true
	}
	return *o.AllowKnownProviderAgents
}
