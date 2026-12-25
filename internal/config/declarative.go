package config

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

// DeclarativeStore is the subset of store.Store used by ReconcileDeclarative.
type DeclarativeStore interface {
	EnsureWorkspace(ctx context.Context, ws models.Workspace) error
	GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error)
	GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error)
	GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error)
	UpsertPolicy(ctx context.Context, policy models.Policy) error
	CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error
	UpdateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error
	GetWorkspaceRoleByName(ctx context.Context, workspaceID, name string) (*models.WorkspaceRole, error)
	UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error
	ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error)
	UpsertAgentWakeup(ctx context.Context, wakeup models.AgentWakeup) error
	ListAgentWakeups(ctx context.Context, workspaceID string) ([]models.AgentWakeup, error)
}
type DeclarativeConfig struct {
	Workspaces    []DeclarativeWorkspace    `yaml:"workspaces" json:"workspaces"`
	Roles         []DeclarativeRole         `yaml:"roles" json:"roles"`
	AlertChannels []DeclarativeAlertChannel `yaml:"alert_channels" json:"alert_channels"`
	Wakeups       []DeclarativeWakeup       `yaml:"wakeups" json:"wakeups"`
}
type DeclarativeWorkspace struct {
	ID     string             `yaml:"id" json:"id"`
	Slug   string             `yaml:"slug" json:"slug"`
	Name   string             `yaml:"name" json:"name"`
	Policy *DeclarativePolicy `yaml:"policy" json:"policy"`
}
type DeclarativeStormPolicy struct {
	WindowSeconds *int `yaml:"window_seconds,omitempty" json:"window_seconds,omitempty"`
	Threshold     *int `yaml:"threshold,omitempty" json:"threshold,omitempty"`
	PauseSeconds  *int `yaml:"pause_seconds,omitempty" json:"pause_seconds,omitempty"`
}
type DeclarativeScanGatePolicy struct {
	FailOn        *string                 `yaml:"fail_on,omitempty" json:"fail_on,omitempty"`
	FailOnKEV     *bool                   `yaml:"fail_on_kev,omitempty" json:"fail_on_kev,omitempty"`
	FailOnUnknown *bool                   `yaml:"fail_on_unknown,omitempty" json:"fail_on_unknown,omitempty"`
	Exceptions    *[]models.ScanException `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`
}
type DeclarativeSLAPolicy struct {
	KEV      *int `yaml:"kev,omitempty" json:"kev,omitempty"`
	Critical *int `yaml:"critical,omitempty" json:"critical,omitempty"`
	High     *int `yaml:"high,omitempty" json:"high,omitempty"`
	Medium   *int `yaml:"medium,omitempty" json:"medium,omitempty"`
	Low      *int `yaml:"low,omitempty" json:"low,omitempty"`
	DueSoon  *int `yaml:"due_soon,omitempty" json:"due_soon,omitempty"`
}
type DeclarativePolicy struct {
	MinAlertSeverity             *string                    `yaml:"min_alert_severity" json:"min_alert_severity,omitempty"`
	DefaultAlertSeverity         *string                    `yaml:"default_alert_severity" json:"default_alert_severity,omitempty"`
	AlertCooldownMinutes         *int                       `yaml:"alert_cooldown_minutes" json:"alert_cooldown_minutes,omitempty"`
	CertWarnDays                 *int                       `yaml:"cert_warn_days" json:"cert_warn_days,omitempty"`
	CertHighDays                 *int                       `yaml:"cert_high_days" json:"cert_high_days,omitempty"`
	HeartbeatOfflineMins         *int                       `yaml:"heartbeat_offline_mins" json:"heartbeat_offline_mins,omitempty"`
	EnableOSV                    *bool                      `yaml:"enable_osv" json:"enable_osv,omitempty"`
	FedRAMPMode                  *bool                      `yaml:"fedramp_mode" json:"fedramp_mode,omitempty"`
	ComplianceBaseline           *string                    `yaml:"compliance_baseline" json:"compliance_baseline,omitempty"`
	FapolicydPolicy              *string                    `yaml:"fapolicyd_policy" json:"fapolicyd_policy,omitempty"`
	RuntimeAllowlist             *[]string                  `yaml:"runtime_allowlist" json:"runtime_allowlist,omitempty"`
	DefaultTriagePrompt          *string                    `yaml:"default_triage_prompt" json:"default_triage_prompt,omitempty"`
	CanaryPaths                  *[]string                  `yaml:"canary_paths" json:"canary_paths,omitempty"`
	EnforceMinAlertSeverity      *bool                      `yaml:"enforce_min_alert_severity,omitempty" json:"enforce_min_alert_severity,omitempty"`
	Storm                        *DeclarativeStormPolicy    `yaml:"storm,omitempty" json:"storm,omitempty"`
	ScanGate                     *DeclarativeScanGatePolicy `yaml:"scan_gate,omitempty" json:"scan_gate,omitempty"`
	SLADays                      *DeclarativeSLAPolicy      `yaml:"sla_days,omitempty" json:"sla_days,omitempty"`
	AdditionalSensitivePorts     *[]int                     `yaml:"additional_sensitive_ports,omitempty" json:"additional_sensitive_ports,omitempty"`
	SSHFailedThreshold           *int                       `yaml:"ssh_failed_threshold,omitempty" json:"ssh_failed_threshold,omitempty"`
	SSHQuietHours                *int                       `yaml:"ssh_quiet_hours,omitempty" json:"ssh_quiet_hours,omitempty"`
	RequireSuppressionReason     *bool                      `yaml:"require_suppression_reason,omitempty" json:"require_suppression_reason,omitempty"`
	MaxSuppressionHours          *int                       `yaml:"max_suppression_hours,omitempty" json:"max_suppression_hours,omitempty"`
	VerificationFreshnessMinutes *int                       `yaml:"verification_freshness_minutes,omitempty" json:"verification_freshness_minutes,omitempty"`
	NotificationMaxAttempts      *int                       `yaml:"notification_max_attempts,omitempty" json:"notification_max_attempts,omitempty"`
	NotificationRetrySeconds     *int                       `yaml:"notification_retry_seconds,omitempty" json:"notification_retry_seconds,omitempty"`
}
type DeclarativeRole struct {
	Workspace   string   `yaml:"workspace" json:"workspace"`
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Permissions []string `yaml:"permissions" json:"permissions"`
}
type DeclarativeAlertChannel struct {
	Workspace       string                    `yaml:"workspace" json:"workspace"`
	Name            string                    `yaml:"name" json:"name"`
	Type            string                    `yaml:"type" json:"type"`
	Enabled         *bool                     `yaml:"enabled" json:"enabled"`
	MinSeverity     string                    `yaml:"min_severity" json:"min_severity"`
	Config          map[string]string         `yaml:"config" json:"config"`
	HostTags        *map[string]string        `yaml:"host_tags,omitempty" json:"host_tags,omitempty"`
	Categories      *[]models.FindingCategory `yaml:"categories,omitempty" json:"categories,omitempty"`
	CooldownMinutes *int                      `yaml:"cooldown_minutes,omitempty" json:"cooldown_minutes,omitempty"`
	TimeoutSeconds  *int                      `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	PayloadMode     *string                   `yaml:"payload_mode,omitempty" json:"payload_mode,omitempty"`
}
type DeclarativeWakeup struct {
	Workspace       string                    `yaml:"workspace" json:"workspace"`
	Name            string                    `yaml:"name" json:"name"`
	TargetType      string                    `yaml:"target_type" json:"target_type"`
	Enabled         *bool                     `yaml:"enabled" json:"enabled"`
	MinSeverity     string                    `yaml:"min_severity" json:"min_severity"`
	Events          []string                  `yaml:"events" json:"events"`
	CooldownMinutes *int                      `yaml:"cooldown_minutes" json:"cooldown_minutes"`
	MaxPerHour      *int                      `yaml:"max_per_hour" json:"max_per_hour"`
	IncludeMCPToken *bool                     `yaml:"include_mcp_token" json:"include_mcp_token"`
	RepeatMode      string                    `yaml:"repeat_mode" json:"repeat_mode"`
	Config          map[string]string         `yaml:"config" json:"config"`
	HostTags        *map[string]string        `yaml:"host_tags,omitempty" json:"host_tags,omitempty"`
	Categories      *[]models.FindingCategory `yaml:"categories,omitempty" json:"categories,omitempty"`
	TimeoutSeconds  *int                      `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	PayloadMode     *string                   `yaml:"payload_mode,omitempty" json:"payload_mode,omitempty"`
}
type DeclarativeAuditAction struct {
	WorkspaceID  string `json:"workspace_id"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Message      string `json:"message"`
}
type ReconcileReport struct {
	WorkspacesEnsured                 int
	PoliciesApplied                   int
	RolesReconciled                   int
	AlertChannelsUpserted             int
	WakeupsUpserted                   int
	Actions                           []DeclarativeAuditAction
	CompliancePolicyChangedWorkspaces []string
	PreviousPolicies                  map[string]models.Policy
}

var declarativeSlugRE = regexp.MustCompile(`^[a-z0-9_-]+$`)

type plannedWorkspace struct {
	id                string
	name              string
	policy            *models.Policy
	prevPolicy        models.Policy
	complianceChanged bool
}
type plannedRole struct {
	workspaceID string
	name        string
	description string
	permissions []string
	existing    *models.WorkspaceRole
}
type plannedChannel struct {
	workspaceID     string
	name            string
	channelType     models.AlertChannelType
	enabled         bool
	minSeverity     models.Severity
	config          map[string]string
	routeOptions    models.RouteOptions
	cooldownMinutes *int
	existing        *models.AlertChannel
}
type plannedWakeup struct {
	model    models.AgentWakeup
	existing *models.AgentWakeup
}
type reconcilePlan struct {
	workspaces []plannedWorkspace
	roles      []plannedRole
	channels   []plannedChannel
	wakeups    []plannedWakeup
}

func ReconcileDeclarative(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig) (*ReconcileReport, error) {
	plan, err := planDeclarative(ctx, st, decl)
	if err != nil {
		return &ReconcileReport{}, err
	}
	report := &ReconcileReport{}
	var appliedPrev []models.Policy
	rollback := func(cause error) (*ReconcileReport, error) {
		errs := []error{cause}
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer rbCancel()
		for _, prev := range appliedPrev {
			if rbErr := st.UpsertPolicy(rbCtx, prev); rbErr != nil {
				errs = append(errs, fmt.Errorf("rollback policy %q: %w", prev.WorkspaceID, rbErr))
			}
		}
		return report, errors.Join(errs...)
	}
	for _, ws := range plan.workspaces {
		if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws.id, Name: ws.name}); err != nil {
			return rollback(err)
		}
		report.WorkspacesEnsured++
		report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: ws.id, Action: "workspace.ensure", ResourceType: "workspace", ResourceID: ws.id, Message: fmt.Sprintf("ensured workspace %q", ws.name)})
		if ws.policy != nil {
			if err := st.UpsertPolicy(ctx, *ws.policy); err != nil {
				return rollback(err)
			}
			report.PoliciesApplied++
			if ws.complianceChanged {
				report.CompliancePolicyChangedWorkspaces = append(report.CompliancePolicyChangedWorkspaces, ws.id)
				if report.PreviousPolicies == nil {
					report.PreviousPolicies = map[string]models.Policy{}
				}
				report.PreviousPolicies[ws.id] = ws.prevPolicy
				appliedPrev = append(appliedPrev, ws.prevPolicy)
			}
			report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: ws.id, Action: "policy.update", ResourceType: "policy", ResourceID: ws.id, Message: fmt.Sprintf("applied policy for workspace %q", ws.name)})
		}
	}
	for _, role := range plan.roles {
		now := time.Now().UTC()
		var err error
		roleID := id.New("rol")
		action := "role.create"
		if role.existing != nil {
			roleID = role.existing.ID
			action = "role.update"
			err = st.UpdateWorkspaceRole(ctx, models.WorkspaceRole{ID: role.existing.ID, WorkspaceID: role.workspaceID, Name: role.name, Description: role.description, Permissions: role.permissions, CreatedAt: role.existing.CreatedAt, UpdatedAt: now})
		} else {
			err = st.CreateWorkspaceRole(ctx, models.WorkspaceRole{ID: roleID, WorkspaceID: role.workspaceID, Name: role.name, Description: role.description, Permissions: role.permissions, CreatedAt: now, UpdatedAt: now})
		}
		if err != nil {
			return rollback(err)
		}
		report.RolesReconciled++
		report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: role.workspaceID, Action: action, ResourceType: "role", ResourceID: roleID, Message: fmt.Sprintf("%s role %q", action, role.name)})
	}
	for _, ch := range plan.channels {
		chID, createdAt, config := id.New("ach"), time.Time{}, ch.config
		if ch.existing != nil {
			chID, createdAt, config = ch.existing.ID, ch.existing.CreatedAt, mergePreservingDeclarativeSecrets(config, ch.existing.Config)
		}
		if err := st.UpsertAlertChannel(ctx, models.AlertChannel{RouteOptions: ch.routeOptions, ID: chID, WorkspaceID: ch.workspaceID, Name: ch.name, Type: ch.channelType, Enabled: ch.enabled, MinSeverity: ch.minSeverity, CooldownMinutes: ch.cooldownMinutes, Config: config, CreatedAt: createdAt, UpdatedAt: time.Now().UTC()}); err != nil {
			return rollback(err)
		}
		report.AlertChannelsUpserted++
		report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: ch.workspaceID, Action: "alert.upsert", ResourceType: "alert_channel", ResourceID: chID, Message: fmt.Sprintf("upserted alert channel %q", ch.name)})
	}
	for _, w := range plan.wakeups {
		model := w.model
		model.ID = id.New("wkp")
		if w.existing != nil {
			model.ID = w.existing.ID
			model.CreatedAt = w.existing.CreatedAt
			model.Config = mergePreservingDeclarativeSecrets(model.Config, w.existing.Config)
		}
		model.UpdatedAt = time.Now().UTC()
		if err := st.UpsertAgentWakeup(ctx, model); err != nil {
			return rollback(err)
		}
		report.WakeupsUpserted++
		report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: model.WorkspaceID, Action: "wakeup.upsert", ResourceType: "wakeup", ResourceID: model.ID, Message: fmt.Sprintf("upserted wakeup %q", model.Name)})
	}
	return report, nil
}
func planDeclarative(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig) (*reconcilePlan, error) {
	return planDeclarativeSeeded(ctx, st, decl, time.Now().UTC(), nil)
}
func planDeclarativeSeeded(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig, now time.Time, seed map[string]string) (*reconcilePlan, error) {
	plan := &reconcilePlan{}
	declared := maps.Clone(seed)
	if declared == nil {
		declared = map[string]string{}
	}
	seen := map[string]bool{}
	markDeclared := func(kind, scope, name string) error {
		key := kind + "\x00" + scope + "\x00" + strings.ToLower(strings.TrimSpace(name))
		if !seen[key] {
			seen[key] = true
			return nil
		}
		if scope == "" {
			return fmt.Errorf("declarative: duplicate %s %q", kind, name)
		}
		return fmt.Errorf("declarative: duplicate %s %q in workspace %q", kind, name, scope)
	}

	plannedPolicies := map[string]models.Policy{}
	policyFor := func(workspaceID string) (models.Policy, error) {
		if p, ok := plannedPolicies[workspaceID]; ok {
			return p, nil
		}
		p, err := loadPolicy(ctx, st, workspaceID)
		if err != nil {
			return models.Policy{}, err
		}
		plannedPolicies[workspaceID] = p
		return p, nil
	}

	for _, ws := range decl.Workspaces {
		wsID, name, err := resolveDeclarativeWorkspace(ctx, st, ws)
		if err != nil {
			return nil, err
		}
		if err := markDeclared("workspace", "", wsID); err != nil {
			return nil, err
		}
		if err := markDeclared("workspace name", "", name); err != nil {
			return nil, err
		}
		if err := registerDeclaredWorkspace(declared, wsID, name, ws.Slug); err != nil {
			return nil, err
		}
		planned := plannedWorkspace{id: wsID, name: name}
		if ws.Policy != nil {
			prevPolicy, err := loadPolicy(ctx, st, wsID)
			if err != nil {
				return nil, err
			}
			policy := prevPolicy
			if err := ApplyDeclarativePolicy(&policy, ws.Policy, now); err != nil {
				return nil, err
			}
			planned.policy = &policy
			planned.complianceChanged = notification.CompliancePolicyAffected(prevPolicy, policy)
			if planned.complianceChanged {
				planned.prevPolicy = prevPolicy
			}
			plannedPolicies[wsID] = policy
		}
		plan.workspaces = append(plan.workspaces, planned)
	}

	for _, role := range decl.Roles {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, role.Workspace, declared)
		if err != nil {
			return nil, err
		}
		name, perms, err := normalizeDeclarativeRole(role)
		if err != nil {
			return nil, err
		}
		if err := markDeclared("role", wsID, name); err != nil {
			return nil, err
		}
		existing, err := st.GetWorkspaceRoleByName(ctx, wsID, name)
		if errors.Is(err, models.ErrNotFound) {
			existing, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
		plan.roles = append(plan.roles, plannedRole{workspaceID: wsID, name: name, description: role.Description, permissions: perms, existing: existing})
	}

	for _, ch := range decl.AlertChannels {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, ch.Workspace, declared)
		if err != nil {
			return nil, err
		}
		chName := strings.TrimSpace(ch.Name)
		if err := markDeclared("alert channel", wsID, chName); err != nil {
			return nil, err
		}
		channels, err := st.ListAlertChannels(ctx, wsID)
		if err != nil {
			return nil, err
		}
		policy, err := policyFor(wsID)
		if err != nil {
			return nil, err
		}
		planned, err := buildDeclarativeAlertChannel(ch, wsID, policy, findAlertChannelByName(channels, chName))
		if err != nil {
			return nil, err
		}
		plan.channels = append(plan.channels, planned)
	}

	for _, w := range decl.Wakeups {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, w.Workspace, declared)
		if err != nil {
			return nil, err
		}
		wName := strings.TrimSpace(w.Name)
		if err := markDeclared("wakeup", wsID, wName); err != nil {
			return nil, err
		}
		existingWakeups, err := st.ListAgentWakeups(ctx, wsID)
		if err != nil {
			return nil, err
		}
		policy, err := policyFor(wsID)
		if err != nil {
			return nil, err
		}
		planned, err := buildDeclarativeWakeup(w, wsID, policy, findWakeupByName(existingWakeups, wName))
		if err != nil {
			return nil, err
		}
		plan.wakeups = append(plan.wakeups, planned)
	}

	return plan, nil
}
func registerDeclaredWorkspace(declared map[string]string, wsID, name, slug string) error {
	aliases := []string{wsID, name, slug}
	if s := strings.ToLower(strings.TrimSpace(slug)); s != "" {
		aliases = append(aliases, "ws_"+s)
	}
	for _, alias := range aliases {
		key := strings.ToLower(strings.TrimSpace(alias))
		if key == "" {
			continue
		}
		if prevID, ok := declared[key]; ok && prevID != wsID {
			return fmt.Errorf("declarative workspace: alias %q conflicts between workspaces %q and %q", key, prevID, wsID)
		}
		declared[key] = wsID
	}
	return nil
}
func normalizeDeclarativeRole(role DeclarativeRole) (string, []string, error) {
	name := strings.TrimSpace(role.Name)
	if name == "" {
		return "", nil, errors.New("declarative role: name is required")
	}
	if _, reserved := models.SystemRolePermissions(name); reserved {
		return "", nil, fmt.Errorf("declarative role: %q is a reserved system role", name)
	}
	perms, err := models.NormalizePermissions(role.Permissions)
	if err != nil {
		return "", nil, err
	}
	if len(perms) == 0 {
		return "", nil, fmt.Errorf("declarative role %q: at least one permission is required", name)
	}
	return name, perms, nil
}
func resolveDeclarativeWorkspace(ctx context.Context, st DeclarativeStore, ws DeclarativeWorkspace) (string, string, error) {
	name := strings.TrimSpace(ws.Name)
	if id := strings.TrimSpace(ws.ID); id != "" {
		if name == "" {
			name = id
		}
		return id, name, nil
	}
	if slug := strings.TrimSpace(ws.Slug); slug != "" {
		if !declarativeSlugRE.MatchString(slug) {
			return "", "", fmt.Errorf("declarative workspace: invalid slug %q", slug)
		}
		if name == "" {
			name = slug
		}
		return "ws_" + strings.ToLower(slug), name, nil
	}
	if name != "" {
		existing, err := st.GetWorkspaceByName(ctx, name)
		if err == nil && existing != nil {
			return existing.ID, name, nil
		}
		if err != nil && !errors.Is(err, models.ErrNotFound) {
			return "", "", err
		}
		if name == "Default" {
			return models.DefaultWorkspaceID, name, nil
		}
		return "ws_" + slugify(name), name, nil
	}
	return "", "", errors.New("declarative workspace requires id, slug, or name")
}

func resolveDeclarativeWorkspaceRef(ctx context.Context, st DeclarativeStore, ref string, declared map[string]string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return models.DefaultWorkspaceID, nil
	}
	if wsID, ok := declared[strings.ToLower(ref)]; ok {
		return wsID, nil
	}
	if ws, err := st.GetWorkspace(ctx, ref); err == nil && ws != nil {
		return ws.ID, nil
	} else if err != nil && !errors.Is(err, models.ErrNotFound) {
		return "", err
	}
	if ws, err := st.GetWorkspaceByName(ctx, ref); err == nil && ws != nil {
		return ws.ID, nil
	} else if err != nil && !errors.Is(err, models.ErrNotFound) {
		return "", err
	}
	if wsID, ok := declared["ws_"+strings.ToLower(ref)]; ok {
		return wsID, nil
	}
	if ws, err := st.GetWorkspace(ctx, "ws_"+strings.ToLower(ref)); err == nil && ws != nil {
		return ws.ID, nil
	} else if err != nil && !errors.Is(err, models.ErrNotFound) {
		return "", err
	}
	return "", fmt.Errorf("declarative: workspace %q not found", ref)
}

type declarativeOfflineStore struct{ DeclarativeStore }

func (declarativeOfflineStore) GetWorkspace(context.Context, string) (*models.Workspace, error) {
	return nil, models.ErrNotFound
}
func (declarativeOfflineStore) GetWorkspaceByName(context.Context, string) (*models.Workspace, error) {
	return nil, models.ErrNotFound
}
func (declarativeOfflineStore) GetPolicy(context.Context, string) (*models.Policy, error) {
	return nil, models.ErrNotFound
}
func (declarativeOfflineStore) GetWorkspaceRoleByName(context.Context, string, string) (*models.WorkspaceRole, error) {
	return nil, models.ErrNotFound
}
func (declarativeOfflineStore) ListAlertChannels(context.Context, string) ([]models.AlertChannel, error) {
	return nil, nil
}
func (declarativeOfflineStore) ListAgentWakeups(context.Context, string) ([]models.AgentWakeup, error) {
	return nil, nil
}

func ValidateDeclarativeConfig(decl DeclarativeConfig, now time.Time) error {
	_, err := planDeclarativeSeeded(context.Background(), declarativeOfflineStore{}, decl, now, map[string]string{models.DefaultWorkspaceID: models.DefaultWorkspaceID, "default": models.DefaultWorkspaceID})
	return err
}

func loadPolicy(ctx context.Context, st DeclarativeStore, workspaceID string) (models.Policy, error) {
	policy, err := st.GetPolicy(ctx, workspaceID)
	if err == nil && policy != nil {
		return *policy, nil
	}
	if err != nil && !errors.Is(err, models.ErrNotFound) {
		return models.Policy{}, err
	}
	return models.DefaultPolicy(workspaceID), nil
}

func ApplyDeclarativePolicy(policy *models.Policy, spec *DeclarativePolicy, now time.Time) error {
	if err := applyEnum(&policy.MinAlertSeverity, spec.MinAlertSeverity, "min_alert_severity", func(v models.Severity) bool { return models.SeverityRank(v) != 0 }); err != nil {
		return err
	}
	if err := applyEnum(&policy.DefaultAlertSeverity, spec.DefaultAlertSeverity, "default_alert_severity", models.ValidAlertSeverity); err != nil {
		return err
	}
	for _, f := range [4]struct {
		dst, src *int
		name     string
	}{{&policy.AlertCooldownMinutes, spec.AlertCooldownMinutes, "alert_cooldown_minutes"}, {&policy.CertWarnDays, spec.CertWarnDays, "cert_warn_days"}, {&policy.CertHighDays, spec.CertHighDays, "cert_high_days"}, {&policy.HeartbeatOfflineMins, spec.HeartbeatOfflineMins, "heartbeat_offline_mins"}} {
		if f.src != nil {
			if *f.src < 0 {
				return fmt.Errorf("declarative policy: %s must be >= 0", f.name)
			}
			*f.dst = *f.src
		}
	}
	applyBool(&policy.EnableOSV, spec.EnableOSV)
	applyBool(&policy.FedRAMPMode, spec.FedRAMPMode)
	if err := applyEnum(&policy.ComplianceBaseline, spec.ComplianceBaseline, "compliance_baseline", models.ValidComplianceBaseline); err != nil {
		return err
	}
	if err := applyEnum(&policy.FapolicydPolicy, spec.FapolicydPolicy, "fapolicyd_policy", models.ValidFapolicydPolicy); err != nil {
		return err
	}
	if spec.RuntimeAllowlist != nil {
		validated, err := ebpf.ValidateRuntimeAllowlist(*spec.RuntimeAllowlist)
		if err != nil {
			return fmt.Errorf("declarative policy: invalid runtime_allowlist: %w", err)
		}
		policy.RuntimeAllowlist = validated
	}
	if spec.DefaultTriagePrompt != nil {
		prompt := strings.TrimSpace(*spec.DefaultTriagePrompt)
		if err := notification.ValidatePromptTemplate(prompt); err != nil {
			return fmt.Errorf("declarative policy: %w", err)
		}
		policy.DefaultTriagePrompt = prompt
	}
	if spec.CanaryPaths != nil {
		validated, err := ebpf.ValidateCanaryPaths(*spec.CanaryPaths)
		if err != nil {
			return fmt.Errorf("declarative policy: invalid canary_paths: %w", err)
		}
		policy.CanaryPaths = validated
	}
	applyBool(&policy.EnforceMinAlertSeverity, spec.EnforceMinAlertSeverity)
	applyBool(&policy.RequireSuppressionReason, spec.RequireSuppressionReason)
	if spec.AdditionalSensitivePorts != nil {
		policy.AdditionalSensitivePorts = append([]int(nil), (*spec.AdditionalSensitivePorts)...)
	}
	applyIntPtr(&policy.SSHFailedThreshold, spec.SSHFailedThreshold)
	applyIntPtr(&policy.SSHQuietHours, spec.SSHQuietHours)
	applyIntPtr(&policy.MaxSuppressionHours, spec.MaxSuppressionHours)
	applyIntPtr(&policy.VerificationFreshnessMinutes, spec.VerificationFreshnessMinutes)
	applyIntPtr(&policy.NotificationMaxAttempts, spec.NotificationMaxAttempts)
	applyIntPtr(&policy.NotificationRetrySeconds, spec.NotificationRetrySeconds)
	if spec.Storm != nil {
		storm := models.StormPolicy{WindowSeconds: notification.DefaultStormWindowSeconds, Threshold: notification.DefaultStormThreshold, PauseSeconds: notification.DefaultStormPauseSeconds}
		if policy.Storm != nil {
			storm = *policy.Storm
		}
		applyInt(&storm.WindowSeconds, spec.Storm.WindowSeconds)
		applyInt(&storm.Threshold, spec.Storm.Threshold)
		applyInt(&storm.PauseSeconds, spec.Storm.PauseSeconds)
		policy.Storm = &storm
	}
	if spec.ScanGate != nil {
		sg := notification.DefaultScanGatePolicy()
		if policy.ScanGate != nil {
			sg = *policy.ScanGate
			sg.Exceptions = slices.Clone(policy.ScanGate.Exceptions)
		}
		if spec.ScanGate.FailOn != nil {
			sg.FailOn = models.Severity(*spec.ScanGate.FailOn)
		}
		applyBool(&sg.FailOnKEV, spec.ScanGate.FailOnKEV)
		applyBool(&sg.FailOnUnknown, spec.ScanGate.FailOnUnknown)
		if spec.ScanGate.Exceptions != nil {
			sg.Exceptions = append([]models.ScanException{}, (*spec.ScanGate.Exceptions)...)
		}
		validated, err := notification.ValidateScanGatePolicyWithOptions(&sg, now, spec.ScanGate.Exceptions != nil)
		if err != nil {
			return fmt.Errorf("declarative policy: %w", err)
		}
		policy.ScanGate = validated
	}
	if spec.SLADays != nil {
		sla := notification.DefaultSLAPolicy()
		if policy.SLADays != nil {
			sla = *policy.SLADays
		}
		applyInt(&sla.KEV, spec.SLADays.KEV)
		applyInt(&sla.Critical, spec.SLADays.Critical)
		applyInt(&sla.High, spec.SLADays.High)
		applyInt(&sla.Medium, spec.SLADays.Medium)
		applyInt(&sla.Low, spec.SLADays.Low)
		applyInt(&sla.DueSoon, spec.SLADays.DueSoon)
		policy.SLADays = &sla
	}
	savedScanGate := policy.ScanGate
	policy.ScanGate = nil
	err := notification.ValidatePolicyOptions(&policy.PolicyOptions, now)
	policy.ScanGate = savedScanGate
	if err != nil {
		return fmt.Errorf("declarative policy: %w", err)
	}
	policy.UpdatedAt = time.Now().UTC()
	return nil
}

func intPtrCopy(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func applyInt(dst *int, src *int) {
	if src != nil {
		*dst = *src
	}
}

func applyIntPtr(dst **int, src *int) {
	if src != nil {
		*dst = intPtrCopy(src)
	}
}

func applyBool(dst *bool, src *bool) {
	if src != nil {
		*dst = *src
	}
}

func applyEnum[T ~string](dst *T, raw *string, name string, valid func(T) bool) error {
	if raw == nil {
		return nil
	}
	v := T(strings.ToLower(strings.TrimSpace(*raw)))
	if !valid(v) {
		return fmt.Errorf("declarative policy: invalid %s %q", name, *raw)
	}
	*dst = v
	return nil
}

func validAlertChannelType(t models.AlertChannelType) bool {
	return slices.Contains([]models.AlertChannelType{models.AlertChannelDiscord, models.AlertChannelSlack, models.AlertChannelTelegram, models.AlertChannelEmail, models.AlertChannelPagerDuty, models.AlertChannelWebhook}, t)
}

func findByName[T any](items []T, name func(*T) string, target string) *T {
	for i := range items {
		if strings.EqualFold(name(&items[i]), target) {
			return &items[i]
		}
	}
	return nil
}
func findAlertChannelByName(channels []models.AlertChannel, name string) *models.AlertChannel {
	return findByName(channels, func(c *models.AlertChannel) string { return c.Name }, name)
}
func findWakeupByName(items []models.AgentWakeup, name string) *models.AgentWakeup {
	return findByName(items, func(w *models.AgentWakeup) string { return w.Name }, name)
}

var declarativeSecretKeys = map[string]bool{"routing_key": true, "secret": true, "bot_token": true, "password": true, "auth_header": true, "webhook_url": true, "token": true, "bearer_token": true, "webhook_secret": true}

const declarativeUnresolvedEnv = secret.MaskedPrefix + "unresolved_env"

func IsDeclarativeUnresolvedEnv(v string) bool { return v == declarativeUnresolvedEnv }

func mergePreservingDeclarativeSecrets(incoming, existing map[string]string) map[string]string {
	merged := secret.MergeMasked(incoming, existing, IsDeclarativeSecretKey, 4, true, true)
	for k, v := range incoming {
		if IsDeclarativeSecretKey(k) && (v == declarativeUnresolvedEnv || (IsDeclarativeMasked(v) && existing[k] == "")) {
			merged[k] = v
		}
	}
	return merged
}

func IsDeclarativeSecretKey(key string) bool {
	return declarativeSecretKeys[strings.ToLower(strings.TrimSpace(key))]
}

func IsDeclarativeMasked(v string) bool {
	return v == secret.Masked || strings.HasPrefix(v, secret.MaskedPrefix)
}

var declarativeAlertURLFields = map[models.AlertChannelType]string{models.AlertChannelWebhook: "url", models.AlertChannelDiscord: "webhook_url", models.AlertChannelSlack: "webhook_url", models.AlertChannelTelegram: "api_base", models.AlertChannelPagerDuty: "endpoint"}

func validateDeclarativeAlertChannel(name string, chType models.AlertChannelType, cfg map[string]string) error {
	if secret.HasUnresolved(cfg, IsDeclarativeSecretKey) {
		return fmt.Errorf("declarative alert channel %q: config contains an unresolved masked secret", name)
	}
	if chType == models.AlertChannelWebhook {
		if err := secret.ValidateOptionalHMACSecret(fmt.Sprintf("declarative alert channel %q secret", name), cfg["secret"]); err != nil {
			return err
		}
	}
	if chType == models.AlertChannelEmail {
		if err := netutil.ValidateSMTPConfig(cfg["smtp_host"], cfg["smtp_port"], cfg["require_starttls"]); err != nil {
			return fmt.Errorf("declarative alert channel %q: %w", name, err)
		}
		return nil
	}
	field, ok := declarativeAlertURLFields[chType]
	if !ok {
		return nil
	}
	raw := strings.TrimSpace(cfg[field])
	if raw == "" || IsDeclarativeMasked(raw) {
		return nil
	}
	if _, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw); err != nil {
		return fmt.Errorf("declarative alert channel %q: invalid %s: %w", name, field, err)
	}
	return nil
}

func buildDeclarativeAlertChannel(ch DeclarativeAlertChannel, wsID string, policy models.Policy, existing *models.AlertChannel) (plannedChannel, error) {
	name := strings.TrimSpace(ch.Name)
	if name == "" {
		return plannedChannel{}, errors.New("declarative alert channel: name is required")
	}
	channelType := models.AlertChannelType(strings.ToLower(strings.TrimSpace(ch.Type)))
	if !validAlertChannelType(channelType) {
		return plannedChannel{}, fmt.Errorf("declarative alert channel %q: invalid type %q", name, ch.Type)
	}
	severity := models.Severity(strings.ToLower(strings.TrimSpace(ch.MinSeverity)))
	if severity == "" {
		severity = policy.EffectiveDefaultAlertSeverity()
		if existing != nil && existing.MinSeverity != "" {
			severity = existing.MinSeverity
		}
	}
	if models.SeverityRank(severity) == 0 {
		return plannedChannel{}, fmt.Errorf("declarative alert channel %q: invalid min_severity %q", name, ch.MinSeverity)
	}
	enabled := pick(ch.Enabled, existing, func(e *models.AlertChannel) bool { return e.Enabled }, true)
	cfg := maps.Clone(ch.Config)
	var existingRoute models.RouteOptions
	if existing != nil {
		cfg = mergePreservingDeclarativeSecrets(cfg, existing.Config)
		existingRoute = existing.RouteOptions
	}
	if err := validateDeclarativeAlertChannel(name, channelType, cfg); err != nil {
		return plannedChannel{}, err
	}
	opts := declarativeRouteOptions(existingRoute, ch.HostTags, ch.Categories, ch.TimeoutSeconds, ch.PayloadMode)
	if err := notification.ValidateAlertRouteOptions(channelType, &opts); err != nil {
		return plannedChannel{}, fmt.Errorf("declarative alert channel %q: %w", name, err)
	}
	cooldown := intPtrCopy(ch.CooldownMinutes)
	if cooldown == nil && existing != nil {
		cooldown = intPtrCopy(existing.CooldownMinutes)
	}
	if err := notification.ValidateAlertCooldown(cooldown); err != nil {
		return plannedChannel{}, fmt.Errorf("declarative alert channel %q: %w", name, err)
	}
	if existing != nil && existing.RouteOptions.HasUpdate() && cooldown == nil && !opts.HasUpdate() {
		opts.ClearRouteOptions = true
	}
	return plannedChannel{workspaceID: wsID, name: name, channelType: channelType, enabled: enabled, minSeverity: severity, config: cfg, routeOptions: opts, cooldownMinutes: cooldown, existing: existing}, nil
}
func declarativeRouteOptions(existing models.RouteOptions, hostTags *map[string]string, categories *[]models.FindingCategory, timeoutSeconds *int, payloadMode *string) models.RouteOptions {
	opts := models.RouteOptions{PayloadMode: existing.PayloadMode, TimeoutSeconds: intPtrCopy(existing.TimeoutSeconds), HostTags: maps.Clone(existing.HostTags), Categories: slices.Clone(existing.Categories)}
	if hostTags != nil {
		opts.HostTags = maps.Clone(*hostTags)
		if *hostTags == nil {
			opts.HostTags = map[string]string{}
		}
	}
	if categories != nil {
		opts.Categories = append([]models.FindingCategory{}, (*categories)...)
	}
	if timeoutSeconds != nil {
		opts.TimeoutSeconds = intPtrCopy(timeoutSeconds)
	}
	if payloadMode != nil {
		opts.PayloadMode = *payloadMode
	}
	return opts
}

const (
	declarativeDefaultCooldownMinutes = 30
	declarativeDefaultMaxPerHour      = 10
)

var declarativeDefaultEvents = []string{models.WakeupEventRuntimeDetection, models.WakeupEventAttackPath, models.WakeupEventFIMChange, models.WakeupEventKEVCVE, models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike, models.WakeupEventFindingOpened}

func validateDeclarativeWakeup(w *models.AgentWakeup) error {
	if w == nil {
		return errors.New("wakeup is required")
	}
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return errors.New("wakeup: name is required")
	}
	w.TargetType = models.WakeupTargetType(strings.ToLower(strings.TrimSpace(string(w.TargetType))))
	if !slices.Contains([]models.WakeupTargetType{models.WakeupTargetOpenClaw, models.WakeupTargetHermes, models.WakeupTargetAgentWebhook}, w.TargetType) {
		return fmt.Errorf("wakeup: invalid target_type %q", w.TargetType)
	}
	if err := notification.ValidateWakeupOpenClawMCPToken(w.TargetType, w.IncludeMCPToken); err != nil {
		return err
	}

	w.MinSeverity = models.Severity(strings.ToLower(strings.TrimSpace(string(w.MinSeverity))))
	if w.MinSeverity == "" {
		w.MinSeverity = models.SeverityHigh
	}
	if models.SeverityRank(w.MinSeverity) == 0 {
		return fmt.Errorf("wakeup: invalid min_severity %q", w.MinSeverity)
	}

	if len(w.Events) == 0 {
		w.Events = slices.Clone(declarativeDefaultEvents)
	} else {
		events := make([]string, 0, len(w.Events))
		for _, raw := range w.Events {
			ev := strings.ToLower(strings.TrimSpace(raw))
			if !slices.Contains(declarativeDefaultEvents, ev) {
				return fmt.Errorf("wakeup: invalid event %q", raw)
			}
			if !slices.Contains(events, ev) {
				events = append(events, ev)
			}
		}
		w.Events = events
	}

	if w.CooldownMinutes < 0 {
		return errors.New("wakeup: cooldown_minutes must be >= 0")
	}
	if w.MaxPerHour < 0 {
		return errors.New("wakeup: max_per_hour must be >= 0")
	}

	if w.Config == nil {
		w.Config = map[string]string{}
	}
	if secret.HasUnresolved(w.Config, IsDeclarativeSecretKey) {
		return errors.New("wakeup: config contains an unresolved masked secret")
	}
	for _, key := range []string{"secret", "webhook_secret"} {
		if raw := w.Config[key]; raw != "" {
			trimmed := strings.TrimSpace(raw)
			if err := secret.ValidateOptionalHMACSecret(fmt.Sprintf("wakeup %q %s", w.Name, key), trimmed); err != nil {
				return err
			}
			w.Config[key] = trimmed
		}
	}
	rawURL := strings.TrimSpace(w.Config["url"])
	if rawURL == "" {
		return errors.New("wakeup: config.url is required")
	}
	parsed, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(rawURL)
	if err != nil {
		return fmt.Errorf("wakeup: %w", err)
	}
	if w.IncludeMCPToken {
		if err := notification.ValidateWakeupTokenDeliveryURL(rawURL); err != nil {
			return err
		}
	}
	w.Config["url"] = rawURL
	if err := notification.ValidatePromptTemplate(strings.TrimSpace(w.Config["prompt_template"])); err != nil {
		return fmt.Errorf("wakeup: %w", err)
	}

	if w.TargetType == models.WakeupTargetOpenClaw {
		endpointMode := strings.ToLower(strings.TrimSpace(w.Config["endpoint_mode"]))
		if endpointMode != "" && endpointMode != "agent" && endpointMode != "wake" {
			return fmt.Errorf("wakeup: invalid endpoint_mode %q", endpointMode)
		}
		wakeMode := strings.ToLower(strings.TrimSpace(w.Config["wake_mode"]))
		if wakeMode != "" && wakeMode != "now" && wakeMode != "next-heartbeat" {
			return fmt.Errorf("wakeup: invalid wake_mode %q", wakeMode)
		}
		w.Config["url"] = normalizeDeclarativeOpenClawURL(parsed, endpointMode)
	}
	if err := notification.ValidateWakeupRouteOptions(w.TargetType, &w.RouteOptions); err != nil {
		return err
	}
	return nil
}

func pick[T any, E any](v *T, existing *E, get func(*E) T, def T) T {
	if v != nil {
		return *v
	}
	if existing != nil {
		return get(existing)
	}
	return def
}
func buildDeclarativeWakeup(w DeclarativeWakeup, wsID string, policy models.Policy, existing *models.AgentWakeup) (plannedWakeup, error) {
	name := strings.TrimSpace(w.Name)
	if name == "" {
		return plannedWakeup{}, errors.New("declarative wakeup: name is required")
	}
	enabled := pick(w.Enabled, existing, func(e *models.AgentWakeup) bool { return e.Enabled }, true)
	minSeverity := models.Severity(strings.ToLower(strings.TrimSpace(w.MinSeverity)))
	if minSeverity == "" && existing != nil {
		minSeverity = existing.MinSeverity
	}
	if minSeverity == "" {
		minSeverity = policy.EffectiveDefaultAlertSeverity()
	}
	cooldown := pick(w.CooldownMinutes, existing, func(e *models.AgentWakeup) int { return e.CooldownMinutes }, declarativeDefaultCooldownMinutes)
	maxPerHour := pick(w.MaxPerHour, existing, func(e *models.AgentWakeup) int { return e.MaxPerHour }, declarativeDefaultMaxPerHour)
	includeMCPToken := pick(w.IncludeMCPToken, existing, func(e *models.AgentWakeup) bool { return e.IncludeMCPToken }, false)
	repeatMode := strings.ToLower(strings.TrimSpace(w.RepeatMode))
	if repeatMode == "" && existing != nil {
		repeatMode = existing.RepeatMode
	}
	if repeatMode == "" {
		repeatMode = models.WakeupRepeatCooldown
	}
	if repeatMode != models.WakeupRepeatCooldown && repeatMode != models.WakeupRepeatOnce {
		return plannedWakeup{}, fmt.Errorf("declarative wakeup %q: invalid repeat_mode %q", name, w.RepeatMode)
	}
	events := append([]string(nil), w.Events...)
	if w.Events == nil && existing != nil {
		events = append([]string(nil), existing.Events...)
	}
	cfg := maps.Clone(w.Config)
	var existingRoute models.RouteOptions
	if existing != nil {
		cfg = mergePreservingDeclarativeSecrets(cfg, existing.Config)
		existingRoute = existing.RouteOptions
	}
	model := models.AgentWakeup{WorkspaceID: wsID, Name: name, TargetType: models.WakeupTargetType(strings.ToLower(strings.TrimSpace(w.TargetType))), Enabled: enabled, MinSeverity: minSeverity, Events: events, CooldownMinutes: cooldown, MaxPerHour: maxPerHour, IncludeMCPToken: includeMCPToken, RepeatMode: repeatMode, Config: cfg}
	if w.IncludeMCPToken == nil && existing != nil {
		model.DelegatedByType, model.DelegatedByUserID, model.DelegatedByKeyID = existing.DelegatedByType, existing.DelegatedByUserID, existing.DelegatedByKeyID
		model.DelegatedPerms = append([]string(nil), existing.DelegatedPerms...)
	} else if includeMCPToken {
		model.DelegatedByType, model.DelegatedPerms = models.WakeupDelegatorDeclarative, models.ReadOnlyPermissions()
	}
	model.RouteOptions = declarativeRouteOptions(existingRoute, w.HostTags, w.Categories, w.TimeoutSeconds, w.PayloadMode)
	if err := validateDeclarativeWakeup(&model); err != nil {
		return plannedWakeup{}, err
	}
	if existing != nil && existing.RouteOptions.HasUpdate() && !model.RouteOptions.HasUpdate() {
		model.ClearRouteOptions = true
	}
	return plannedWakeup{model: model, existing: existing}, nil
}

func normalizeDeclarativeOpenClawURL(u *url.URL, endpointMode string) string {
	if u == nil {
		return ""
	}
	clone := *u
	if clone.Path == "" || clone.Path == "/" {
		clone.Path = map[bool]string{true: "/hooks/wake", false: "/hooks/agent"}[endpointMode == "wake"]
	}
	return clone.String()
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	if out := strings.Trim(b.String(), "-"); out != "" {
		return out
	}
	return "workspace"
}

func declarativeEmpty(c DeclarativeConfig) bool {
	return len(c.Workspaces)+len(c.Roles)+len(c.AlertChannels)+len(c.Wakeups) == 0
}

var expandDeclarative = ExpandDeclarative

func ExpandDeclarative(d *DeclarativeConfig) {
	for i := range d.Workspaces {
		ws := &d.Workspaces[i]
		expandEnvFields(&ws.ID, &ws.Slug, &ws.Name)
		if p := ws.Policy; p != nil {
			expandEnvFields(p.MinAlertSeverity, p.DefaultAlertSeverity, p.ComplianceBaseline, p.FapolicydPolicy, p.DefaultTriagePrompt)
			expandStringList(p.RuntimeAllowlist)
			expandStringList(p.CanaryPaths)
			if sg := p.ScanGate; sg != nil {
				expandEnvFields(sg.FailOn)
				if sg.Exceptions != nil {
					for j := range *sg.Exceptions {
						ex := &(*sg.Exceptions)[j]
						expandEnvFields(&ex.ID, &ex.RuleID, &ex.PackageName, &ex.Ecosystem, &ex.Reason)
					}
				}
			}
		}
	}
	for i := range d.Roles {
		role := &d.Roles[i]
		expandEnvFields(&role.Workspace, &role.Name, &role.Description)
		expandStringList(&role.Permissions)
	}
	for i := range d.AlertChannels {
		ch := &d.AlertChannels[i]
		expandEnvFields(&ch.Workspace, &ch.Name, &ch.Type, &ch.MinSeverity, ch.PayloadMode)
		ch.Config = expandDeclarativeMap(ch.Config, true)
		if ch.HostTags != nil {
			*ch.HostTags = expandDeclarativeMap(*ch.HostTags, false)
		}
	}
	for i := range d.Wakeups {
		w := &d.Wakeups[i]
		expandEnvFields(&w.Workspace, &w.Name, &w.TargetType, &w.MinSeverity, &w.RepeatMode, w.PayloadMode)
		expandStringList(&w.Events)
		w.Config = expandDeclarativeMap(w.Config, true)
		if w.HostTags != nil {
			*w.HostTags = expandDeclarativeMap(*w.HostTags, false)
		}
	}
}

func expandEnvFields(fields ...*string) {
	for _, field := range fields {
		if field != nil {
			*field = ExpandEnvVars(*field)
		}
	}
}
func expandStringList(list *[]string) {
	if list != nil {
		for i := range *list {
			(*list)[i] = ExpandEnvVars((*list)[i])
		}
	}
}

func expandDeclarativeMap(in map[string]string, secretKeys bool) map[string]string {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		key := ExpandEnvVars(k)
		if secretKeys && IsDeclarativeSecretKey(key) && hasUnsetSecretEnvRef(v) {
			out[key] = declarativeUnresolvedEnv
			continue
		}
		out[key] = ExpandEnvVars(v)
	}
	return out
}

func hasUnsetSecretEnvRef(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) || (s[i+1] != '$' && s[i+1] != '{') {
			continue
		}
		if s[i+1] == '$' {
			i++
			continue
		}
		end := expandEnvVarEnd(s, i+2)
		if end < 0 {
			continue
		}
		name, fallback, hasFallback := strings.Cut(s[i+2:end], ":-")
		val, ok := os.LookupEnv(name)
		if !ok || (hasFallback && val == "") {
			if !hasFallback || fallback == "" || hasUnsetSecretEnvRef(fallback) {
				return true
			}
		}
		i = end
	}
	return false
}
