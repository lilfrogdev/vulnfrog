package config

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
	UpsertWebhook(ctx context.Context, webhook models.Webhook) error
	ListWebhooks(ctx context.Context, workspaceID string) ([]models.Webhook, error)
}
type DeclarativeConfig struct {
	Workspaces []DeclarativeWorkspace `yaml:"workspaces" json:"workspaces"`
	Roles      []DeclarativeRole      `yaml:"roles" json:"roles"`
	Webhooks   []DeclarativeWebhook   `yaml:"webhooks,omitempty" json:"webhooks,omitempty"`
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
	RuntimeExceptions            *[]models.RuntimeException `yaml:"runtime_exceptions,omitempty" json:"runtime_exceptions,omitempty"`
	AllowKnownProviderAgents     *bool                      `yaml:"allow_known_provider_agents,omitempty" json:"allow_known_provider_agents,omitempty"`
}
type DeclarativeRole struct {
	Workspace   string   `yaml:"workspace" json:"workspace"`
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Permissions []string `yaml:"permissions" json:"permissions"`
}
type DeclarativeWebhook struct {
	Workspace       string                           `yaml:"workspace" json:"workspace"`
	Name            string                           `yaml:"name" json:"name"`
	URL             string                           `yaml:"url" json:"url"`
	Enabled         *bool                            `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	PayloadFormat   string                           `yaml:"payload_format,omitempty" json:"payload_format,omitempty"`
	SigningSecret   string                           `yaml:"signing_secret,omitempty" json:"signing_secret,omitempty"`
	Headers         map[string]string                `yaml:"headers,omitempty" json:"headers,omitempty"`
	MinSeverity     string                           `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`
	Events          []string                         `yaml:"events,omitempty" json:"events,omitempty"`
	CooldownMinutes *int                             `yaml:"cooldown_minutes,omitempty" json:"cooldown_minutes,omitempty"`
	MaxPerHour      *int                             `yaml:"max_per_hour,omitempty" json:"max_per_hour,omitempty"`
	RepeatMode      string                           `yaml:"repeat_mode,omitempty" json:"repeat_mode,omitempty"`
	IncludeMCPToken bool                             `yaml:"include_mcp_token,omitempty" json:"include_mcp_token,omitempty"`
	PromptTemplate  string                           `yaml:"prompt_template,omitempty" json:"prompt_template,omitempty"`
	RouteOptions    *models.NotificationRouteOptions `yaml:"route_options,omitempty" json:"route_options,omitempty"`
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
	WebhooksUpserted                  int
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
type plannedWebhook struct {
	model    models.Webhook
	existing *models.Webhook
}
type reconcilePlan struct {
	workspaces []plannedWorkspace
	roles      []plannedRole
	webhooks   []plannedWebhook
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
	for _, w := range plan.webhooks {
		model := w.model
		model.ID = id.New("whk")
		if w.existing != nil {
			model.ID = w.existing.ID
			model.CreatedAt = w.existing.CreatedAt
		}
		model.UpdatedAt = time.Now().UTC()
		if err := st.UpsertWebhook(ctx, model); err != nil {
			return rollback(err)
		}
		report.WebhooksUpserted++
		report.Actions = append(report.Actions, DeclarativeAuditAction{WorkspaceID: model.WorkspaceID, Action: "webhook.upsert", ResourceType: "webhook", ResourceID: model.ID, Message: fmt.Sprintf("upserted webhook %q", model.Name)})
	}
	return report, nil
}
func planDeclarative(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig) (*reconcilePlan, error) {
	return planDeclarativeSeeded(ctx, st, decl, time.Now().UTC(), nil, false)
}
func planDeclarativeSeeded(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig, now time.Time, seed map[string]string, allowMasked bool) (*reconcilePlan, error) {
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

	for _, w := range decl.Webhooks {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, w.Workspace, declared)
		if err != nil {
			return nil, err
		}
		wName := strings.TrimSpace(w.Name)
		if err := markDeclared("webhook", wsID, wName); err != nil {
			return nil, err
		}
		existingWebhooks, err := st.ListWebhooks(ctx, wsID)
		if err != nil {
			return nil, err
		}
		policy, err := policyFor(wsID)
		if err != nil {
			return nil, err
		}
		planned, err := buildDeclarativeWebhook(w, wsID, policy, findWebhookByName(existingWebhooks, wName), allowMasked)
		if err != nil {
			return nil, err
		}
		plan.webhooks = append(plan.webhooks, planned)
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
func (declarativeOfflineStore) ListWebhooks(context.Context, string) ([]models.Webhook, error) {
	return nil, nil
}

func ValidateDeclarativeConfig(decl DeclarativeConfig, now time.Time) error {
	_, err := planDeclarativeSeeded(context.Background(), declarativeOfflineStore{}, decl, now, map[string]string{models.DefaultWorkspaceID: models.DefaultWorkspaceID, "default": models.DefaultWorkspaceID}, true)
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
	if spec.AllowKnownProviderAgents != nil {
		v := *spec.AllowKnownProviderAgents
		policy.AllowKnownProviderAgents = &v
	}
	if spec.RuntimeExceptions != nil {
		if len(*spec.RuntimeExceptions) == 0 {
			policy.RuntimeExceptions = nil
		} else {
			validated, err := ebpf.ValidateRuntimeExceptions(*spec.RuntimeExceptions, policy.MaxSuppressionHours, now)
			if err != nil {
				return fmt.Errorf("declarative policy: %w", err)
			}
			policy.RuntimeExceptions = validated
		}
	} else if spec.MaxSuppressionHours != nil {
		if err := ebpf.ValidateExistingRuntimeExceptionsForMaxHours(policy.RuntimeExceptions, policy.MaxSuppressionHours, now); err != nil {
			return fmt.Errorf("declarative policy: %w", err)
		}
	}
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

func findByName[T any](items []T, name func(*T) string, target string) *T {
	for i := range items {
		if strings.EqualFold(name(&items[i]), target) {
			return &items[i]
		}
	}
	return nil
}
func findWebhookByName(items []models.Webhook, name string) *models.Webhook {
	return findByName(items, func(w *models.Webhook) string { return w.Name }, name)
}

var declarativeSecretKeys = map[string]bool{"routing_key": true, "secret": true, "bot_token": true, "password": true, "auth_header": true, "webhook_url": true, "token": true, "bearer_token": true, "webhook_secret": true}

const declarativeUnresolvedEnv = secret.MaskedPrefix + "unresolved_env"

func IsDeclarativeUnresolvedEnv(v string) bool { return v == declarativeUnresolvedEnv }

func IsDeclarativeSecretKey(key string) bool {
	return declarativeSecretKeys[strings.ToLower(strings.TrimSpace(key))]
}

func IsDeclarativeMasked(v string) bool {
	return v == secret.Masked || strings.HasPrefix(v, secret.MaskedPrefix)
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

func preserveEmptySensitiveHeaders(incoming, existing map[string]string) map[string]string {
	if incoming == nil {
		return nil
	}
	existingLower := make(map[string]string, len(existing))
	for k, v := range existing {
		existingLower[strings.ToLower(strings.TrimSpace(k))] = v
	}
	out := maps.Clone(incoming)
	for k, v := range out {
		if notification.IsSensitiveWebhookHeader(k) && v == "" {
			if prev, ok := existingLower[strings.ToLower(strings.TrimSpace(k))]; ok {
				out[k] = prev
			}
		}
	}
	return out
}

func declarativeWebhookRouteOptions(existing models.RouteOptions, spec *models.NotificationRouteOptions) models.RouteOptions {
	opts := models.RouteOptions{PayloadMode: existing.PayloadMode, TimeoutSeconds: intPtrCopy(existing.TimeoutSeconds), HostTags: maps.Clone(existing.HostTags), Categories: slices.Clone(existing.Categories)}
	if spec == nil {
		return opts
	}
	if spec.HostTags != nil {
		opts.HostTags = maps.Clone(spec.HostTags)
		if opts.HostTags == nil {
			opts.HostTags = map[string]string{}
		}
	}
	if spec.Categories != nil {
		opts.Categories = append([]models.FindingCategory{}, spec.Categories...)
	}
	if spec.TimeoutSeconds != nil {
		opts.TimeoutSeconds = intPtrCopy(spec.TimeoutSeconds)
	}
	if mode := strings.TrimSpace(spec.PayloadMode); mode != "" {
		opts.PayloadMode = mode
	}
	return opts
}

func buildDeclarativeWebhook(w DeclarativeWebhook, wsID string, policy models.Policy, existing *models.Webhook, allowMasked bool) (plannedWebhook, error) {
	name := strings.TrimSpace(w.Name)
	if name == "" {
		return plannedWebhook{}, errors.New("declarative webhook: name is required")
	}
	model := models.Webhook{
		WorkspaceID:     wsID,
		Name:            name,
		URL:             strings.TrimSpace(w.URL),
		Enabled:         pick(w.Enabled, existing, func(e *models.Webhook) bool { return e.Enabled }, true),
		PayloadFormat:   models.WebhookPayloadFormat(strings.ToLower(strings.TrimSpace(w.PayloadFormat))),
		SigningSecret:   strings.TrimSpace(w.SigningSecret),
		Headers:         maps.Clone(w.Headers),
		MinSeverity:     models.Severity(strings.ToLower(strings.TrimSpace(w.MinSeverity))),
		Events:          append([]string(nil), w.Events...),
		CooldownMinutes: pick(w.CooldownMinutes, existing, func(e *models.Webhook) int { return e.CooldownMinutes }, notification.DefaultWebhookCooldownMinutes),
		MaxPerHour:      pick(w.MaxPerHour, existing, func(e *models.Webhook) int { return e.MaxPerHour }, notification.DefaultWebhookMaxPerHour),
		RepeatMode:      strings.ToLower(strings.TrimSpace(w.RepeatMode)),
		IncludeMCPToken: w.IncludeMCPToken,
		PromptTemplate:  strings.TrimSpace(w.PromptTemplate),
	}
	for k, v := range model.Headers {
		if notification.IsSensitiveWebhookHeader(k) {
			model.Headers[k] = strings.TrimSpace(v)
		}
	}
	var existingRoute models.RouteOptions
	if existing != nil {
		if model.PayloadFormat == "" {
			model.PayloadFormat = existing.PayloadFormat
		}
		if model.MinSeverity == "" {
			model.MinSeverity = existing.MinSeverity
		}
		if model.SigningSecret == "" {
			model.SigningSecret = existing.SigningSecret
		}
		model.Headers = preserveEmptySensitiveHeaders(model.Headers, existing.Headers)
		if model.RepeatMode == "" {
			model.RepeatMode = existing.RepeatMode
		}
		if model.PromptTemplate == "" {
			model.PromptTemplate = existing.PromptTemplate
		}
		if w.Events == nil {
			model.Events = slices.Clone(existing.Events)
		}
		existingRoute = existing.RouteOptions
		model = notification.MergeMaskedWebhookSecrets(model, *existing)
	}
	model.RouteOptions = declarativeWebhookRouteOptions(existingRoute, w.RouteOptions)
	if model.IncludeMCPToken {
		model.DelegatedByType = models.WebhookDelegatorDeclarative
		model.DelegatedPerms = models.ReadOnlyPermissions()
	}
	if hasUnresolvedDeclarativeWebhookSecrets(model) {
		return plannedWebhook{}, fmt.Errorf("declarative webhook %q: contains an unresolved masked secret", name)
	}
	target := &model
	if allowMasked && existing == nil && hasMaskedDeclarativeWebhookSecrets(model) {
		check := model
		if IsDeclarativeMasked(check.SigningSecret) {
			check.SigningSecret = strings.Repeat("x", secret.MinHMACSecretBytes)
		}
		if len(model.Headers) > 0 {
			check.Headers = maps.Clone(model.Headers)
			for k, v := range check.Headers {
				if notification.IsSensitiveWebhookHeader(k) && IsDeclarativeMasked(v) {
					check.Headers[k] = "masked"
				}
			}
		}
		target = &check
	}
	if err := notification.ValidateWebhookWithDefault(target, policy.EffectiveDefaultAlertSeverity()); err != nil {
		return plannedWebhook{}, fmt.Errorf("declarative webhook %q: %w", name, err)
	}
	if existing != nil && existing.RouteOptions.HasUpdate() && !model.RouteOptions.HasUpdate() {
		model.ClearRouteOptions = true
	}
	return plannedWebhook{model: model, existing: existing}, nil
}

func hasUnresolvedDeclarativeWebhookSecrets(w models.Webhook) bool {
	if strings.Contains(w.SigningSecret, declarativeUnresolvedEnv) || strings.Contains(w.URL, declarativeUnresolvedEnv) {
		return true
	}
	for _, v := range w.Headers {
		if strings.Contains(v, declarativeUnresolvedEnv) {
			return true
		}
	}
	return false
}

func hasMaskedDeclarativeWebhookSecrets(w models.Webhook) bool {
	if IsDeclarativeMasked(w.SigningSecret) {
		return true
	}
	for k, v := range w.Headers {
		if notification.IsSensitiveWebhookHeader(k) && IsDeclarativeMasked(v) {
			return true
		}
	}
	return false
}

func ExportDeclarativeWebhook(w models.Webhook) DeclarativeWebhook {
	masked := notification.MaskWebhookSecrets(w)
	enabled, cooldown, maxPerHour := masked.Enabled, masked.CooldownMinutes, masked.MaxPerHour
	out := DeclarativeWebhook{
		Workspace:       masked.WorkspaceID,
		Name:            masked.Name,
		URL:             masked.URL,
		Enabled:         &enabled,
		PayloadFormat:   string(masked.PayloadFormat),
		SigningSecret:   masked.SigningSecretMasked,
		Headers:         maps.Clone(masked.Headers),
		MinSeverity:     string(masked.MinSeverity),
		Events:          slices.Clone(masked.Events),
		CooldownMinutes: &cooldown,
		MaxPerHour:      &maxPerHour,
		RepeatMode:      masked.RepeatMode,
		IncludeMCPToken: masked.IncludeMCPToken,
		PromptTemplate:  masked.PromptTemplate,
	}
	if masked.RouteOptions.HasUpdate() {
		route := masked.RouteOptions
		out.RouteOptions = &route
	}
	return out
}

func ExportDeclarativeConfig(decl DeclarativeConfig) DeclarativeConfig {
	out := decl
	if len(decl.Webhooks) == 0 {
		return out
	}
	out.Webhooks = make([]DeclarativeWebhook, len(decl.Webhooks))
	for i, w := range decl.Webhooks {
		masked := notification.MaskWebhookSecrets(models.Webhook{URL: w.URL, SigningSecret: w.SigningSecret, Headers: w.Headers})
		clone := w
		clone.URL, clone.SigningSecret, clone.Headers = masked.URL, masked.SigningSecretMasked, maps.Clone(masked.Headers)
		if w.Enabled != nil {
			v := *w.Enabled
			clone.Enabled = &v
		}
		if w.CooldownMinutes != nil {
			v := *w.CooldownMinutes
			clone.CooldownMinutes = &v
		}
		if w.MaxPerHour != nil {
			v := *w.MaxPerHour
			clone.MaxPerHour = &v
		}
		clone.Events = slices.Clone(w.Events)
		if w.RouteOptions != nil {
			route := *w.RouteOptions
			clone.RouteOptions = &route
		}
		out.Webhooks[i] = clone
	}
	return out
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
	return len(c.Workspaces)+len(c.Roles)+len(c.Webhooks) == 0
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
			if p.RuntimeExceptions != nil {
				for j := range *p.RuntimeExceptions {
					ex := &(*p.RuntimeExceptions)[j]
					expandEnvFields(&ex.ID, &ex.RuleID, &ex.ExeGlob, &ex.ArgsExact, &ex.ParentExe, &ex.CgroupUnit, &ex.Reason)
					expandStringList(&ex.HostIDs)
					if len(ex.HostTags) > 0 {
						ex.HostTags = expandDeclarativeMap(ex.HostTags, false)
					}
				}
			}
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
	for i := range d.Webhooks {
		w := &d.Webhooks[i]
		expandEnvFields(&w.Workspace, &w.Name, &w.PayloadFormat, &w.MinSeverity, &w.RepeatMode, &w.PromptTemplate)
		expandStringList(&w.Events)
		w.URL = expandDeclarativeSecretString(w.URL)
		w.SigningSecret = expandDeclarativeSecretString(w.SigningSecret)
		w.Headers = expandDeclarativeHeaders(w.Headers)
		if w.RouteOptions != nil {
			if w.RouteOptions.HostTags != nil {
				w.RouteOptions.HostTags = expandDeclarativeMap(w.RouteOptions.HostTags, false)
			}
			w.RouteOptions.PayloadMode = ExpandEnvVars(w.RouteOptions.PayloadMode)
		}
	}
}

func expandDeclarativeSecretString(s string) string {
	if s == "" {
		return s
	}
	if hasUnsetSecretEnvRef(s) {
		return declarativeUnresolvedEnv
	}
	return ExpandEnvVars(s)
}

func expandDeclarativeHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		key := ExpandEnvVars(k)
		if notification.IsSensitiveWebhookHeader(key) && hasUnsetSecretEnvRef(v) {
			out[key] = declarativeUnresolvedEnv
			continue
		}
		out[key] = ExpandEnvVars(v)
	}
	return out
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
