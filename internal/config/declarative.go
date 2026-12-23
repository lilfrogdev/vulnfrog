package config

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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
	Workspaces    []DeclarativeWorkspace    `yaml:"workspaces"`
	Roles         []DeclarativeRole         `yaml:"roles"`
	AlertChannels []DeclarativeAlertChannel `yaml:"alert_channels"`
	Wakeups       []DeclarativeWakeup       `yaml:"wakeups"`
}

type DeclarativeWorkspace struct {
	ID     string             `yaml:"id"`
	Slug   string             `yaml:"slug"`
	Name   string             `yaml:"name"`
	Policy *DeclarativePolicy `yaml:"policy"`
}

type DeclarativePolicy struct {
	MinAlertSeverity     *string   `yaml:"min_alert_severity"`
	DefaultAlertSeverity *string   `yaml:"default_alert_severity"`
	AlertCooldownMinutes *int      `yaml:"alert_cooldown_minutes"`
	CertWarnDays         *int      `yaml:"cert_warn_days"`
	CertHighDays         *int      `yaml:"cert_high_days"`
	HeartbeatOfflineMins *int      `yaml:"heartbeat_offline_mins"`
	EnableOSV            *bool     `yaml:"enable_osv"`
	FedRAMPMode          *bool     `yaml:"fedramp_mode"`
	ComplianceBaseline   *string   `yaml:"compliance_baseline"`
	FapolicydPolicy      *string   `yaml:"fapolicyd_policy"`
	RuntimeAllowlist     *[]string `yaml:"runtime_allowlist"`
	DefaultTriagePrompt  *string   `yaml:"default_triage_prompt"`
	CanaryPaths          *[]string `yaml:"canary_paths"`
}

type DeclarativeRole struct {
	Workspace   string   `yaml:"workspace"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Permissions []string `yaml:"permissions"`
}

type DeclarativeAlertChannel struct {
	Workspace   string            `yaml:"workspace"`
	Name        string            `yaml:"name"`
	Type        string            `yaml:"type"`
	Enabled     *bool             `yaml:"enabled"`
	MinSeverity string            `yaml:"min_severity"`
	Config      map[string]string `yaml:"config"`
}

type DeclarativeWakeup struct {
	Workspace       string            `yaml:"workspace"`
	Name            string            `yaml:"name"`
	TargetType      string            `yaml:"target_type"`
	Enabled         *bool             `yaml:"enabled"`
	MinSeverity     string            `yaml:"min_severity"`
	Events          []string          `yaml:"events"`
	CooldownMinutes *int              `yaml:"cooldown_minutes"`
	MaxPerHour      *int              `yaml:"max_per_hour"`
	IncludeMCPToken *bool             `yaml:"include_mcp_token"`
	RepeatMode      string            `yaml:"repeat_mode"`
	Config          map[string]string `yaml:"config"`
}

type DeclarativeAuditAction struct {
	WorkspaceID  string
	Action       string
	ResourceType string
	ResourceID   string
	Message      string
}

type ReconcileReport struct {
	WorkspacesEnsured     int
	PoliciesApplied       int
	RolesReconciled       int
	AlertChannelsUpserted int
	WakeupsUpserted       int
	Actions               []DeclarativeAuditAction
}

var declarativeSlugRE = regexp.MustCompile(`^[a-z0-9_-]+$`)

type plannedWorkspace struct {
	id     string
	name   string
	policy *models.Policy
}

type plannedRole struct {
	workspaceID string
	name        string
	description string
	permissions []string
	existing    *models.WorkspaceRole
}

type plannedChannel struct {
	workspaceID string
	name        string
	channelType models.AlertChannelType
	enabled     bool
	minSeverity models.Severity
	config      map[string]string
	existing    *models.AlertChannel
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

	for _, ws := range plan.workspaces {
		if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws.id, Name: ws.name}); err != nil {
			return report, err
		}
		report.WorkspacesEnsured++
		report.Actions = append(report.Actions, DeclarativeAuditAction{
			WorkspaceID:  ws.id,
			Action:       "workspace.ensure",
			ResourceType: "workspace",
			ResourceID:   ws.id,
			Message:      fmt.Sprintf("ensured workspace %q", ws.name),
		})
		if ws.policy != nil {
			if err := st.UpsertPolicy(ctx, *ws.policy); err != nil {
				return report, err
			}
			report.PoliciesApplied++
			report.Actions = append(report.Actions, DeclarativeAuditAction{
				WorkspaceID:  ws.id,
				Action:       "policy.update",
				ResourceType: "policy",
				ResourceID:   ws.id,
				Message:      fmt.Sprintf("applied policy for workspace %q", ws.name),
			})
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
			err = st.UpdateWorkspaceRole(ctx, models.WorkspaceRole{
				ID:          role.existing.ID,
				WorkspaceID: role.workspaceID,
				Name:        role.name,
				Description: role.description,
				Permissions: role.permissions,
				CreatedAt:   role.existing.CreatedAt,
				UpdatedAt:   now,
			})
		} else {
			err = st.CreateWorkspaceRole(ctx, models.WorkspaceRole{
				ID:          roleID,
				WorkspaceID: role.workspaceID,
				Name:        role.name,
				Description: role.description,
				Permissions: role.permissions,
				CreatedAt:   now,
				UpdatedAt:   now,
			})
		}
		if err != nil {
			return report, err
		}
		report.RolesReconciled++
		report.Actions = append(report.Actions, DeclarativeAuditAction{
			WorkspaceID:  role.workspaceID,
			Action:       action,
			ResourceType: "role",
			ResourceID:   roleID,
			Message:      fmt.Sprintf("%s role %q", action, role.name),
		})
	}

	for _, ch := range plan.channels {
		var chID string
		var createdAt time.Time
		config := ch.config
		if ch.existing != nil {
			chID = ch.existing.ID
			createdAt = ch.existing.CreatedAt
			config = mergePreservingDeclarativeSecrets(config, ch.existing.Config)
		} else {
			chID = id.New("ach")
		}
		if err := st.UpsertAlertChannel(ctx, models.AlertChannel{
			ID:          chID,
			WorkspaceID: ch.workspaceID,
			Name:        ch.name,
			Type:        ch.channelType,
			Enabled:     ch.enabled,
			MinSeverity: ch.minSeverity,
			Config:      config,
			CreatedAt:   createdAt,
			UpdatedAt:   time.Now().UTC(),
		}); err != nil {
			return report, err
		}
		report.AlertChannelsUpserted++
		report.Actions = append(report.Actions, DeclarativeAuditAction{
			WorkspaceID:  ch.workspaceID,
			Action:       "alert.upsert",
			ResourceType: "alert_channel",
			ResourceID:   chID,
			Message:      fmt.Sprintf("upserted alert channel %q", ch.name),
		})
	}

	for _, w := range plan.wakeups {
		model := w.model
		if w.existing != nil {
			model.ID = w.existing.ID
			model.CreatedAt = w.existing.CreatedAt
			model.Config = mergePreservingDeclarativeSecrets(model.Config, w.existing.Config)
		} else {
			model.ID = id.New("wkp")
		}
		model.UpdatedAt = time.Now().UTC()
		if err := st.UpsertAgentWakeup(ctx, model); err != nil {
			return report, err
		}
		report.WakeupsUpserted++
		report.Actions = append(report.Actions, DeclarativeAuditAction{
			WorkspaceID:  model.WorkspaceID,
			Action:       "wakeup.upsert",
			ResourceType: "wakeup",
			ResourceID:   model.ID,
			Message:      fmt.Sprintf("upserted wakeup %q", model.Name),
		})
	}

	return report, nil
}

func planDeclarative(ctx context.Context, st DeclarativeStore, decl DeclarativeConfig) (*reconcilePlan, error) {
	plan := &reconcilePlan{}
	declared := map[string]string{}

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
		for _, key := range []string{wsID, name, ws.Slug} {
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "" {
				continue
			}
			if _, ok := declared[key]; !ok {
				declared[key] = wsID
			}
		}
		planned := plannedWorkspace{id: wsID, name: name}
		if ws.Policy != nil {
			policy, err := loadPolicy(ctx, st, wsID)
			if err != nil {
				return nil, err
			}
			if err := applyDeclarativePolicy(&policy, ws.Policy); err != nil {
				return nil, err
			}
			planned.policy = &policy
			plannedPolicies[wsID] = policy
		}
		plan.workspaces = append(plan.workspaces, planned)
	}

	for _, role := range decl.Roles {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, role.Workspace, declared)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSpace(role.Name)
		if name == "" {
			return nil, errors.New("declarative role: name is required")
		}
		if _, reserved := models.SystemRolePermissions(name); reserved {
			return nil, fmt.Errorf("declarative role: %q is a reserved system role", name)
		}
		perms, err := models.NormalizePermissions(role.Permissions)
		if err != nil {
			return nil, err
		}
		if len(perms) == 0 {
			return nil, fmt.Errorf("declarative role %q: at least one permission is required", name)
		}
		existing, err := st.GetWorkspaceRoleByName(ctx, wsID, name)
		if err != nil && !errors.Is(err, models.ErrNotFound) {
			return nil, err
		}
		if errors.Is(err, models.ErrNotFound) {
			existing = nil
		}
		plan.roles = append(plan.roles, plannedRole{
			workspaceID: wsID,
			name:        name,
			description: role.Description,
			permissions: perms,
			existing:    existing,
		})
	}

	for _, ch := range decl.AlertChannels {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, ch.Workspace, declared)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSpace(ch.Name)
		if name == "" {
			return nil, errors.New("declarative alert channel: name is required")
		}
		channelType := models.AlertChannelType(strings.ToLower(strings.TrimSpace(ch.Type)))
		if !validAlertChannelType(channelType) {
			return nil, fmt.Errorf("declarative alert channel %q: invalid type %q", name, ch.Type)
		}
		severity := models.Severity(strings.ToLower(strings.TrimSpace(ch.MinSeverity)))
		if severity == "" {
			policy, err := policyFor(wsID)
			if err != nil {
				return nil, err
			}
			severity = policy.EffectiveDefaultAlertSeverity()
		}
		if models.SeverityRank(severity) == 0 {
			return nil, fmt.Errorf("declarative alert channel %q: invalid min_severity %q", name, ch.MinSeverity)
		}
		enabled := true
		if ch.Enabled != nil {
			enabled = *ch.Enabled
		}
		if err := validateDeclarativeAlertChannel(name, channelType, ch.Config); err != nil {
			return nil, err
		}
		channels, err := st.ListAlertChannels(ctx, wsID)
		if err != nil {
			return nil, err
		}
		plan.channels = append(plan.channels, plannedChannel{
			workspaceID: wsID,
			name:        name,
			channelType: channelType,
			enabled:     enabled,
			minSeverity: severity,
			config:      maps.Clone(ch.Config),
			existing:    findAlertChannelByName(channels, name),
		})
	}

	for _, w := range decl.Wakeups {
		wsID, err := resolveDeclarativeWorkspaceRef(ctx, st, w.Workspace, declared)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSpace(w.Name)
		if name == "" {
			return nil, errors.New("declarative wakeup: name is required")
		}
		enabled := true
		if w.Enabled != nil {
			enabled = *w.Enabled
		}
		minSeverity := models.Severity(strings.ToLower(strings.TrimSpace(w.MinSeverity)))
		if minSeverity == "" {
			policy, err := policyFor(wsID)
			if err != nil {
				return nil, err
			}
			minSeverity = policy.EffectiveDefaultAlertSeverity()
		}
		cooldown := declarativeDefaultCooldownMinutes
		if w.CooldownMinutes != nil {
			cooldown = *w.CooldownMinutes
		}
		maxPerHour := declarativeDefaultMaxPerHour
		if w.MaxPerHour != nil {
			maxPerHour = *w.MaxPerHour
		}
		includeMCPToken := false
		if w.IncludeMCPToken != nil {
			includeMCPToken = *w.IncludeMCPToken
		}
		repeatMode := strings.ToLower(strings.TrimSpace(w.RepeatMode))
		if repeatMode == "" {
			repeatMode = models.WakeupRepeatCooldown
		}
		if repeatMode != models.WakeupRepeatCooldown && repeatMode != models.WakeupRepeatOnce {
			return nil, fmt.Errorf("declarative wakeup %q: invalid repeat_mode %q", name, w.RepeatMode)
		}
		model := models.AgentWakeup{
			WorkspaceID:     wsID,
			Name:            name,
			TargetType:      models.WakeupTargetType(w.TargetType),
			Enabled:         enabled,
			MinSeverity:     minSeverity,
			Events:          append([]string(nil), w.Events...),
			CooldownMinutes: cooldown,
			MaxPerHour:      maxPerHour,
			IncludeMCPToken: includeMCPToken,
			RepeatMode:      repeatMode,
			Config:          maps.Clone(w.Config),
		}
		if includeMCPToken {
			model.DelegatedByType = models.WakeupDelegatorDeclarative
			model.DelegatedByUserID = ""
			model.DelegatedByKeyID = ""
			model.DelegatedPerms = models.ReadOnlyPermissions()
		} else {
			model.DelegatedByType = ""
			model.DelegatedByUserID = ""
			model.DelegatedByKeyID = ""
			model.DelegatedPerms = nil
		}
		if err := validateDeclarativeWakeup(&model); err != nil {
			return nil, err
		}
		existingWakeups, err := st.ListAgentWakeups(ctx, wsID)
		if err != nil {
			return nil, err
		}
		plan.wakeups = append(plan.wakeups, plannedWakeup{
			model:    model,
			existing: findWakeupByName(existingWakeups, model.Name),
		})
	}

	return plan, nil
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
	slugID := "ws_" + strings.ToLower(ref)
	if wsID, ok := declared[strings.ToLower(slugID)]; ok {
		return wsID, nil
	}
	if ws, err := st.GetWorkspace(ctx, slugID); err == nil && ws != nil {
		return ws.ID, nil
	} else if err != nil && !errors.Is(err, models.ErrNotFound) {
		return "", err
	}
	return "", fmt.Errorf("declarative: workspace %q not found", ref)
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

func applyDeclarativePolicy(policy *models.Policy, spec *DeclarativePolicy) error {
	if spec.MinAlertSeverity != nil {
		severity := models.Severity(strings.ToLower(strings.TrimSpace(*spec.MinAlertSeverity)))
		if models.SeverityRank(severity) == 0 {
			return fmt.Errorf("declarative policy: invalid min_alert_severity %q", *spec.MinAlertSeverity)
		}
		policy.MinAlertSeverity = severity
	}
	if spec.DefaultAlertSeverity != nil {
		severity := models.Severity(strings.ToLower(strings.TrimSpace(*spec.DefaultAlertSeverity)))
		if !models.ValidAlertSeverity(severity) {
			return fmt.Errorf("declarative policy: invalid default_alert_severity %q", *spec.DefaultAlertSeverity)
		}
		policy.DefaultAlertSeverity = severity
	}
	if spec.AlertCooldownMinutes != nil {
		if *spec.AlertCooldownMinutes < 0 {
			return errors.New("declarative policy: alert_cooldown_minutes must be >= 0")
		}
		policy.AlertCooldownMinutes = *spec.AlertCooldownMinutes
	}
	if spec.CertWarnDays != nil {
		if *spec.CertWarnDays < 0 {
			return errors.New("declarative policy: cert_warn_days must be >= 0")
		}
		policy.CertWarnDays = *spec.CertWarnDays
	}
	if spec.CertHighDays != nil {
		if *spec.CertHighDays < 0 {
			return errors.New("declarative policy: cert_high_days must be >= 0")
		}
		policy.CertHighDays = *spec.CertHighDays
	}
	if spec.HeartbeatOfflineMins != nil {
		if *spec.HeartbeatOfflineMins < 0 {
			return errors.New("declarative policy: heartbeat_offline_mins must be >= 0")
		}
		policy.HeartbeatOfflineMins = *spec.HeartbeatOfflineMins
	}
	if spec.EnableOSV != nil {
		policy.EnableOSV = *spec.EnableOSV
	}
	if spec.FedRAMPMode != nil {
		policy.FedRAMPMode = *spec.FedRAMPMode
	}
	if spec.ComplianceBaseline != nil {
		baseline := strings.ToLower(strings.TrimSpace(*spec.ComplianceBaseline))
		if !models.ValidComplianceBaseline(baseline) {
			return fmt.Errorf("declarative policy: invalid compliance_baseline %q", *spec.ComplianceBaseline)
		}
		policy.ComplianceBaseline = baseline
	}
	if spec.FapolicydPolicy != nil {
		fapolicydPolicy := strings.ToLower(strings.TrimSpace(*spec.FapolicydPolicy))
		if !models.ValidFapolicydPolicy(fapolicydPolicy) {
			return fmt.Errorf("declarative policy: invalid fapolicyd_policy %q", *spec.FapolicydPolicy)
		}
		policy.FapolicydPolicy = fapolicydPolicy
	}
	if spec.RuntimeAllowlist != nil {
		validated, err := ebpf.ValidateRuntimeAllowlist(*spec.RuntimeAllowlist)
		if err != nil {
			return fmt.Errorf("declarative policy: invalid runtime_allowlist: %w", err)
		}
		policy.RuntimeAllowlist = validated
	}
	if spec.DefaultTriagePrompt != nil {
		policy.DefaultTriagePrompt = strings.TrimSpace(*spec.DefaultTriagePrompt)
	}
	if spec.CanaryPaths != nil {
		policy.CanaryPaths = normalizeCanaryPaths(*spec.CanaryPaths)
	}
	policy.UpdatedAt = time.Now().UTC()
	return nil
}

func normalizeCanaryPaths(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, entry := range in {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		entry = filepath.Clean(entry)
		if entry == "/" {
			continue
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}
	return out
}

func validAlertChannelType(t models.AlertChannelType) bool {
	switch t {
	case models.AlertChannelDiscord,
		models.AlertChannelSlack,
		models.AlertChannelTelegram,
		models.AlertChannelEmail,
		models.AlertChannelPagerDuty,
		models.AlertChannelWebhook:
		return true
	default:
		return false
	}
}

func findAlertChannelByName(channels []models.AlertChannel, name string) *models.AlertChannel {
	for i := range channels {
		if strings.EqualFold(channels[i].Name, name) {
			return &channels[i]
		}
	}
	return nil
}

func findWakeupByName(items []models.AgentWakeup, name string) *models.AgentWakeup {
	for i := range items {
		if strings.EqualFold(items[i].Name, name) {
			return &items[i]
		}
	}
	return nil
}

var declarativeSecretKeys = map[string]bool{
	"routing_key":    true,
	"secret":         true,
	"bot_token":      true,
	"password":       true,
	"auth_header":    true,
	"webhook_url":    true,
	"token":          true,
	"bearer_token":   true,
	"webhook_secret": true,
}

func mergePreservingDeclarativeSecrets(incoming, existing map[string]string) map[string]string {
	return secret.MergeMasked(incoming, existing, isDeclarativeSecretKey, 4, true, true)
}

func isDeclarativeSecretKey(key string) bool {
	return declarativeSecretKeys[strings.ToLower(strings.TrimSpace(key))]
}

func isDeclarativeMasked(v string) bool {
	return v == secret.Masked || strings.HasPrefix(v, secret.MaskedPrefix)
}

func validateDeclarativeAlertChannel(name string, chType models.AlertChannelType, cfg map[string]string) error {
	if secret.HasUnresolved(cfg, isDeclarativeSecretKey) {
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
	var field string
	switch chType {
	case models.AlertChannelWebhook:
		field = "url"
	case models.AlertChannelDiscord, models.AlertChannelSlack:
		field = "webhook_url"
	case models.AlertChannelTelegram:
		field = "api_base"
	case models.AlertChannelPagerDuty:
		field = "endpoint"
	default:
		return nil
	}
	raw := strings.TrimSpace(cfg[field])
	if raw == "" || isDeclarativeMasked(raw) {
		return nil
	}
	if _, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw); err != nil {
		return fmt.Errorf("declarative alert channel %q: invalid %s: %w", name, field, err)
	}
	return nil
}

const (
	declarativeDefaultCooldownMinutes = 30
	declarativeDefaultMaxPerHour      = 10
)

func declarativeDefaultEvents() []string {
	return []string{
		models.WakeupEventRuntimeDetection,
		models.WakeupEventAttackPath,
		models.WakeupEventFIMChange,
		models.WakeupEventKEVCVE,
		models.WakeupEventKEVPromoted,
		models.WakeupEventEPSSSpike,
		models.WakeupEventFindingOpened,
	}
}

func declarativeValidTargetType(t models.WakeupTargetType) bool {
	switch t {
	case models.WakeupTargetOpenClaw, models.WakeupTargetHermes, models.WakeupTargetAgentWebhook:
		return true
	default:
		return false
	}
}

func declarativeValidTriggerEvent(ev string) bool {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case models.WakeupEventRuntimeDetection,
		models.WakeupEventAttackPath,
		models.WakeupEventFIMChange,
		models.WakeupEventKEVCVE,
		models.WakeupEventKEVPromoted,
		models.WakeupEventEPSSSpike,
		models.WakeupEventFindingOpened:
		return true
	default:
		return false
	}
}

func validateDeclarativeWakeup(w *models.AgentWakeup) error {
	if w == nil {
		return errors.New("wakeup is required")
	}
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return errors.New("wakeup: name is required")
	}

	w.TargetType = models.WakeupTargetType(strings.ToLower(strings.TrimSpace(string(w.TargetType))))
	if !declarativeValidTargetType(w.TargetType) {
		return fmt.Errorf("wakeup: invalid target_type %q", w.TargetType)
	}

	w.MinSeverity = models.Severity(strings.ToLower(strings.TrimSpace(string(w.MinSeverity))))
	if w.MinSeverity == "" {
		w.MinSeverity = models.SeverityHigh
	}
	if models.SeverityRank(w.MinSeverity) == 0 {
		return fmt.Errorf("wakeup: invalid min_severity %q", w.MinSeverity)
	}

	if len(w.Events) == 0 {
		w.Events = declarativeDefaultEvents()
	} else {
		seen := make(map[string]bool, len(w.Events))
		events := make([]string, 0, len(w.Events))
		for _, raw := range w.Events {
			ev := strings.ToLower(strings.TrimSpace(raw))
			if !declarativeValidTriggerEvent(ev) {
				return fmt.Errorf("wakeup: invalid event %q", raw)
			}
			if seen[ev] {
				continue
			}
			seen[ev] = true
			events = append(events, ev)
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
	if secret.HasUnresolved(w.Config, isDeclarativeWakeupSensitiveKey) {
		return errors.New("wakeup: config contains an unresolved masked secret")
	}
	for _, key := range []string{"secret", "webhook_secret"} {
		if err := secret.ValidateOptionalHMACSecret(fmt.Sprintf("wakeup %q %s", w.Name, key), w.Config[key]); err != nil {
			return err
		}
	}
	rawURL := strings.TrimSpace(w.Config["url"])
	if rawURL == "" {
		return errors.New("wakeup: config.url is required")
	}
	parsed, err := validateDeclarativeTargetURL(rawURL)
	if err != nil {
		return err
	}
	w.Config["url"] = rawURL

	if w.TargetType == models.WakeupTargetOpenClaw {
		endpointMode := strings.ToLower(strings.TrimSpace(w.Config["endpoint_mode"]))
		switch endpointMode {
		case "", "agent", "wake":
		default:
			return fmt.Errorf("wakeup: invalid endpoint_mode %q", endpointMode)
		}
		wakeMode := strings.ToLower(strings.TrimSpace(w.Config["wake_mode"]))
		switch wakeMode {
		case "", "now", "next-heartbeat":
		default:
			return fmt.Errorf("wakeup: invalid wake_mode %q", wakeMode)
		}
		w.Config["url"] = normalizeDeclarativeOpenClawURL(parsed, endpointMode)
	}

	return nil
}

func validateDeclarativeTargetURL(raw string) (*url.URL, error) {
	u, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw)
	if err != nil {
		return nil, fmt.Errorf("wakeup: %w", err)
	}
	return u, nil
}

func isDeclarativeWakeupSensitiveKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "token", "bearer_token", "secret", "webhook_secret", "auth_header":
		return true
	default:
		return false
	}
}

func normalizeDeclarativeOpenClawURL(u *url.URL, endpointMode string) string {
	if u == nil {
		return ""
	}
	clone := *u
	if clone.Path == "" || clone.Path == "/" {
		if endpointMode == "wake" {
			clone.Path = "/hooks/wake"
		} else {
			clone.Path = "/hooks/agent"
		}
	}
	return clone.String()
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "workspace"
	}
	return out
}

func declarativeEmpty(c DeclarativeConfig) bool {
	return len(c.Workspaces) == 0 &&
		len(c.Roles) == 0 &&
		len(c.AlertChannels) == 0 &&
		len(c.Wakeups) == 0
}

func expandDeclarative(d *DeclarativeConfig) {
	for i := range d.Workspaces {
		ws := &d.Workspaces[i]
		ws.ID = ExpandEnvVars(ws.ID)
		ws.Slug = ExpandEnvVars(ws.Slug)
		ws.Name = ExpandEnvVars(ws.Name)
		if ws.Policy != nil {
			if ws.Policy.MinAlertSeverity != nil {
				v := ExpandEnvVars(*ws.Policy.MinAlertSeverity)
				ws.Policy.MinAlertSeverity = &v
			}
			if ws.Policy.DefaultAlertSeverity != nil {
				v := ExpandEnvVars(*ws.Policy.DefaultAlertSeverity)
				ws.Policy.DefaultAlertSeverity = &v
			}
			if ws.Policy.ComplianceBaseline != nil {
				v := ExpandEnvVars(*ws.Policy.ComplianceBaseline)
				ws.Policy.ComplianceBaseline = &v
			}
			if ws.Policy.FapolicydPolicy != nil {
				v := ExpandEnvVars(*ws.Policy.FapolicydPolicy)
				ws.Policy.FapolicydPolicy = &v
			}
			if ws.Policy.RuntimeAllowlist != nil {
				list := make([]string, len(*ws.Policy.RuntimeAllowlist))
				for j, entry := range *ws.Policy.RuntimeAllowlist {
					list[j] = ExpandEnvVars(entry)
				}
				ws.Policy.RuntimeAllowlist = &list
			}
			if ws.Policy.DefaultTriagePrompt != nil {
				v := ExpandEnvVars(*ws.Policy.DefaultTriagePrompt)
				ws.Policy.DefaultTriagePrompt = &v
			}
			if ws.Policy.CanaryPaths != nil {
				list := make([]string, len(*ws.Policy.CanaryPaths))
				for j, entry := range *ws.Policy.CanaryPaths {
					list[j] = ExpandEnvVars(entry)
				}
				ws.Policy.CanaryPaths = &list
			}
		}
	}
	for i := range d.Roles {
		role := &d.Roles[i]
		role.Workspace = ExpandEnvVars(role.Workspace)
		role.Name = ExpandEnvVars(role.Name)
		role.Description = ExpandEnvVars(role.Description)
		for j := range role.Permissions {
			role.Permissions[j] = ExpandEnvVars(role.Permissions[j])
		}
	}
	for i := range d.AlertChannels {
		channel := &d.AlertChannels[i]
		channel.Workspace = ExpandEnvVars(channel.Workspace)
		channel.Name = ExpandEnvVars(channel.Name)
		channel.Type = ExpandEnvVars(channel.Type)
		channel.MinSeverity = ExpandEnvVars(channel.MinSeverity)
		channel.Config = expandStringMap(channel.Config)
	}
	for i := range d.Wakeups {
		w := &d.Wakeups[i]
		w.Workspace = ExpandEnvVars(w.Workspace)
		w.Name = ExpandEnvVars(w.Name)
		w.TargetType = ExpandEnvVars(w.TargetType)
		w.MinSeverity = ExpandEnvVars(w.MinSeverity)
		w.RepeatMode = ExpandEnvVars(w.RepeatMode)
		for j := range w.Events {
			w.Events[j] = ExpandEnvVars(w.Events[j])
		}
		w.Config = expandStringMap(w.Config)
	}
}

func expandStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[ExpandEnvVars(k)] = ExpandEnvVars(v)
	}
	return out
}
