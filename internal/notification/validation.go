package notification

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	MinSLADays, MaxSLADays, MinSLADueSoonDays, MaxSLADueSoonDays                            = 1, 3650, 1, 365
	DefaultSLAKEVDays, DefaultSLACriticalDays, DefaultSLAHighDays                           = 15, 30, 30
	DefaultSLAMediumDays, DefaultSLALowDays, DefaultSLADueSoonDays                          = 90, 180, 7
	MaxAdditionalSensitivePorts                                                             = 128
	DefaultSSHFailedThreshold, MinSSHFailedThreshold, MaxSSHFailedThreshold                 = 10, 1, 10000
	DefaultSSHQuietHours, MinSSHQuietHours, MaxSSHQuietHours                                = 24, 1, 168
	MinMaxSuppressionHours, MaxMaxSuppressionHours, MaxScanExceptions, MaxScanExceptionDays = 0, 8760, 200, 365
	MaxScanExceptionIDLen, MaxScanExceptionFieldLen, MaxScanExceptionReasonLen              = 128, 256, 512
	scanExceptionDisallowedChars                                                            = "*?[](){}^$+|\\"
)

var trustedPromptPlaceholders = map[string]struct{}{"case_id": {}, "resource_uri": {}, "severity": {}, "event": {}, "workspace_id": {}, "mcp_resource": {}}
var allowedFindingCategories = [...]models.FindingCategory{
	models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE,
	models.CategoryTLS, models.CategoryCompliance, models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime,
}
var defaultSLAPolicy = models.SLAPolicy{KEV: DefaultSLAKEVDays, Critical: DefaultSLACriticalDays, High: DefaultSLAHighDays, Medium: DefaultSLAMediumDays, Low: DefaultSLALowDays, DueSoon: DefaultSLADueSoonDays}

func AllowedFindingCategories() []models.FindingCategory {
	return slices.Clone(allowedFindingCategories[:])
}
func ValidFindingCategory(cat models.FindingCategory) bool {
	return slices.Contains(allowedFindingCategories[:], cat)
}
func ValidateCategories(categories []models.FindingCategory) ([]models.FindingCategory, error) {
	if len(categories) == 0 {
		return nil, nil
	}
	out := make([]models.FindingCategory, 0, len(categories))
	for _, raw := range categories {
		norm := models.FindingCategory(strings.ToLower(strings.TrimSpace(string(raw))))
		switch {
		case norm == "":
			return nil, errors.New("notification: category must not be empty")
		case !ValidFindingCategory(norm):
			return nil, fmt.Errorf("notification: unknown finding category %q", norm)
		case !slices.Contains(out, norm):
			out = append(out, norm)
		}
	}
	return out, nil
}
func ValidateHostTagSelector(tags map[string]string) (map[string]string, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, fmt.Errorf("notification: invalid host_tags: %w", err)
	}
	return maps.Clone(tags), nil
}
func ValidateRouteOptions(opts *models.RouteOptions) error {
	if opts == nil {
		return nil
	}
	hostTags, hostErr := ValidateHostTagSelector(opts.HostTags)
	categories, catErr := ValidateCategories(opts.Categories)
	mode := strings.ToLower(strings.TrimSpace(opts.PayloadMode))
	modeErr := condErr(mode != "" && mode != PayloadModeStandard && mode != PayloadModeCompact, fmt.Errorf("notification: invalid payload_mode %q", opts.PayloadMode))
	if err := firstErr(hostErr, catErr, validateIntRange("timeout_seconds", opts.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds), modeErr); err != nil {
		return err
	}
	opts.HostTags, opts.Categories, opts.PayloadMode = hostTags, categories, mode
	return nil
}
func validateCompactRoute(opts *models.RouteOptions, allowed bool, msg string) error {
	return firstErr(ValidateRouteOptions(opts), condErr(opts != nil && opts.PayloadMode == PayloadModeCompact && !allowed, errors.New(msg)))
}
func ValidateAlertRouteOptions(chType models.AlertChannelType, opts *models.RouteOptions) error {
	return validateCompactRoute(opts, chType == models.AlertChannelWebhook, "payload_mode compact is only supported for webhook alert channels")
}
func ValidateWakeupRouteOptions(targetType models.WakeupTargetType, opts *models.RouteOptions) error {
	return validateCompactRoute(opts, targetType == models.WakeupTargetAgentWebhook, "payload_mode compact is only supported for agent_webhook wakeups")
}
func validateIntRange(name string, v *int, minV, maxV int) error {
	return condErr(v != nil && (*v < minV || *v > maxV), fmt.Errorf("notification: %s must be between %d and %d", name, minV, maxV))
}
func intRangeValidator(name string, minV, maxV int) func(*int) error {
	return func(v *int) error { return validateIntRange(name, v, minV, maxV) }
}

var (
	ValidateAlertCooldown                = intRangeValidator("cooldown_minutes", MinCooldownMinutes, MaxCooldownMinutes)
	ValidateNotificationMaxAttempts      = intRangeValidator("notification_max_attempts", MinNotificationMaxAttempts, MaxNotificationMaxAttempts)
	ValidateNotificationRetrySeconds     = intRangeValidator("notification_retry_seconds", MinNotificationRetrySeconds, MaxNotificationRetrySeconds)
	ValidateVerificationFreshnessMinutes = intRangeValidator("verification_freshness_minutes", MinVerificationFreshnessMinutes, MaxVerificationFreshnessMinutes)
	ValidateSSHFailedThreshold           = intRangeValidator("ssh_failed_threshold", MinSSHFailedThreshold, MaxSSHFailedThreshold)
	ValidateSSHQuietHours                = intRangeValidator("ssh_quiet_hours", MinSSHQuietHours, MaxSSHQuietHours)
	ValidateMaxSuppressionHours          = intRangeValidator("max_suppression_hours", MinMaxSuppressionHours, MaxMaxSuppressionHours)
)

func DefaultScanGatePolicy() models.ScanGatePolicy {
	return models.ScanGatePolicy{FailOn: models.SeverityHigh, FailOnKEV: false, FailOnUnknown: true}
}
func ValidateScanGatePolicy(sg *models.ScanGatePolicy, now time.Time) (*models.ScanGatePolicy, error) {
	return ValidateScanGatePolicyWithOptions(sg, now, true)
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
func ValidateStormPolicy(storm *models.StormPolicy) error {
	if storm == nil {
		return nil
	}
	return firstErr(validateIntRange("storm window_seconds", &storm.WindowSeconds, MinStormWindowSeconds, MaxStormWindowSeconds), validateIntRange("storm threshold", &storm.Threshold, MinStormThreshold, MaxStormThreshold), validateIntRange("storm pause_seconds", &storm.PauseSeconds, MinStormPauseSeconds, MaxStormPauseSeconds))
}
func ValidatePromptTemplate(tmpl string) error {
	for {
		before, rest, found := strings.Cut(tmpl, "{{")
		if strings.Contains(before, "}}") {
			return errors.New("notification: prompt_template has a malformed closing delimiter")
		}
		if !found {
			return nil
		}
		raw, after, ok := strings.Cut(rest, "}}")
		if err := firstErr(condErr(!ok, errors.New("notification: prompt_template has an unclosed placeholder")), condErr(strings.Contains(raw, "{{"), errors.New("notification: prompt_template has a malformed placeholder"))); err != nil {
			return err
		}
		name := strings.TrimSpace(raw)
		if _, ok := trustedPromptPlaceholders[name]; !ok {
			return fmt.Errorf("notification: prompt_template contains untrusted placeholder %q", name)
		}
		tmpl = after
	}
}
func DefaultSLAPolicy() models.SLAPolicy { return defaultSLAPolicy }
func EffectiveSLAPolicy(policy *models.Policy) models.SLAPolicy {
	out := DefaultSLAPolicy()
	if policy == nil || policy.SLADays == nil {
		return out
	}
	out.KEV = effectiveInt(&policy.SLADays.KEV, MinSLADays, MaxSLADays, out.KEV)
	out.Critical = effectiveInt(&policy.SLADays.Critical, MinSLADays, MaxSLADays, out.Critical)
	out.High = effectiveInt(&policy.SLADays.High, MinSLADays, MaxSLADays, out.High)
	out.Medium = effectiveInt(&policy.SLADays.Medium, MinSLADays, MaxSLADays, out.Medium)
	out.Low = effectiveInt(&policy.SLADays.Low, MinSLADays, MaxSLADays, out.Low)
	out.DueSoon = effectiveInt(&policy.SLADays.DueSoon, MinSLADueSoonDays, MaxSLADueSoonDays, out.DueSoon)
	return out
}
func HasCustomSLAPolicy(policy *models.Policy) bool {
	return policy != nil && policy.SLADays != nil && EffectiveSLAPolicy(policy) != DefaultSLAPolicy()
}
func ValidateSLAPolicy(sla *models.SLAPolicy) error {
	if sla == nil {
		return nil
	}
	return firstErr(
		validateIntRange("sla_days.kev", &sla.KEV, MinSLADays, MaxSLADays),
		validateIntRange("sla_days.critical", &sla.Critical, MinSLADays, MaxSLADays),
		validateIntRange("sla_days.high", &sla.High, MinSLADays, MaxSLADays),
		validateIntRange("sla_days.medium", &sla.Medium, MinSLADays, MaxSLADays),
		validateIntRange("sla_days.low", &sla.Low, MinSLADays, MaxSLADays),
		validateIntRange("sla_days.due_soon", &sla.DueSoon, MinSLADueSoonDays, MaxSLADueSoonDays),
	)
}
func condErr(b bool, err error) error { return map[bool]error{true: err}[b] }
func ValidateAdditionalSensitivePorts(ports []int) ([]int, error) {
	if i := slices.IndexFunc(ports, func(p int) bool { return p < 1 || p > 65535 }); i >= 0 {
		return nil, fmt.Errorf("notification: additional_sensitive_ports contains invalid port %d (must be 1..65535)", ports[i])
	}
	out := slices.Compact(slices.Sorted(slices.Values(ports)))
	if len(out) > MaxAdditionalSensitivePorts {
		return nil, fmt.Errorf("notification: additional_sensitive_ports exceeds max %d ports", MaxAdditionalSensitivePorts)
	}
	return out, nil
}
func EffectiveSSHFailedThreshold(p *models.Policy) int {
	return effectiveInt(policyInt(p, func(p *models.Policy) *int { return p.SSHFailedThreshold }), MinSSHFailedThreshold, MaxSSHFailedThreshold, DefaultSSHFailedThreshold)
}
func EffectiveSSHQuietHours(p *models.Policy) int {
	return effectiveInt(policyInt(p, func(p *models.Policy) *int { return p.SSHQuietHours }), MinSSHQuietHours, MaxSSHQuietHours, DefaultSSHQuietHours)
}
func EffectiveMaxSuppressionHours(p *models.Policy) int {
	return effectiveInt(policyInt(p, func(p *models.Policy) *int { return p.MaxSuppressionHours }), MinMaxSuppressionHours, MaxMaxSuppressionHours, 0)
}
func ValidateSuppressionRequest(policy *models.Policy, reason string, expiresHours int) error {
	max := EffectiveMaxSuppressionHours(policy)
	return firstErr(condErr(expiresHours < 0, errors.New("expires_hours must be zero or greater")), condErr(policy != nil && policy.RequireSuppressionReason && strings.TrimSpace(reason) == "", errors.New("suppression reason is required by workspace policy")), condErr(max > 0 && expiresHours <= 0, fmt.Errorf("suppression expires_hours is required by workspace policy (max %d hours)", max)), condErr(max > 0 && expiresHours > max, fmt.Errorf("suppression expires_hours (%d) exceeds workspace policy max_suppression_hours (%d)", expiresHours, max)))
}
func isCtrl(r rune) bool           { return r < 0x20 || r == 0x7f }
func hasControlByte(s string) bool { return strings.ContainsFunc(s, isCtrl) }
func validateExactScanField(label, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	switch {
	case v == "":
		return "", fmt.Errorf("notification: scan exception %s is required", label)
	case len(v) > MaxScanExceptionFieldLen:
		return "", fmt.Errorf("notification: scan exception %s exceeds %d bytes", label, MaxScanExceptionFieldLen)
	case hasControlByte(v):
		return "", fmt.Errorf("notification: scan exception %s must not contain control characters", label)
	case strings.ContainsAny(v, scanExceptionDisallowedChars):
		return "", fmt.Errorf("notification: scan exception %s must be an exact value without wildcards or regex characters", label)
	}
	return v, nil
}
func ValidateScanException(ex models.ScanException, now time.Time) (models.ScanException, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	id := strings.TrimSpace(ex.ID)
	fields := [3]struct{ label, raw string }{{"rule_id", ex.RuleID}, {"package_name", ex.PackageName}, {"ecosystem", ex.Ecosystem}}
	var vals [3]string
	var errs [3]error
	for i, f := range fields {
		vals[i], errs[i] = validateExactScanField(f.label, f.raw)
	}
	if id == "" || len(id) > MaxScanExceptionIDLen || hasControlByte(id) || strings.ContainsAny(id, " \t") {
		return models.ScanException{}, errors.New("notification: scan exception id must be a non-empty identifier without whitespace or control characters")
	}
	for _, err := range errs {
		if err != nil {
			return models.ScanException{}, err
		}
	}
	reason, exp := strings.TrimSpace(ex.Reason), ex.ExpiresAt.UTC()
	if reason == "" {
		return models.ScanException{}, fmt.Errorf("notification: scan exception %q reason is required", id)
	}
	if len(reason) > MaxScanExceptionReasonLen || hasControlByte(reason) {
		return models.ScanException{}, fmt.Errorf("notification: scan exception %q reason is invalid", id)
	}
	if ex.ExpiresAt.IsZero() {
		return models.ScanException{}, fmt.Errorf("notification: scan exception %q expires_at is required", id)
	}
	if !exp.After(now) {
		return models.ScanException{}, fmt.Errorf("notification: scan exception %q expires_at must be in the future", id)
	}
	if exp.After(now.Add(MaxScanExceptionDays * 24 * time.Hour)) {
		return models.ScanException{}, fmt.Errorf("notification: scan exception %q expires_at exceeds max %d days", id, MaxScanExceptionDays)
	}
	return models.ScanException{ID: id, RuleID: vals[0], PackageName: vals[1], Ecosystem: vals[2], Reason: reason, ExpiresAt: exp}, nil
}
func ValidateScanGatePolicyWithOptions(sg *models.ScanGatePolicy, now time.Time, validateExceptions bool) (*models.ScanGatePolicy, error) {
	if sg == nil {
		return nil, nil
	}
	raw := models.Severity(strings.ToLower(strings.TrimSpace(string(sg.FailOn))))
	failOn := map[bool]models.Severity{true: models.SeverityHigh, false: raw}[raw == ""]
	if err := firstErr(condErr(!models.ValidAlertSeverity(failOn), fmt.Errorf("notification: invalid scan_gate.fail_on %q", sg.FailOn)), condErr(len(sg.Exceptions) > MaxScanExceptions, fmt.Errorf("notification: scan_gate.exceptions exceeds max %d entries", MaxScanExceptions))); err != nil {
		return nil, err
	}
	if !validateExceptions {
		return &models.ScanGatePolicy{FailOn: failOn, FailOnKEV: sg.FailOnKEV, FailOnUnknown: sg.FailOnUnknown, Exceptions: slices.Clone(sg.Exceptions)}, nil
	}
	out := make([]models.ScanException, 0, len(sg.Exceptions))
	for _, raw := range sg.Exceptions {
		validated, err := ValidateScanException(raw, now)
		if err := firstErr(err, condErr(slices.ContainsFunc(out, func(e models.ScanException) bool { return strings.EqualFold(e.ID, validated.ID) }), fmt.Errorf("notification: duplicate scan exception id %q", validated.ID))); err != nil {
			return nil, err
		}
		out = append(out, validated)
	}
	return &models.ScanGatePolicy{FailOn: failOn, FailOnKEV: sg.FailOnKEV, FailOnUnknown: sg.FailOnUnknown, Exceptions: out}, nil
}
func ValidateWakeupOpenClawMCPToken(targetType models.WakeupTargetType, includeMCPToken bool) error {
	return condErr(targetType == models.WakeupTargetOpenClaw && includeMCPToken, errors.New("wakeup: openclaw targets do not support include_mcp_token; configure a dedicated workspace API key instead"))
}
func ValidateWakeupTokenDeliveryURL(raw string) error {
	const msg = "wakeup: token-bearing wakeups require an HTTPS target URL"
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return errors.New(msg)
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	addr, perr := netip.ParseAddr(h)
	if strings.EqualFold(u.Scheme, "https") || (strings.EqualFold(u.Scheme, "http") && (h == "localhost" || (perr == nil && addr.IsLoopback()))) {
		return nil
	}
	return errors.New(msg)
}
func ValidatePolicyOptions(opts *models.PolicyOptions, now time.Time) error {
	if opts == nil {
		return nil
	}
	ports, portErr := ValidateAdditionalSensitivePorts(opts.AdditionalSensitivePorts)
	sg, sgErr := ValidateScanGatePolicy(opts.ScanGate, now)
	if err := firstErr(ValidateStormPolicy(opts.Storm), sgErr, ValidateSLAPolicy(opts.SLADays), portErr, ValidateSSHFailedThreshold(opts.SSHFailedThreshold), ValidateSSHQuietHours(opts.SSHQuietHours), ValidateMaxSuppressionHours(opts.MaxSuppressionHours), ValidateVerificationFreshnessMinutes(opts.VerificationFreshnessMinutes), ValidateNotificationMaxAttempts(opts.NotificationMaxAttempts), ValidateNotificationRetrySeconds(opts.NotificationRetrySeconds)); err != nil {
		return err
	}
	opts.AdditionalSensitivePorts, opts.ScanGate = ports, sg
	return nil
}
func CompliancePolicyAffected(prev, next models.Policy) bool {
	return prev.ComplianceBaseline != next.ComplianceBaseline || prev.FedRAMPMode != next.FedRAMPMode || prev.FapolicydPolicy != next.FapolicydPolicy || prev.CertWarnDays != next.CertWarnDays || prev.CertHighDays != next.CertHighDays || EffectiveSLAPolicy(&prev) != EffectiveSLAPolicy(&next) || !slices.Equal(prev.AdditionalSensitivePorts, next.AdditionalSensitivePorts)
}
