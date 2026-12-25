package notification

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var trustedPromptPlaceholders = map[string]struct{}{"case_id": {}, "resource_uri": {}, "severity": {}, "event": {}, "workspace_id": {}, "mcp_resource": {}}
var allowedFindingCategories = [...]models.FindingCategory{
	models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE,
	models.CategoryTLS, models.CategoryCompliance, models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime,
}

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
		if norm == "" {
			return nil, errors.New("notification: category must not be empty")
		}
		if !ValidFindingCategory(norm) {
			return nil, fmt.Errorf("notification: unknown finding category %q", norm)
		}
		if !slices.Contains(out, norm) {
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
	var modeErr error
	if mode != "" && mode != PayloadModeStandard && mode != PayloadModeCompact {
		modeErr = fmt.Errorf("notification: invalid payload_mode %q", opts.PayloadMode)
	}
	if err := firstErr(hostErr, catErr, validateIntRange("timeout_seconds", opts.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds), modeErr); err != nil {
		return err
	}
	opts.HostTags, opts.Categories, opts.PayloadMode = hostTags, categories, mode
	return nil
}
func validateCompactRoute(opts *models.RouteOptions, allowed bool, msg string) error {
	if err := ValidateRouteOptions(opts); err != nil {
		return err
	}
	if opts != nil && opts.PayloadMode == PayloadModeCompact && !allowed {
		return errors.New(msg)
	}
	return nil
}
func ValidateAlertRouteOptions(chType models.AlertChannelType, opts *models.RouteOptions) error {
	return validateCompactRoute(opts, chType == models.AlertChannelWebhook, "payload_mode compact is only supported for webhook alert channels")
}
func ValidateWakeupRouteOptions(targetType models.WakeupTargetType, opts *models.RouteOptions) error {
	return validateCompactRoute(opts, targetType == models.WakeupTargetAgentWebhook, "payload_mode compact is only supported for agent_webhook wakeups")
}
func validateIntRange(name string, v *int, minV, maxV int) error {
	if v != nil && (*v < minV || *v > maxV) {
		return fmt.Errorf("notification: %s must be between %d and %d", name, minV, maxV)
	}
	return nil
}
func ValidateAlertCooldown(minutes *int) error {
	return validateIntRange("cooldown_minutes", minutes, MinCooldownMinutes, MaxCooldownMinutes)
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
	return firstErr(
		validateIntRange("storm window_seconds", &storm.WindowSeconds, MinStormWindowSeconds, MaxStormWindowSeconds),
		validateIntRange("storm threshold", &storm.Threshold, MinStormThreshold, MaxStormThreshold),
		validateIntRange("storm pause_seconds", &storm.PauseSeconds, MinStormPauseSeconds, MaxStormPauseSeconds),
	)
}
func ValidateNotificationMaxAttempts(attempts *int) error {
	return validateIntRange("notification_max_attempts", attempts, MinNotificationMaxAttempts, MaxNotificationMaxAttempts)
}
func ValidateNotificationRetrySeconds(seconds *int) error {
	return validateIntRange("notification_retry_seconds", seconds, MinNotificationRetrySeconds, MaxNotificationRetrySeconds)
}
func ValidateVerificationFreshnessMinutes(minutes *int) error {
	return validateIntRange("verification_freshness_minutes", minutes, MinVerificationFreshnessMinutes, MaxVerificationFreshnessMinutes)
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
		if !ok {
			return errors.New("notification: prompt_template has an unclosed placeholder")
		}
		if strings.Contains(raw, "{{") {
			return errors.New("notification: prompt_template has a malformed placeholder")
		}
		name := strings.TrimSpace(raw)
		if _, ok := trustedPromptPlaceholders[name]; !ok {
			return fmt.Errorf("notification: prompt_template contains untrusted placeholder %q", name)
		}
		tmpl = after
	}
}
