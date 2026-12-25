package notification

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	PayloadModeStandard, PayloadModeCompact                                                               = "standard", "compact"
	DefaultTimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds                                           = 10, 1, 30
	MinCooldownMinutes, MaxCooldownMinutes                                                                = 0, 43200
	DefaultStormWindowSeconds, MinStormWindowSeconds, MaxStormWindowSeconds                               = 60, 10, 3600
	DefaultStormThreshold, MinStormThreshold, MaxStormThreshold                                           = 20, 2, 1000
	DefaultStormPauseSeconds, MinStormPauseSeconds, MaxStormPauseSeconds                                  = 900, 30, 86400
	DefaultNotificationMaxAttempts, MinNotificationMaxAttempts, MaxNotificationMaxAttempts                = 5, 1, 10
	DefaultNotificationRetrySeconds, MinNotificationRetrySeconds, MaxNotificationRetrySeconds             = 5, 1, 300
	DefaultVerificationFreshnessMinutes, MinVerificationFreshnessMinutes, MaxVerificationFreshnessMinutes = 15, 1, 15
	MaxPromptFileBytes                                                                                    = 64 << 10
)

func MatchesHostTags(selector map[string]string, hostTags map[string]string) bool {
	return len(selector) == 0 || models.MatchHostTags(hostTags, selector)
}
func MatchesCategory(categories []models.FindingCategory, cat models.FindingCategory) bool {
	want := strings.ToLower(strings.TrimSpace(string(cat)))
	return len(categories) == 0 || (want != "" && slices.ContainsFunc(categories, func(c models.FindingCategory) bool { return strings.EqualFold(strings.TrimSpace(string(c)), want) }))
}
func MatchesFinding(opts models.RouteOptions, hostTags map[string]string, f models.Finding) bool {
	return MatchesHostTags(opts.HostTags, hostTags) && MatchesCategory(opts.Categories, f.Category)
}
func FilterFindings(opts models.RouteOptions, hostTags map[string]string, findings []models.Finding) []models.Finding {
	if !MatchesHostTags(opts.HostTags, hostTags) {
		return nil
	}
	matched := slices.DeleteFunc(slices.Clone(findings), func(f models.Finding) bool { return !MatchesCategory(opts.Categories, f.Category) })
	if len(matched) == 0 {
		return nil
	}
	return matched
}
func MaxSeverity(findings []models.Finding) models.Severity {
	var best models.Severity
	for _, f := range findings {
		if models.SeverityRank(f.Severity) > models.SeverityRank(best) {
			best = f.Severity
		}
	}
	return best
}
func normSeverity(s models.Severity) models.Severity {
	return models.Severity(strings.ToLower(strings.TrimSpace(string(s))))
}
func EffectiveThreshold(targetMin, workspaceDefault, workspaceMin models.Severity, enforceFloor bool) models.Severity {
	targetMin, workspaceDefault, workspaceMin = normSeverity(targetMin), normSeverity(workspaceDefault), normSeverity(workspaceMin)
	legacy := models.SeverityHigh
	if models.SeverityRank(targetMin) > 0 {
		legacy = targetMin
	} else if models.ValidAlertSeverity(workspaceDefault) {
		legacy = workspaceDefault
	} else if models.SeverityRank(workspaceMin) > 0 {
		legacy = workspaceMin
	}
	if enforceFloor && models.SeverityRank(workspaceMin) > models.SeverityRank(legacy) {
		return workspaceMin
	}
	return legacy
}
func effectiveInt(v *int, minV, maxV, def int) int {
	if v != nil && *v >= minV && *v <= maxV {
		return *v
	}
	return def
}
func EffectiveTimeout(opts models.RouteOptions) time.Duration {
	return time.Duration(effectiveInt(opts.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds, DefaultTimeoutSeconds)) * time.Second
}
func EffectivePayloadMode(opts models.RouteOptions) string {
	if strings.EqualFold(strings.TrimSpace(opts.PayloadMode), PayloadModeCompact) {
		return PayloadModeCompact
	}
	return PayloadModeStandard
}
func EffectiveStormPolicy(policy *models.Policy) (window time.Duration, threshold int, pause time.Duration) {
	var s models.StormPolicy
	if policy != nil && policy.Storm != nil {
		s = *policy.Storm
	}
	return time.Duration(effectiveInt(&s.WindowSeconds, 1, math.MaxInt, DefaultStormWindowSeconds)) * time.Second,
		effectiveInt(&s.Threshold, 1, math.MaxInt, DefaultStormThreshold),
		time.Duration(effectiveInt(&s.PauseSeconds, 1, math.MaxInt, DefaultStormPauseSeconds)) * time.Second
}
func policyInt(policy *models.Policy, pick func(*models.Policy) *int) *int {
	if policy == nil {
		return nil
	}
	return pick(policy)
}
func EffectiveMaxAttempts(policy *models.Policy) int {
	return effectiveInt(policyInt(policy, func(p *models.Policy) *int { return p.NotificationMaxAttempts }), MinNotificationMaxAttempts, MaxNotificationMaxAttempts, DefaultNotificationMaxAttempts)
}
func EffectiveRetryDelay(policy *models.Policy) time.Duration {
	return time.Duration(effectiveInt(policyInt(policy, func(p *models.Policy) *int { return p.NotificationRetrySeconds }), MinNotificationRetrySeconds, MaxNotificationRetrySeconds, DefaultNotificationRetrySeconds)) * time.Second
}
func EffectiveVerificationFreshness(policy *models.Policy) time.Duration {
	return time.Duration(effectiveInt(policyInt(policy, func(p *models.Policy) *int { return p.VerificationFreshnessMinutes }), MinVerificationFreshnessMinutes, MaxVerificationFreshnessMinutes, DefaultVerificationFreshnessMinutes)) * time.Minute
}
