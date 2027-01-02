package webhooks

import (
	"net/url"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

const (
	DefaultCooldownMinutes    = notification.DefaultWebhookCooldownMinutes
	DefaultMaxPerHour         = notification.DefaultWebhookMaxPerHour
	MaxCustomHeaders          = notification.MaxWebhookCustomHeaders
	MaxHeaderKeyBytes         = notification.MaxWebhookHeaderKeyBytes
	MaxHeaderValueBytes       = notification.MaxWebhookHeaderValueBytes
	MaxWebhookNameBytes       = notification.MaxWebhookNameBytes
	SafeDefaultPromptTemplate = notification.SafeDefaultWebhookPromptTemplate
)

func DefaultEvents() []string { return notification.DefaultWebhookEvents() }
func ValidPayloadFormat(format models.WebhookPayloadFormat) bool {
	return notification.ValidWebhookPayloadFormat(format)
}
func NormalizePayloadFormat(format models.WebhookPayloadFormat) models.WebhookPayloadFormat {
	return notification.NormalizeWebhookPayloadFormat(format)
}
func ValidEvent(ev string) bool              { return notification.ValidWebhookEvent(ev) }
func ValidRepeatMode(mode string) bool       { return notification.ValidWebhookRepeatMode(mode) }
func NormalizeRepeatMode(mode string) string { return notification.NormalizeWebhookRepeatMode(mode) }
func IsReservedHeader(key string) bool       { return notification.IsReservedWebhookHeader(key) }
func IsSensitiveHeader(key string) bool      { return notification.IsSensitiveWebhookHeader(key) }
func NormalizeBearerToken(raw string) (string, error) {
	return notification.NormalizeWebhookBearerToken(raw)
}
func HasAuthorizationHeader(headers map[string]string) bool {
	return notification.HasWebhookAuthorizationHeader(headers)
}
func ApplyCredentials(w, existing *models.Webhook, signingSecret *string, generate bool, headers map[string]string, bearerToken *string) error {
	return notification.ApplyWebhookCredentials(w, existing, signingSecret, generate, headers, bearerToken)
}
func MaskWebhookSecrets(w models.Webhook) models.Webhook {
	return notification.MaskWebhookSecrets(w)
}
func MergeMaskedHeaders(incoming, existing map[string]string) map[string]string {
	return notification.MergeMaskedWebhookHeaders(incoming, existing)
}
func MergeMaskedWebhookSecrets(incoming, existing models.Webhook) models.Webhook {
	return notification.MergeMaskedWebhookSecrets(incoming, existing)
}
func HasUnresolvedHeaderMask(headers map[string]string) bool {
	return notification.HasUnresolvedWebhookHeaderMask(headers)
}
func ValidateTargetURL(raw string, includeMCPToken bool) (*url.URL, error) {
	return notification.ValidateWebhookTargetURL(raw, includeMCPToken)
}
func ValidateTargetURLWithPolicy(raw string, includeMCPToken bool, policy netutil.EgressPolicy) (*url.URL, error) {
	return notification.ValidateWebhookTargetURLWithPolicy(raw, includeMCPToken, policy)
}
func ValidateHeaders(headers map[string]string) (map[string]string, error) {
	return notification.ValidateWebhookHeaders(headers)
}
func ValidatePromptTemplate(tmpl string) error {
	return notification.ValidateWebhookPromptTemplate(tmpl)
}
func ValidateWebhook(w *models.Webhook) error { return notification.ValidateWebhook(w) }
func ValidateWebhookWithDefault(w *models.Webhook, defaultSeverity models.Severity) error {
	return notification.ValidateWebhookWithDefault(w, defaultSeverity)
}
func ValidateWebhookWithPolicy(w *models.Webhook, defaultSeverity models.Severity, policy netutil.EgressPolicy) error {
	return notification.ValidateWebhookWithPolicy(w, defaultSeverity, policy)
}

type PromptFields struct {
	CaseID      string
	ResourceURI string
	Severity    string
	Event       string
	WorkspaceID string
	MCPResource string
}

// RenderPrompt substitutes only trusted server-controlled placeholders; untrusted evidence is never interpolated.
func RenderPrompt(template string, f PromptFields) string {
	tmpl := strings.TrimSpace(template)
	if tmpl == "" || ValidatePromptTemplate(tmpl) != nil {
		tmpl = SafeDefaultPromptTemplate
	}
	values := map[string]string{
		"case_id":      f.CaseID,
		"resource_uri": f.ResourceURI,
		"severity":     f.Severity,
		"event":        f.Event,
		"workspace_id": f.WorkspaceID,
		"mcp_resource": f.MCPResource,
	}
	var sb strings.Builder
	for i := 0; i < len(tmpl); {
		open := strings.Index(tmpl[i:], "{{")
		if open < 0 {
			sb.WriteString(tmpl[i:])
			break
		}
		sb.WriteString(tmpl[i : i+open])
		start := i + open + 2
		end := strings.Index(tmpl[start:], "}}")
		if end < 0 {
			break
		}
		name := strings.TrimSpace(tmpl[start : start+end])
		sb.WriteString(values[name])
		i = start + end + 2
	}
	return sb.String()
}
