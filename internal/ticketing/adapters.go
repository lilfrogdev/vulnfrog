package ticketing

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	maxProviderResponseBytes = 256 << 10
	maxTicketListPages       = 20
	providerRequestTimeout   = 15 * time.Second
)

type CreateTicketRequest struct {
	WorkspaceID        string
	IntegrationID      string
	DedupeKey          string
	DedupeTag          string
	EntityType         string
	EntityID           string
	Fingerprint        string
	FindingFirstSeenMs int64
	Title              string
	Description        string
	Severity           models.Severity
	SLADueAt           *time.Time
	OwnerTag           string
	ExternalURL        string
}

type RemoteTicket struct {
	ExternalID  string `json:"external_id"`
	ExternalURL string `json:"external_url"`
	Status      string `json:"status"`
}

type ProviderAdapter interface {
	CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error)
	FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error)
	GetStatus(ctx context.Context, externalID string) (string, error)
	HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error)
	PostComment(ctx context.Context, externalID, body string) error
	CloseIssue(ctx context.Context, externalID, resolutionNote string) error
}

var providerEndpointKeys = []string{"base_url", "instance_url", "url", "endpoint", "api_url"}

var ticketDestinationKeys = []string{
	"base_url", "instance_url", "url", "endpoint", "api_url",
	"repo", "repository", "owner", "repo_name", "name",
	"project", "project_id", "project_path", "project_key",
	"team_id", "team", "table",
}

var ticketCredentialRegistry = map[string]string{
	"api_key":               "api_key",
	"apikey":                "api_key",
	"api-key":               "api_key",
	"token":                 "token",
	"api_token":             "api_token",
	"pat":                   "token",
	"personal_access_token": "token",
	"access_token":          "token",
	"bearer_token":          "token",
	"private_token":         "token",
	"password":              "password",
	"pass":                  "password",
	"secret":                "secret",
	"client_secret":         "secret",
	"webhook_secret":        "secret",
	"authorization":         "authorization",
}

func ticketCredentialCanonicalKey(key string) (string, bool) {
	lk := strings.ToLower(strings.TrimSpace(key))
	if canonical, ok := ticketCredentialRegistry[lk]; ok {
		return canonical, true
	}
	if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") {
		return lk, true
	}
	return key, false
}

func isSensitiveTicketConfigKey(key string) bool {
	_, ok := ticketCredentialCanonicalKey(key)
	return ok
}

func canonicalSensitiveTicketConfigKey(key string) string {
	canonical, ok := ticketCredentialCanonicalKey(key)
	if !ok {
		return key
	}
	return canonical
}

func canonicalizeTicketConfig(cfg map[string]string) map[string]string {
	if cfg == nil {
		return nil
	}
	out := make(map[string]string, len(cfg))
	aliases := map[string]string{}
	for k, v := range cfg {
		canonical, sensitive := ticketCredentialCanonicalKey(k)
		if !sensitive {
			out[k] = v
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == canonical {
			out[canonical] = v
			continue
		}
		if prev, exists := aliases[canonical]; !exists || strings.TrimSpace(prev) == "" {
			aliases[canonical] = v
		}
	}
	for canonical, v := range aliases {
		if prev, ok := out[canonical]; !ok || strings.TrimSpace(prev) == "" {
			out[canonical] = v
		}
	}
	return out
}

func cloneTicketConfig(cfg map[string]string) map[string]string {
	if cfg == nil {
		return nil
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	return out
}

func isMaskedCredential(value string) bool {
	v := strings.TrimSpace(value)
	return v == secret.Masked || strings.HasPrefix(v, secret.MaskedPrefix)
}

func hasMaskedCredential(cfg map[string]string) bool {
	for k, v := range cfg {
		if isSensitiveTicketConfigKey(k) && isMaskedCredential(v) {
			return true
		}
	}
	return false
}

func cfgValue(cfg map[string]string, keys ...string) string {
	for _, key := range keys {
		if v, ok := cfg[key]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	for k, v := range cfg {
		if strings.TrimSpace(v) == "" {
			continue
		}
		for _, key := range keys {
			if strings.EqualFold(k, key) {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func endpointConfigValue(cfg map[string]string) (string, string) {
	for _, key := range providerEndpointKeys {
		if v := cfgValue(cfg, key); v != "" {
			return key, v
		}
	}
	return "", ""
}

func normalizeEndpoint(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func validateProviderEndpoint(provider models.TicketProvider, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || isMaskedCredential(raw) {
		return "", fmt.Errorf("%s: base_url is required", provider)
	}
	u, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw)
	if err != nil {
		return "", fmt.Errorf("%s: invalid base_url: %w", provider, err)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s: base_url must not contain query or fragment", provider)
	}
	if strings.EqualFold(u.Scheme, "http") && !netutil.IsLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("%s: base_url must use https", provider)
	}
	return normalizeEndpoint(raw), nil
}

func providerEndpointWithDefault(provider models.TicketProvider, cfg map[string]string) string {
	_, raw := endpointConfigValue(cfg)
	if raw != "" {
		return raw
	}
	switch provider {
	case models.TicketProviderGitHub:
		return "https://api.github.com"
	case models.TicketProviderGitLab:
		return "https://gitlab.com/api/v4"
	case models.TicketProviderLinear:
		return "https://api.linear.app/graphql"
	default:
		return ""
	}
}

func validateRequiredSecret(provider models.TicketProvider, field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s: %s is required", provider, field)
	}
	if isMaskedCredential(value) {
		return fmt.Errorf("%s: %s must be unmasked", provider, field)
	}
	return nil
}

func ValidateIntegrationConfig(provider models.TicketProvider, cfg map[string]string) error {
	if cfg == nil {
		return fmt.Errorf("%s: config is required", provider)
	}
	for k, v := range cfg {
		if isSensitiveTicketConfigKey(k) && isMaskedCredential(v) {
			return fmt.Errorf("%s: %s must be unmasked", provider, k)
		}
	}
	canonical := canonicalizeTicketConfig(cfg)
	for k := range cfg {
		delete(cfg, k)
	}
	for k, v := range canonical {
		cfg[k] = v
	}
	endpoint := providerEndpointWithDefault(provider, cfg)
	if _, err := validateProviderEndpoint(provider, endpoint); err != nil {
		return err
	}
	switch provider {
	case models.TicketProviderJira:
		if err := validateRequiredSecret(provider, "api_token", cfgValue(cfg, "api_token", "token", "password", "secret", "api_key")); err != nil {
			return err
		}
		if cfgValue(cfg, "project_key", "project") == "" {
			return fmt.Errorf("%s: project_key is required", provider)
		}
	case models.TicketProviderGitHub:
		if err := validateRequiredSecret(provider, "token", cfgValue(cfg, "token", "api_token", "secret", "api_key")); err != nil {
			return err
		}
		repo := cfgValue(cfg, "repo", "repository")
		if repo == "" {
			owner := cfgValue(cfg, "owner")
			name := cfgValue(cfg, "repo_name", "name")
			if owner != "" && name != "" {
				repo = owner + "/" + name
			}
		}
		parts := strings.Split(repo, "/")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("%s: repo must be owner/name", provider)
		}
	case models.TicketProviderGitLab:
		if err := validateRequiredSecret(provider, "token", cfgValue(cfg, "token", "api_token", "secret", "api_key")); err != nil {
			return err
		}
		if cfgValue(cfg, "project_id", "project", "project_path") == "" {
			return fmt.Errorf("%s: project_id is required", provider)
		}
	case models.TicketProviderLinear:
		if err := validateRequiredSecret(provider, "api_key", cfgValue(cfg, "api_key", "token", "api_token", "secret")); err != nil {
			return err
		}
		if cfgValue(cfg, "team_id", "team") == "" {
			return fmt.Errorf("%s: team_id is required", provider)
		}
	case models.TicketProviderServiceNow:
		token := cfgValue(cfg, "token", "api_token", "secret", "api_key")
		username := cfgValue(cfg, "username", "user")
		password := cfgValue(cfg, "password", "pass")
		if username == "" && token == "" {
			return fmt.Errorf("%s: username is required", provider)
		}
		if password == "" && token == "" {
			return fmt.Errorf("%s: password is required", provider)
		}
		if password != "" {
			if err := validateRequiredSecret(provider, "password", password); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported ticket provider %q", provider)
	}
	return nil
}

func MaskIntegrationConfig(provider models.TicketProvider, cfg map[string]string) map[string]string {
	_ = provider
	return secret.MaskMap(cfg, isSensitiveTicketConfigKey, 4, true)
}

func isEndpointConfigKey(key string) bool {
	for _, endpointKey := range providerEndpointKeys {
		if strings.EqualFold(strings.TrimSpace(key), endpointKey) {
			return true
		}
	}
	return false
}

func canonicalDestinationEndpoint(provider models.TicketProvider, endpoint string) string {
	endpoint = normalizeEndpoint(endpoint)
	if provider == models.TicketProviderGitLab {
		endpoint = strings.TrimSuffix(endpoint, "/api/v4")
	}
	return endpoint
}

func destinationSignature(provider models.TicketProvider, cfg map[string]string) string {
	parts := []string{"provider=" + string(provider)}
	endpoint := canonicalDestinationEndpoint(provider, providerEndpointWithDefault(provider, cfg))
	if endpoint != "" {
		parts = append(parts, "endpoint="+endpoint)
	}
	if cfg == nil {
		return strings.Join(parts, "|")
	}
	for _, key := range ticketDestinationKeys {
		if isEndpointConfigKey(key) {
			continue
		}
		v := normalizeEndpoint(cfgValue(cfg, key))
		if v != "" {
			parts = append(parts, key+"="+v)
		}
	}
	return strings.Join(parts, "|")
}

func candidateDestinationConfig(existing, incoming map[string]string) map[string]string {
	candidate := cloneTicketConfig(existing)
	if candidate == nil {
		candidate = map[string]string{}
	}
	if key, raw := endpointConfigValue(incoming); raw != "" {
		for k := range candidate {
			if isEndpointConfigKey(k) {
				delete(candidate, k)
			}
		}
		candidate[key] = raw
	}
	for k, v := range incoming {
		if isSensitiveTicketConfigKey(k) || isEndpointConfigKey(k) {
			continue
		}
		candidate[k] = v
	}
	return candidate
}

func DestinationChanged(existingProvider, newProvider models.TicketProvider, existing, incoming map[string]string) bool {
	if existingProvider != newProvider {
		return true
	}
	existingCanon := canonicalizeTicketConfig(existing)
	incomingCanon := canonicalizeTicketConfig(incoming)
	candidate := candidateDestinationConfig(existingCanon, incomingCanon)
	return destinationSignature(existingProvider, existingCanon) != destinationSignature(newProvider, candidate)
}

func MergeIntegrationConfigForProvider(existingProvider, newProvider models.TicketProvider, existing, incoming map[string]string) (map[string]string, error) {
	if existing != nil && hasMaskedCredential(existing) {
		return nil, fmt.Errorf("%s: existing config contains masked credentials", newProvider)
	}
	existingCanon := canonicalizeTicketConfig(existing)
	incomingCanon := canonicalizeTicketConfig(incoming)
	if existingCanon == nil && incomingCanon == nil {
		return nil, nil
	}
	incomingMasked := hasMaskedCredential(incomingCanon)
	candidate := candidateDestinationConfig(existingCanon, incomingCanon)
	destChanged := existingProvider != newProvider || destinationSignature(existingProvider, existingCanon) != destinationSignature(newProvider, candidate)
	if (destChanged || existingCanon == nil) && incomingMasked {
		return nil, fmt.Errorf("%s: masked credentials cannot be transferred to a changed destination", newProvider)
	}
	merged := cloneTicketConfig(existingCanon)
	if merged == nil {
		merged = map[string]string{}
	}
	if destChanged {
		for k := range merged {
			if isSensitiveTicketConfigKey(k) {
				delete(merged, k)
			}
		}
	}
	if key, raw := endpointConfigValue(incomingCanon); raw != "" {
		for mk := range merged {
			if isEndpointConfigKey(mk) {
				delete(merged, mk)
			}
		}
		merged[key] = raw
	}
	for k, v := range incomingCanon {
		if !isSensitiveTicketConfigKey(k) {
			if !isEndpointConfigKey(k) {
				merged[k] = v
			}
			continue
		}
		if isMaskedCredential(v) {
			if destChanged || existingCanon == nil {
				return nil, fmt.Errorf("%s: masked credentials cannot be transferred to a changed destination", newProvider)
			}
			prev := existingCanon[k]
			if strings.TrimSpace(prev) == "" || !secret.IsMasked(v, prev, 4) {
				return nil, fmt.Errorf("%s: masked credential %s cannot be resolved", newProvider, k)
			}
			merged[k] = prev
			continue
		}
		if v == "" {
			if destChanged {
				continue
			}
			if prev, ok := existingCanon[k]; ok {
				merged[k] = prev
			} else {
				merged[k] = ""
			}
			continue
		}
		merged[k] = v
	}
	return merged, nil
}

func MergeIntegrationConfig(provider models.TicketProvider, existing, incoming map[string]string) (map[string]string, error) {
	return MergeIntegrationConfigForProvider(provider, provider, existing, incoming)
}

func NormalizeTicketStatus(status string) string {
	s := strings.ToLower(strings.TrimSpace(status))
	s = strings.ReplaceAll(s, "_", " ")
	s = strings.ReplaceAll(s, "-", " ")
	switch s {
	case "open", "opened", "new", "todo", "to do", "triage", "backlog", "reopened", "reopen", "unstarted", "on hold", "1":
		return "open"
	case "in progress", "started", "in review", "active", "doing", "2", "3":
		return "in_progress"
	case "resolved", "done", "complete", "completed", "fixed", "6":
		return "resolved"
	case "closed", "cancelled", "canceled", "7", "8":
		return "closed"
	}
	switch {
	case strings.Contains(s, "cancel") || strings.Contains(s, "closed"):
		return "closed"
	case strings.Contains(s, "progress") || strings.Contains(s, "started") || strings.Contains(s, "review") || strings.Contains(s, "active"):
		return "in_progress"
	case strings.Contains(s, "resolved") || strings.Contains(s, "complete") || strings.Contains(s, "done") || strings.Contains(s, "fixed"):
		return "resolved"
	case strings.Contains(s, "open") || strings.Contains(s, "new") || strings.Contains(s, "todo") || strings.Contains(s, "triage") || strings.Contains(s, "backlog"):
		return "open"
	}
	return "open"
}

type sanitizedError struct {
	msg   string
	cause error
}

func (e *sanitizedError) Error() string { return e.msg }

func (e *sanitizedError) Unwrap() error { return e.cause }

func scrubTicketError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	redacted := netutil.RedactURLError(err)
	msg := collectors.ScrubSecrets(redacted.Error())
	if prefix != "" {
		msg = prefix + ": " + msg
	}
	return &sanitizedError{msg: msg, cause: err}
}

type providerBase struct {
	provider models.TicketProvider
	baseURL  string
	client   *http.Client
}

func newProviderBase(integ models.TicketIntegration, tlsCfg *tls.Config) (*providerBase, error) {
	if err := ValidateIntegrationConfig(integ.Provider, integ.Config); err != nil {
		return nil, err
	}
	endpoint := providerEndpointWithDefault(integ.Provider, integ.Config)
	baseURL, err := validateProviderEndpoint(integ.Provider, endpoint)
	if err != nil {
		return nil, err
	}
	baseURL = canonicalDestinationEndpoint(integ.Provider, baseURL)
	cfg := tlsCfg
	if cfg == nil {
		cfg = netutil.ClientTLSConfig()
	} else {
		cfg = cfg.Clone()
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	client := netutil.DefaultWebhookEgressPolicy().Client(providerRequestTimeout, cfg)
	return &providerBase{provider: integ.Provider, baseURL: baseURL, client: client}, nil
}

func NewProviderAdapter(integ models.TicketIntegration) (ProviderAdapter, error) {
	return NewProviderAdapterWithTLSConfig(integ, nil)
}

func NewProviderAdapterWithTLS(integ models.TicketIntegration, tlsCfg *tls.Config) (ProviderAdapter, error) {
	return NewProviderAdapterWithTLSConfig(integ, tlsCfg)
}

func NewProviderAdapterWithTLSConfig(integ models.TicketIntegration, tlsCfg *tls.Config) (ProviderAdapter, error) {
	base, err := newProviderBase(integ, tlsCfg)
	if err != nil {
		return nil, err
	}
	cfg := integ.Config
	switch integ.Provider {
	case models.TicketProviderJira:
		return &jiraAdapter{
			providerBase:      base,
			email:             cfgValue(cfg, "email", "username"),
			token:             cfgValue(cfg, "api_token", "token", "password", "secret", "api_key"),
			projectKey:        cfgValue(cfg, "project_key", "project"),
			issueType:         defaultString(cfgValue(cfg, "issue_type"), "Task"),
			closeTransitionID: cfgValue(cfg, "close_transition_id"),
		}, nil
	case models.TicketProviderGitHub:
		repo := cfgValue(cfg, "repo", "repository")
		if repo == "" {
			repo = cfgValue(cfg, "owner") + "/" + cfgValue(cfg, "repo_name", "name")
		}
		return &githubAdapter{
			providerBase: base,
			token:        cfgValue(cfg, "token", "api_token", "secret", "api_key"),
			repo:         repo,
		}, nil
	case models.TicketProviderGitLab:
		return &gitlabAdapter{
			providerBase: base,
			token:        cfgValue(cfg, "token", "api_token", "secret", "api_key"),
			project:      cfgValue(cfg, "project_id", "project", "project_path"),
		}, nil
	case models.TicketProviderLinear:
		return &linearAdapter{
			providerBase: base,
			apiKey:       cfgValue(cfg, "api_key", "token", "api_token", "secret"),
			teamID:       cfgValue(cfg, "team_id", "team"),
		}, nil
	case models.TicketProviderServiceNow:
		return &serviceNowAdapter{
			providerBase: base,
			username:     cfgValue(cfg, "username", "user"),
			password:     cfgValue(cfg, "password", "pass"),
			token:        cfgValue(cfg, "token", "api_token", "secret", "api_key"),
			table:        defaultString(cfgValue(cfg, "table"), "incident"),
			closeState:   defaultString(cfgValue(cfg, "close_state", "close_state_id"), "6"),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported ticket provider %q", integ.Provider)
	}
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func (b *providerBase) buildURL(path string, query url.Values) string {
	target := b.baseURL
	if path != "" {
		target = strings.TrimRight(b.baseURL, "/") + "/" + strings.TrimLeft(path, "/")
	}
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return target
}

func (b *providerBase) do(ctx context.Context, method, path string, query url.Values, headers map[string]string, payload any) (int, []byte, error) {
	status, _, body, err := b.doWithHeaders(ctx, method, path, query, headers, payload)
	return status, body, err
}

func (b *providerBase) doWithHeaders(ctx context.Context, method, path string, query url.Values, headers map[string]string, payload any) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, scrubTicketError(string(b.provider), err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	target := b.buildURL(path, query)
	if _, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(target); err != nil {
		return 0, nil, nil, scrubTicketError(string(b.provider), err)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
	if err != nil {
		return 0, nil, nil, scrubTicketError(string(b.provider), err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, nil, nil, scrubTicketError(string(b.provider), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return 0, nil, nil, scrubTicketError(string(b.provider), err)
	}
	if len(body) > maxProviderResponseBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("%s: response exceeds %d bytes", b.provider, maxProviderResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(body)
		if len(snippet) > 512 {
			snippet = snippet[:512]
		}
		snippet = collectors.ScrubSecrets(strings.TrimSpace(snippet))
		if snippet != "" {
			return resp.StatusCode, resp.Header, body, fmt.Errorf("%s: unexpected status %d: %s", b.provider, resp.StatusCode, snippet)
		}
		return resp.StatusCode, resp.Header, body, fmt.Errorf("%s: unexpected status %d", b.provider, resp.StatusCode)
	}
	return resp.StatusCode, resp.Header, body, nil
}

func decodeProviderJSON(provider models.TicketProvider, body []byte, out any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return scrubTicketError(string(provider), err)
	}
	return nil
}

type jiraAdapter struct {
	*providerBase
	email             string
	token             string
	projectKey        string
	issueType         string
	closeTransitionID string
}

func (a *jiraAdapter) headers() map[string]string {
	if strings.TrimSpace(a.email) == "" {
		return map[string]string{"Authorization": "Bearer " + a.token}
	}
	basic := base64.StdEncoding.EncodeToString([]byte(a.email + ":" + a.token))
	return map[string]string{"Authorization": "Basic " + basic}
}

func (a *jiraAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	description := strings.TrimSpace(req.Description)
	if req.DedupeTag != "" {
		if description != "" {
			description += "\n\n"
		}
		description += req.DedupeTag
	}
	labels := []string{}
	if req.DedupeTag != "" {
		labels = append(labels, req.DedupeTag)
	}
	payload := map[string]any{
		"fields": map[string]any{
			"project":     map[string]string{"key": a.projectKey},
			"summary":     req.Title,
			"description": description,
			"issuetype":   map[string]string{"name": a.issueType},
			"labels":      labels,
		},
	}
	_, body, err := a.do(ctx, http.MethodPost, "/rest/api/2/issue", nil, a.headers(), payload)
	if err != nil {
		return RemoteTicket{}, err
	}
	var resp struct {
		Key  string `json:"key"`
		Self string `json:"self"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return RemoteTicket{}, err
	}
	if resp.Key == "" {
		return RemoteTicket{}, fmt.Errorf("%s: create issue response missing key", a.provider)
	}
	return RemoteTicket{ExternalID: resp.Key, ExternalURL: a.baseURL + "/browse/" + resp.Key, Status: "open"}, nil
}

func (a *jiraAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	if strings.TrimSpace(dedupeTag) == "" {
		return nil, nil
	}
	jql := `labels = "` + strings.ReplaceAll(dedupeTag, `"`, "") + `" ORDER BY created ASC`
	query := url.Values{}
	query.Set("jql", jql)
	query.Set("maxResults", "1")
	_, body, err := a.do(ctx, http.MethodGet, "/rest/api/2/search", query, a.headers(), nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Issues []struct {
			Key string `json:"key"`
		} `json:"issues"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return nil, err
	}
	if len(resp.Issues) == 0 || resp.Issues[0].Key == "" {
		return nil, nil
	}
	key := resp.Issues[0].Key
	return &RemoteTicket{ExternalID: key, ExternalURL: a.baseURL + "/browse/" + key, Status: "open"}, nil
}

func (a *jiraAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	query := url.Values{}
	query.Set("fields", "status")
	_, body, err := a.do(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(externalID), query, a.headers(), nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Fields struct {
			Status struct {
				Name string `json:"name"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return "", err
	}
	return NormalizeTicketStatus(resp.Fields.Status.Name), nil
}

func (a *jiraAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	startAt := 0
	for page := 0; page < maxTicketListPages; page++ {
		query := url.Values{}
		query.Set("startAt", strconv.Itoa(startAt))
		query.Set("maxResults", "100")
		_, body, err := a.do(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(externalID)+"/comment", query, a.headers(), nil)
		if err != nil {
			return false, err
		}
		var resp struct {
			Comments []struct {
				Body string `json:"body"`
			} `json:"comments"`
			Total int `json:"total"`
		}
		if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
			return false, err
		}
		for _, comment := range resp.Comments {
			if strings.Contains(comment.Body, marker) {
				return true, nil
			}
		}
		if len(resp.Comments) == 0 {
			return false, nil
		}
		startAt += len(resp.Comments)
		if resp.Total > 0 {
			if startAt >= resp.Total {
				return false, nil
			}
		} else if len(resp.Comments) < 100 {
			return false, nil
		}
	}
	return false, fmt.Errorf("%s: comment search truncated after %d pages", a.provider, maxTicketListPages)
}

func (a *jiraAdapter) PostComment(ctx context.Context, externalID, body string) error {
	_, _, err := a.do(ctx, http.MethodPost, "/rest/api/2/issue/"+url.PathEscape(externalID)+"/comment", nil, a.headers(), map[string]string{"body": body})
	return err
}

func (a *jiraAdapter) CloseIssue(ctx context.Context, externalID, _ string) error {
	transitionID := strings.TrimSpace(a.closeTransitionID)
	if transitionID == "" {
		_, body, err := a.do(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(externalID)+"/transitions", nil, a.headers(), nil)
		if err != nil {
			return err
		}
		var resp struct {
			Transitions []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"transitions"`
		}
		if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
			return err
		}
		for _, tr := range resp.Transitions {
			name := strings.ToLower(tr.Name)
			if strings.Contains(name, "done") || strings.Contains(name, "closed") || strings.Contains(name, "close") {
				transitionID = tr.ID
				break
			}
		}
		if transitionID == "" {
			for _, tr := range resp.Transitions {
				name := strings.ToLower(tr.Name)
				if strings.Contains(name, "resolve") {
					transitionID = tr.ID
					break
				}
			}
		}
	}
	if transitionID == "" {
		if a.jiraAlreadyClosed(ctx, externalID) {
			return nil
		}
		return fmt.Errorf("%s: no closing transition available", a.provider)
	}
	payload := map[string]any{
		"transition": map[string]string{"id": transitionID},
	}
	_, _, err := a.do(ctx, http.MethodPost, "/rest/api/2/issue/"+url.PathEscape(externalID)+"/transitions", nil, a.headers(), payload)
	if err != nil {
		if a.jiraAlreadyClosed(ctx, externalID) {
			return nil
		}
		return err
	}
	return nil
}

func (a *jiraAdapter) jiraAlreadyClosed(ctx context.Context, externalID string) bool {
	status, err := a.GetStatus(ctx, externalID)
	if err != nil {
		return false
	}
	return status == "closed" || status == "resolved"
}

type githubAdapter struct {
	*providerBase
	token string
	repo  string
}

func (a *githubAdapter) headers() map[string]string {
	return map[string]string{
		"Authorization":        "Bearer " + a.token,
		"X-GitHub-Api-Version": "2022-11-28",
	}
}

func (a *githubAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	body := strings.TrimSpace(req.Description)
	if req.DedupeTag != "" {
		if body != "" {
			body += "\n\n"
		}
		body += req.DedupeTag
	}
	payload := map[string]any{"title": req.Title, "body": body}
	if req.DedupeTag != "" {
		payload["labels"] = []string{req.DedupeTag}
	}
	_, respBody, err := a.do(ctx, http.MethodPost, "/repos/"+a.repo+"/issues", nil, a.headers(), payload)
	if err != nil {
		return RemoteTicket{}, err
	}
	var resp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
	}
	if err := decodeProviderJSON(a.provider, respBody, &resp); err != nil {
		return RemoteTicket{}, err
	}
	if resp.Number == 0 {
		return RemoteTicket{}, fmt.Errorf("%s: create issue response missing number", a.provider)
	}
	return RemoteTicket{ExternalID: strconv.Itoa(resp.Number), ExternalURL: resp.HTMLURL, Status: NormalizeTicketStatus(resp.State)}, nil
}

func (a *githubAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	if strings.TrimSpace(dedupeTag) == "" {
		return nil, nil
	}
	query := url.Values{}
	query.Set("q", fmt.Sprintf(`repo:%s is:issue label:"%s"`, a.repo, dedupeTag))
	_, body, err := a.do(ctx, http.MethodGet, "/search/issues", query, a.headers(), nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Items []struct {
			Number  int    `json:"number"`
			HTMLURL string `json:"html_url"`
			State   string `json:"state"`
		} `json:"items"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return nil, err
	}
	if len(resp.Items) == 0 || resp.Items[0].Number == 0 {
		return nil, nil
	}
	item := resp.Items[0]
	return &RemoteTicket{ExternalID: strconv.Itoa(item.Number), ExternalURL: item.HTMLURL, Status: NormalizeTicketStatus(item.State)}, nil
}

func (a *githubAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	_, body, err := a.do(ctx, http.MethodGet, "/repos/"+a.repo+"/issues/"+url.PathEscape(externalID), nil, a.headers(), nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		State string `json:"state"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return "", err
	}
	return NormalizeTicketStatus(resp.State), nil
}

func linkHeaderHasNext(link string) bool {
	for _, part := range strings.Split(link, ",") {
		lower := strings.ToLower(part)
		if strings.Contains(lower, `rel="next"`) || strings.Contains(lower, "rel=next") {
			return true
		}
	}
	return false
}

func (a *githubAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	const perPage = 100
	for page := 1; page <= maxTicketListPages; page++ {
		query := url.Values{}
		query.Set("per_page", strconv.Itoa(perPage))
		query.Set("page", strconv.Itoa(page))
		_, headers, body, err := a.doWithHeaders(ctx, http.MethodGet, "/repos/"+a.repo+"/issues/"+url.PathEscape(externalID)+"/comments", query, a.headers(), nil)
		if err != nil {
			return false, err
		}
		var comments []struct {
			Body string `json:"body"`
		}
		if err := decodeProviderJSON(a.provider, body, &comments); err != nil {
			return false, err
		}
		for _, comment := range comments {
			if strings.Contains(comment.Body, marker) {
				return true, nil
			}
		}
		if linkHeaderHasNext(headers.Get("Link")) {
			continue
		}
		if len(comments) < perPage {
			return false, nil
		}
	}
	return false, fmt.Errorf("%s: comment search truncated after %d pages", a.provider, maxTicketListPages)
}

func (a *githubAdapter) PostComment(ctx context.Context, externalID, body string) error {
	_, _, err := a.do(ctx, http.MethodPost, "/repos/"+a.repo+"/issues/"+url.PathEscape(externalID)+"/comments", nil, a.headers(), map[string]string{"body": body})
	return err
}

func (a *githubAdapter) CloseIssue(ctx context.Context, externalID, _ string) error {
	payload := map[string]string{"state": "closed", "state_reason": "completed"}
	_, _, err := a.do(ctx, http.MethodPatch, "/repos/"+a.repo+"/issues/"+url.PathEscape(externalID), nil, a.headers(), payload)
	return err
}

type gitlabAdapter struct {
	*providerBase
	token   string
	project string
}

func (a *gitlabAdapter) headers() map[string]string {
	return map[string]string{"PRIVATE-TOKEN": a.token}
}

func (a *gitlabAdapter) projectPath() string {
	return url.PathEscape(a.project)
}

func (a *gitlabAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	body := strings.TrimSpace(req.Description)
	if req.DedupeTag != "" {
		if body != "" {
			body += "\n\n"
		}
		body += req.DedupeTag
	}
	payload := map[string]any{"title": req.Title, "description": body}
	if req.DedupeTag != "" {
		payload["labels"] = req.DedupeTag
	}
	_, respBody, err := a.do(ctx, http.MethodPost, "/api/v4/projects/"+a.projectPath()+"/issues", nil, a.headers(), payload)
	if err != nil {
		return RemoteTicket{}, err
	}
	var resp struct {
		IID    int    `json:"iid"`
		WebURL string `json:"web_url"`
		State  string `json:"state"`
	}
	if err := decodeProviderJSON(a.provider, respBody, &resp); err != nil {
		return RemoteTicket{}, err
	}
	if resp.IID == 0 {
		return RemoteTicket{}, fmt.Errorf("%s: create issue response missing iid", a.provider)
	}
	return RemoteTicket{ExternalID: strconv.Itoa(resp.IID), ExternalURL: resp.WebURL, Status: NormalizeTicketStatus(resp.State)}, nil
}

func (a *gitlabAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	if strings.TrimSpace(dedupeTag) == "" {
		return nil, nil
	}
	query := url.Values{}
	query.Set("labels", dedupeTag)
	query.Set("state", "all")
	query.Set("per_page", "1")
	_, body, err := a.do(ctx, http.MethodGet, "/api/v4/projects/"+a.projectPath()+"/issues", query, a.headers(), nil)
	if err != nil {
		return nil, err
	}
	var issues []struct {
		IID    int    `json:"iid"`
		WebURL string `json:"web_url"`
		State  string `json:"state"`
	}
	if err := decodeProviderJSON(a.provider, body, &issues); err != nil {
		return nil, err
	}
	if len(issues) == 0 || issues[0].IID == 0 {
		return nil, nil
	}
	item := issues[0]
	return &RemoteTicket{ExternalID: strconv.Itoa(item.IID), ExternalURL: item.WebURL, Status: NormalizeTicketStatus(item.State)}, nil
}

func (a *gitlabAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	_, body, err := a.do(ctx, http.MethodGet, "/api/v4/projects/"+a.projectPath()+"/issues/"+url.PathEscape(externalID), nil, a.headers(), nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		State string `json:"state"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return "", err
	}
	return NormalizeTicketStatus(resp.State), nil
}

func (a *gitlabAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	const perPage = 100
	page := 1
	for pages := 0; pages < maxTicketListPages; pages++ {
		query := url.Values{}
		query.Set("per_page", strconv.Itoa(perPage))
		query.Set("page", strconv.Itoa(page))
		_, headers, body, err := a.doWithHeaders(ctx, http.MethodGet, "/api/v4/projects/"+a.projectPath()+"/issues/"+url.PathEscape(externalID)+"/notes", query, a.headers(), nil)
		if err != nil {
			return false, err
		}
		var notes []struct {
			Body string `json:"body"`
		}
		if err := decodeProviderJSON(a.provider, body, &notes); err != nil {
			return false, err
		}
		for _, note := range notes {
			if strings.Contains(note.Body, marker) {
				return true, nil
			}
		}
		vals := headers.Values("X-Next-Page")
		if len(vals) > 0 {
			next := strings.TrimSpace(vals[0])
			if next == "" {
				return false, nil
			}
			nextPage, convErr := strconv.Atoi(next)
			if convErr != nil || nextPage <= page {
				return false, nil
			}
			page = nextPage
			continue
		}
		if len(notes) < perPage {
			return false, nil
		}
		page++
	}
	return false, fmt.Errorf("%s: comment search truncated after %d pages", a.provider, maxTicketListPages)
}

func (a *gitlabAdapter) PostComment(ctx context.Context, externalID, body string) error {
	_, _, err := a.do(ctx, http.MethodPost, "/api/v4/projects/"+a.projectPath()+"/issues/"+url.PathEscape(externalID)+"/notes", nil, a.headers(), map[string]string{"body": body})
	return err
}

func (a *gitlabAdapter) CloseIssue(ctx context.Context, externalID, _ string) error {
	_, _, err := a.do(ctx, http.MethodPut, "/api/v4/projects/"+a.projectPath()+"/issues/"+url.PathEscape(externalID), nil, a.headers(), map[string]string{"state_event": "close"})
	return err
}

type linearAdapter struct {
	*providerBase
	apiKey string
	teamID string
}

func (a *linearAdapter) doGraphQL(ctx context.Context, query string, variables map[string]any, out any) error {
	_, body, err := a.do(ctx, http.MethodPost, "", nil, map[string]string{"Authorization": a.apiKey}, map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := decodeProviderJSON(a.provider, body, &envelope); err != nil {
		return err
	}
	if len(envelope.Errors) > 0 {
		return fmt.Errorf("%s: graphql error: %s", a.provider, envelope.Errors[0].Message)
	}
	if out == nil || len(envelope.Data) == 0 {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return scrubTicketError(string(a.provider), err)
	}
	return nil
}

func linearStatus(stateType, stateName string) string {
	switch strings.ToLower(strings.TrimSpace(stateType)) {
	case "triage", "backlog", "unstarted":
		return "open"
	case "started":
		return "in_progress"
	case "completed":
		return "resolved"
	case "canceled", "cancelled":
		return "closed"
	}
	return NormalizeTicketStatus(stateName)
}

func (a *linearAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	description := strings.TrimSpace(req.Description)
	if req.DedupeTag != "" {
		if description != "" {
			description += "\n\n"
		}
		description += req.DedupeTag
	}
	query := `mutation IssueCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url state { name type } } } }`
	vars := map[string]any{"input": map[string]any{"teamId": a.teamID, "title": req.Title, "description": description}}
	var data struct {
		IssueCreate struct {
			Success bool `json:"success"`
			Issue   struct {
				ID         string `json:"id"`
				Identifier string `json:"identifier"`
				URL        string `json:"url"`
				State      struct {
					Name string `json:"name"`
					Type string `json:"type"`
				} `json:"state"`
			} `json:"issue"`
		} `json:"issueCreate"`
	}
	if err := a.doGraphQL(ctx, query, vars, &data); err != nil {
		return RemoteTicket{}, err
	}
	if !data.IssueCreate.Success || data.IssueCreate.Issue.ID == "" {
		return RemoteTicket{}, fmt.Errorf("%s: issueCreate returned no issue", a.provider)
	}
	issue := data.IssueCreate.Issue
	return RemoteTicket{ExternalID: issue.ID, ExternalURL: issue.URL, Status: linearStatus(issue.State.Type, issue.State.Name)}, nil
}

func (a *linearAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	if strings.TrimSpace(dedupeTag) == "" {
		return nil, nil
	}
	query := `query Issues($filter: IssueFilter, $after: String) { issues(filter: $filter, first: 50, after: $after) { pageInfo { hasNextPage endCursor } nodes { id identifier url description state { name type } } } }`
	filter := map[string]any{"team": map[string]any{"id": map[string]any{"eq": a.teamID}}}
	var after any
	for page := 0; page < maxTicketListPages; page++ {
		vars := map[string]any{"filter": filter, "after": after}
		var data struct {
			Issues struct {
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
				Nodes []struct {
					ID          string `json:"id"`
					Identifier  string `json:"identifier"`
					URL         string `json:"url"`
					Description string `json:"description"`
					State       struct {
						Name string `json:"name"`
						Type string `json:"type"`
					} `json:"state"`
				} `json:"nodes"`
			} `json:"issues"`
		}
		if err := a.doGraphQL(ctx, query, vars, &data); err != nil {
			return nil, err
		}
		for _, node := range data.Issues.Nodes {
			if node.ID != "" && strings.Contains(node.Description, dedupeTag) {
				return &RemoteTicket{ExternalID: node.ID, ExternalURL: node.URL, Status: linearStatus(node.State.Type, node.State.Name)}, nil
			}
		}
		if !data.Issues.PageInfo.HasNextPage {
			return nil, nil
		}
		if strings.TrimSpace(data.Issues.PageInfo.EndCursor) == "" {
			return nil, fmt.Errorf("%s: dedupe pagination missing cursor", a.provider)
		}
		after = data.Issues.PageInfo.EndCursor
	}
	return nil, fmt.Errorf("%s: dedupe search truncated after %d pages", a.provider, maxTicketListPages)
}

func (a *linearAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	query := `query Issue($id: String!) { issue(id: $id) { state { name type } } }`
	var data struct {
		Issue struct {
			State struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"state"`
		} `json:"issue"`
	}
	if err := a.doGraphQL(ctx, query, map[string]any{"id": externalID}, &data); err != nil {
		return "", err
	}
	return linearStatus(data.Issue.State.Type, data.Issue.State.Name), nil
}

func (a *linearAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	query := `query IssueComments($id: String!, $after: String) { issue(id: $id) { comments(first: 100, after: $after) { pageInfo { hasNextPage endCursor } nodes { body } } } }`
	var after any
	for page := 0; page < maxTicketListPages; page++ {
		var data struct {
			Issue struct {
				Comments struct {
					PageInfo struct {
						HasNextPage bool   `json:"hasNextPage"`
						EndCursor   string `json:"endCursor"`
					} `json:"pageInfo"`
					Nodes []struct {
						Body string `json:"body"`
					} `json:"nodes"`
				} `json:"comments"`
			} `json:"issue"`
		}
		if err := a.doGraphQL(ctx, query, map[string]any{"id": externalID, "after": after}, &data); err != nil {
			return false, err
		}
		for _, node := range data.Issue.Comments.Nodes {
			if strings.Contains(node.Body, marker) {
				return true, nil
			}
		}
		if !data.Issue.Comments.PageInfo.HasNextPage {
			return false, nil
		}
		if strings.TrimSpace(data.Issue.Comments.PageInfo.EndCursor) == "" {
			return false, fmt.Errorf("%s: comment pagination missing cursor", a.provider)
		}
		after = data.Issue.Comments.PageInfo.EndCursor
	}
	return false, fmt.Errorf("%s: comment search truncated after %d pages", a.provider, maxTicketListPages)
}

func (a *linearAdapter) PostComment(ctx context.Context, externalID, body string) error {
	query := `mutation CommentCreate($input: CommentCreateInput!) { commentCreate(input: $input) { success comment { id } } }`
	vars := map[string]any{"input": map[string]any{"issueId": externalID, "body": body}}
	var data struct {
		CommentCreate struct {
			Success bool `json:"success"`
		} `json:"commentCreate"`
	}
	if err := a.doGraphQL(ctx, query, vars, &data); err != nil {
		return err
	}
	if !data.CommentCreate.Success {
		return fmt.Errorf("%s: commentCreate failed", a.provider)
	}
	return nil
}

func (a *linearAdapter) CloseIssue(ctx context.Context, externalID, _ string) error {
	query := `query IssueStates($id: String!) { issue(id: $id) { team { states(first: 100) { nodes { id name type } } } } }`
	var data struct {
		Issue struct {
			Team struct {
				States struct {
					Nodes []struct {
						ID   string `json:"id"`
						Name string `json:"name"`
						Type string `json:"type"`
					} `json:"nodes"`
				} `json:"states"`
			} `json:"team"`
		} `json:"issue"`
	}
	if err := a.doGraphQL(ctx, query, map[string]any{"id": externalID}, &data); err != nil {
		return err
	}
	stateID := ""
	for _, node := range data.Issue.Team.States.Nodes {
		if strings.EqualFold(node.Type, "completed") {
			stateID = node.ID
			break
		}
	}
	if stateID == "" {
		for _, node := range data.Issue.Team.States.Nodes {
			if strings.EqualFold(node.Type, "canceled") || strings.EqualFold(node.Type, "cancelled") {
				stateID = node.ID
				break
			}
		}
	}
	if stateID == "" {
		return fmt.Errorf("%s: no closing workflow state available", a.provider)
	}
	update := `mutation IssueUpdate($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success } }`
	var updated struct {
		IssueUpdate struct {
			Success bool `json:"success"`
		} `json:"issueUpdate"`
	}
	if err := a.doGraphQL(ctx, update, map[string]any{"id": externalID, "input": map[string]any{"stateId": stateID}}, &updated); err != nil {
		return err
	}
	if !updated.IssueUpdate.Success {
		return fmt.Errorf("%s: issueUpdate failed", a.provider)
	}
	return nil
}

type serviceNowAdapter struct {
	*providerBase
	username   string
	password   string
	token      string
	table      string
	closeState string
}

func (a *serviceNowAdapter) headers() map[string]string {
	if strings.TrimSpace(a.username) == "" || strings.TrimSpace(a.password) == "" {
		return map[string]string{"Authorization": "Bearer " + a.token}
	}
	basic := base64.StdEncoding.EncodeToString([]byte(a.username + ":" + a.password))
	return map[string]string{"Authorization": "Basic " + basic}
}

func serviceNowUrgency(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical:
		return "1"
	case models.SeverityHigh:
		return "2"
	case models.SeverityMedium:
		return "3"
	default:
		return "4"
	}
}

func (a *serviceNowAdapter) tablePath() string {
	return "/api/now/table/" + url.PathEscape(a.table)
}

func (a *serviceNowAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	description := strings.TrimSpace(req.Description)
	if req.DedupeTag != "" {
		if description != "" {
			description += "\n\n"
		}
		description += req.DedupeTag
	}
	payload := map[string]any{
		"short_description": req.Title,
		"description":       description,
		"category":          "Vulnerability",
		"urgency":           serviceNowUrgency(req.Severity),
		"impact":            serviceNowUrgency(req.Severity),
	}
	_, body, err := a.do(ctx, http.MethodPost, a.tablePath(), nil, a.headers(), payload)
	if err != nil {
		return RemoteTicket{}, err
	}
	var resp struct {
		Result struct {
			SysID  string `json:"sys_id"`
			Number string `json:"number"`
		} `json:"result"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return RemoteTicket{}, err
	}
	sysID := resp.Result.SysID
	if sysID == "" {
		sysID = resp.Result.Number
	}
	if sysID == "" {
		return RemoteTicket{}, fmt.Errorf("%s: create record response missing sys_id", a.provider)
	}
	externalURL := a.baseURL + "/nav_to.do?uri=" + url.QueryEscape(a.table+".do?sys_id="+resp.Result.SysID)
	return RemoteTicket{ExternalID: sysID, ExternalURL: externalURL, Status: "open"}, nil
}

func (a *serviceNowAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	if strings.TrimSpace(dedupeTag) == "" {
		return nil, nil
	}
	query := url.Values{}
	query.Set("sysparm_query", "descriptionLIKE"+dedupeTag)
	query.Set("sysparm_limit", "1")
	_, body, err := a.do(ctx, http.MethodGet, a.tablePath(), query, a.headers(), nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Result []struct {
			SysID  string `json:"sys_id"`
			Number string `json:"number"`
			State  string `json:"state"`
		} `json:"result"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return nil, err
	}
	if len(resp.Result) == 0 || resp.Result[0].SysID == "" {
		return nil, nil
	}
	item := resp.Result[0]
	externalURL := a.baseURL + "/nav_to.do?uri=" + url.QueryEscape(a.table+".do?sys_id="+item.SysID)
	return &RemoteTicket{ExternalID: item.SysID, ExternalURL: externalURL, Status: serviceNowStatus(item.State)}, nil
}

func serviceNowStatus(raw string) string {
	switch strings.TrimSpace(raw) {
	case "1":
		return "open"
	case "2", "3":
		return "in_progress"
	case "6":
		return "resolved"
	case "7", "8":
		return "closed"
	}
	return NormalizeTicketStatus(raw)
}

func rawJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

func (a *serviceNowAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	query := url.Values{}
	query.Set("sysparm_fields", "state")
	_, body, err := a.do(ctx, http.MethodGet, a.tablePath()+"/"+url.PathEscape(externalID), query, a.headers(), nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := decodeProviderJSON(a.provider, body, &resp); err != nil {
		return "", err
	}
	return serviceNowStatus(rawJSONString(resp.Result["state"])), nil
}

func (a *serviceNowAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	recordQuery := url.Values{}
	recordQuery.Set("sysparm_fields", "work_notes,comments")
	_, body, err := a.do(ctx, http.MethodGet, a.tablePath()+"/"+url.PathEscape(externalID), recordQuery, a.headers(), nil)
	if err != nil {
		return false, err
	}
	var record struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := decodeProviderJSON(a.provider, body, &record); err != nil {
		return false, err
	}
	for _, key := range []string{"work_notes", "comments"} {
		if strings.Contains(rawJSONString(record.Result[key]), marker) {
			return true, nil
		}
	}
	const pageSize = 100
	lastPageSize := 0
	for page := 0; page < maxTicketListPages; page++ {
		query := url.Values{}
		query.Set("sysparm_query", "element_id="+externalID)
		query.Set("sysparm_fields", "value")
		query.Set("sysparm_limit", strconv.Itoa(pageSize))
		query.Set("sysparm_offset", strconv.Itoa(page*pageSize))
		_, pageBody, pageErr := a.do(ctx, http.MethodGet, "/api/now/table/sys_journal_field", query, a.headers(), nil)
		if pageErr != nil {
			return false, pageErr
		}
		var journal struct {
			Result []struct {
				Value json.RawMessage `json:"value"`
			} `json:"result"`
		}
		if err := decodeProviderJSON(a.provider, pageBody, &journal); err != nil {
			return false, err
		}
		lastPageSize = len(journal.Result)
		for _, entry := range journal.Result {
			if strings.Contains(rawJSONString(entry.Value), marker) {
				return true, nil
			}
		}
		if lastPageSize < pageSize {
			return false, nil
		}
	}
	if lastPageSize >= pageSize {
		return false, fmt.Errorf("%s: journal pagination truncated after %d pages", a.provider, maxTicketListPages)
	}
	return false, nil
}

func (a *serviceNowAdapter) PostComment(ctx context.Context, externalID, body string) error {
	_, _, err := a.do(ctx, http.MethodPatch, a.tablePath()+"/"+url.PathEscape(externalID), nil, a.headers(), map[string]string{"work_notes": body})
	return err
}

func stripProofMarker(note string) string {
	parts := strings.Fields(note)
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.HasPrefix(part, "vulnfrog-proof:") {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, " ")
}

func (a *serviceNowAdapter) CloseIssue(ctx context.Context, externalID, resolutionNote string) error {
	closeState := strings.TrimSpace(a.closeState)
	if closeState == "" {
		closeState = "6"
	}
	payload := map[string]string{
		"state":       closeState,
		"close_code":  "Solved",
		"close_notes": stripProofMarker(resolutionNote),
	}
	_, _, err := a.do(ctx, http.MethodPatch, a.tablePath()+"/"+url.PathEscape(externalID), nil, a.headers(), payload)
	return err
}
