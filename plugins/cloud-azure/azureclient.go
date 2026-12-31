package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTokenBaseURL   = "https://login.microsoftonline.com"
	DefaultARMBaseURL     = "https://management.azure.com"
	maxLivePages          = 20
	defaultRequestTimeout = 20 * time.Second
)

var (
	ErrAirgapBlocked = errors.New("airgap mode blocks live Azure network access")

	uuidPattern         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	tenantLabelPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$`)
	clientIDPattern     = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,256}$`)
	bearerPattern       = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	jwtPattern          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	secretAssignPattern = regexp.MustCompile(`(?i)(client_secret|access_token)\s*[=:]\s*[^\s&"']+`)
)

type ClientOptions struct {
	TenantID       string
	ClientID       string
	ClientSecret   string
	AccessToken    string
	SubscriptionID string
	Airgap         bool
	Timeout        time.Duration
	Now            func() time.Time

	allowTestEndpoints bool
	tokenBaseURL       string
	armBaseURL         string
	rootCAs            *x509.CertPool
}

type AzureClient struct {
	tenantID       string
	clientID       string
	clientSecret   string
	accessToken    string
	tokenStatic    bool
	subscriptionID string
	airgap         bool
	tokenBase      *url.URL
	armBase        *url.URL
	httpClient     *http.Client
	timeout        time.Duration
	now            func() time.Time

	tokenMu     sync.Mutex
	tokenExpiry time.Time
}

func validateTenantID(raw string) error {
	tenant := strings.TrimSpace(raw)
	if tenant == "" {
		return fmt.Errorf("Azure tenant ID is required")
	}
	if len(tenant) > 128 || strings.Contains(tenant, "..") {
		return fmt.Errorf("invalid Azure tenant ID")
	}
	if uuidPattern.MatchString(tenant) {
		return nil
	}
	if !tenantLabelPattern.MatchString(tenant) {
		return fmt.Errorf("invalid Azure tenant ID")
	}
	return nil
}

func validateSubscriptionID(raw string) (string, error) {
	sub := strings.TrimSpace(raw)
	if sub == "" || !uuidPattern.MatchString(sub) {
		return "", fmt.Errorf("invalid Azure subscription ID: expected a UUID")
	}
	return sub, nil
}

func validateClientID(raw string) error {
	id := strings.TrimSpace(raw)
	if id == "" || !clientIDPattern.MatchString(id) {
		return fmt.Errorf("invalid Azure client ID")
	}
	return nil
}

func parseBaseURL(label, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s URL", label)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s URL must not include user information", label)
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("%s URL must not include a query or fragment", label)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%s URL must use https", label)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%s URL requires a host", label)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("%s URL must not include a path", label)
	}
	u.Scheme = "https"
	u.Path = ""
	return u, nil
}

func NewAzureClient(opts ClientOptions) (*AzureClient, error) {
	if opts.Airgap {
		return nil, fmt.Errorf("%w: live Azure client refused", ErrAirgapBlocked)
	}
	sub, err := validateSubscriptionID(opts.SubscriptionID)
	if err != nil {
		return nil, err
	}
	tenant := strings.TrimSpace(opts.TenantID)
	if tenant != "" {
		if err := validateTenantID(tenant); err != nil {
			return nil, err
		}
	}
	clientID := strings.TrimSpace(opts.ClientID)
	if clientID != "" {
		if err := validateClientID(clientID); err != nil {
			return nil, err
		}
	}
	accessToken := strings.TrimSpace(opts.AccessToken)
	if accessToken == "" {
		if tenant == "" {
			return nil, fmt.Errorf("live Azure mode requires AZURE_TENANT_ID or AZURE_ACCESS_TOKEN")
		}
		if clientID == "" || opts.ClientSecret == "" {
			return nil, fmt.Errorf("live Azure mode requires AZURE_CLIENT_ID and AZURE_CLIENT_SECRET")
		}
	}
	tokenBaseRaw := DefaultTokenBaseURL
	armBaseRaw := DefaultARMBaseURL
	if opts.allowTestEndpoints {
		if strings.TrimSpace(opts.tokenBaseURL) != "" {
			tokenBaseRaw = opts.tokenBaseURL
		}
		if strings.TrimSpace(opts.armBaseURL) != "" {
			armBaseRaw = opts.armBaseURL
		}
	}
	tokenBase, err := parseBaseURL("Azure token endpoint", tokenBaseRaw)
	if err != nil {
		return nil, err
	}
	armBase, err := parseBaseURL("Azure ARM endpoint", armBaseRaw)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			RootCAs:          opts.rootCAs,
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &AzureClient{
		tenantID:       tenant,
		clientID:       clientID,
		clientSecret:   opts.ClientSecret,
		accessToken:    accessToken,
		tokenStatic:    accessToken != "",
		subscriptionID: sub,
		airgap:         false,
		tokenBase:      tokenBase,
		armBase:        armBase,
		httpClient:     httpClient,
		timeout:        timeout,
		now:            nowFn,
	}, nil
}

func (c *AzureClient) Airgap() bool {
	return c.airgap
}

func (c *AzureClient) SubscriptionID() string {
	return c.subscriptionID
}

func (c *AzureClient) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.timeout)
}

func (c *AzureClient) ensureToken(ctx context.Context) (string, error) {
	if c.airgap {
		return "", fmt.Errorf("%w: Azure token use refused", ErrAirgapBlocked)
	}
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if c.accessToken != "" && (c.tokenStatic || c.now().Before(c.tokenExpiry)) {
		return c.accessToken, nil
	}
	if err := validateTenantID(c.tenantID); err != nil {
		return "", err
	}
	if c.clientID == "" || c.clientSecret == "" {
		return "", fmt.Errorf("Azure client credentials are not configured")
	}
	tokenURL := strings.TrimRight(c.tokenBase.String(), "/") + "/" + url.PathEscape(c.tenantID) + "/oauth2/v2.0/token"
	form := url.Values{}
	form.Set("client_id", c.clientID)
	form.Set("client_secret", c.clientSecret)
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "https://management.azure.com/.default")
	reqCtx, cancel := c.withTimeout(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build Azure token request: %s", c.sanitizeLocked(err.Error()))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("Azure token exchange request failed: %s", c.sanitizeLocked(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location == "" {
			location = "none"
		}
		return "", fmt.Errorf("Azure token exchange rejected redirect (status %d, location %s); redirects are disabled", resp.StatusCode, c.sanitizeLocked(location))
	}
	body, readErr := readBoundedBody(resp.Body, MaxTokenBodySize)
	if readErr != nil {
		return "", fmt.Errorf("Azure token response read failed: %s", c.sanitizeLocked(readErr.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errResp)
		code := strings.TrimSpace(errResp.Error)
		if code == "" {
			code = http.StatusText(resp.StatusCode)
		}
		return "", fmt.Errorf("Azure token exchange failed: HTTP %d (%s)", resp.StatusCode, c.sanitizeLocked(code))
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("parse Azure token response: %s", c.sanitizeLocked(err.Error()))
	}
	token := strings.TrimSpace(tokenResp.AccessToken)
	if token == "" {
		return "", fmt.Errorf("Azure token response missing access_token")
	}
	if tokenResp.TokenType != "" && !strings.EqualFold(strings.TrimSpace(tokenResp.TokenType), "Bearer") {
		return "", fmt.Errorf("Azure token response returned unsupported token type")
	}
	expires := time.Duration(tokenResp.ExpiresIn) * time.Second
	if expires <= 0 {
		expires = 5 * time.Minute
	}
	skew := 30 * time.Second
	if skew >= expires {
		skew = expires / 2
	}
	c.accessToken = token
	c.tokenExpiry = c.now().Add(expires - skew)
	return token, nil
}

func (c *AzureClient) validateARMURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid Azure ARM URL: %s", c.sanitize(err.Error()))
	}
	if u.User != nil {
		return nil, fmt.Errorf("Azure ARM URL must not include user information")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("Azure ARM URL requires an absolute https URL")
	}
	if !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Scheme, c.armBase.Scheme) {
		return nil, fmt.Errorf("Azure ARM URL must use https")
	}
	if !sameHTTPSHost(u, c.armBase) {
		return nil, fmt.Errorf("Azure ARM URL host is not allowed: %s", truncateText(u.Host, 120))
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("Azure ARM URL must not include a fragment")
	}
	for _, segment := range strings.Split(u.EscapedPath(), "/") {
		if segment == ".." || strings.Contains(segment, "\\") || strings.Contains(segment, "%2e") || strings.Contains(segment, "%2E") {
			return nil, fmt.Errorf("Azure ARM URL must not contain path traversal")
		}
	}
	return u, nil
}

func (c *AzureClient) armURL(path string, query url.Values) string {
	u := *c.armBase
	prefix := strings.TrimRight(u.Path, "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = prefix + path
	u.RawPath = ""
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (c *AzureClient) armGet(ctx context.Context, rawURL string) ([]byte, error) {
	if c.airgap {
		return nil, fmt.Errorf("%w: Azure ARM request refused", ErrAirgapBlocked)
	}
	u, err := c.validateARMURL(rawURL)
	if err != nil {
		return nil, err
	}
	token, err := c.ensureToken(ctx)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := c.withTimeout(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build Azure ARM request: %s", c.sanitize(err.Error()))
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vulnfrog-plugin-azure/"+PluginVersion)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Azure ARM request failed: %s", c.sanitize(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location == "" {
			location = "none"
		}
		return nil, fmt.Errorf("Azure ARM request rejected redirect (status %d, location %s); redirects are disabled", resp.StatusCode, c.sanitize(location))
	}
	body, readErr := readBoundedBody(resp.Body, MaxResponseBodySize)
	if readErr != nil {
		return nil, fmt.Errorf("Azure ARM response read failed: %s", c.sanitize(readErr.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAzureError(body, resp.StatusCode, c.sanitize)
	}
	return body, nil
}

func (c *AzureClient) collectARM(ctx context.Context, initialURL string, handle func(json.RawMessage) error) (bool, error) {
	next := strings.TrimSpace(initialURL)
	if next == "" {
		return false, fmt.Errorf("Azure ARM list URL is required")
	}
	for page := 0; page < maxLivePages; page++ {
		if _, err := c.validateARMURL(next); err != nil {
			return false, err
		}
		body, err := c.armGet(ctx, next)
		if err != nil {
			return false, err
		}
		var envelope struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return false, fmt.Errorf("parse Azure ARM list response: %s", c.sanitize(err.Error()))
		}
		for _, item := range envelope.Value {
			if err := handle(item); err != nil {
				return false, err
			}
		}
		next = strings.TrimSpace(envelope.NextLink)
		if next == "" {
			return false, nil
		}
	}
	return true, nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return body, nil
}

type AzureError struct {
	Operation  string
	StatusCode int
	Code       string
	Message    string
}

func (e *AzureError) Error() string {
	code := e.Code
	if code == "" {
		code = fmt.Sprintf("HTTP%d", e.StatusCode)
	}
	message := e.Message
	if message == "" {
		message = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("azure %s failed: %s (status %d): %s", e.Operation, code, e.StatusCode, message)
}

func parseAzureError(body []byte, status int, sanitize func(string) string) *AzureError {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &envelope)
	code := strings.TrimSpace(envelope.Error.Code)
	if code == "" {
		code = strings.TrimSpace(envelope.Code)
	}
	message := strings.TrimSpace(envelope.Error.Message)
	if message == "" {
		message = strings.TrimSpace(envelope.Message)
	}
	if code == "" {
		code = fmt.Sprintf("HTTP%d", status)
	}
	if message == "" {
		message = http.StatusText(status)
	}
	return &AzureError{
		Operation:  "ARM request",
		StatusCode: status,
		Code:       sanitize(code),
		Message:    sanitize(message),
	}
}

func isAccessDenied(err error) bool {
	var azureErr *AzureError
	if !errors.As(err, &azureErr) {
		return false
	}
	if azureErr.StatusCode == http.StatusForbidden {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(azureErr.Code), "AuthorizationFailed")
}

func sameHTTPSHost(a, b *url.URL) bool {
	portA, portB := a.Port(), b.Port()
	if portA == "" {
		portA = "443"
	}
	if portB == "" {
		portB = "443"
	}
	return strings.EqualFold(a.Hostname(), b.Hostname()) && portA == portB
}

func (c *AzureClient) sanitize(message string) string {
	c.tokenMu.Lock()
	tok := c.accessToken
	c.tokenMu.Unlock()
	return c.sanitizeWithToken(message, tok)
}

func (c *AzureClient) sanitizeLocked(message string) string {
	return c.sanitizeWithToken(message, c.accessToken)
}

func (c *AzureClient) sanitizeWithToken(message, tok string) string {
	for _, secret := range []string{c.clientSecret, tok} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	return scrubSecretsText(message)
}

func scrubSecretsText(message string) string {
	message = bearerPattern.ReplaceAllString(message, "Bearer [redacted]")
	message = jwtPattern.ReplaceAllString(message, "[redacted]")
	message = secretAssignPattern.ReplaceAllString(message, "$1=[redacted]")
	return truncateText(message, maxTextBytes)
}
