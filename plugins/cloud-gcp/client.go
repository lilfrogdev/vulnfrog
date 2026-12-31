package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const defaultRequestTimeout = 20 * time.Second

var (
	ErrAirgapBlocked   = errors.New("airgap mode blocks live GCP network access")
	ErrNotReadOnly     = errors.New("GCP action is not in the read-only allowlist")
	projectIDPattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	locationPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	pathSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,254}$`)
)

var serviceBaseURLs = map[string]string{
	"crm":       "https://cloudresourcemanager.googleapis.com",
	"iam":       "https://iam.googleapis.com",
	"storage":   "https://storage.googleapis.com",
	"compute":   "https://compute.googleapis.com",
	"kms":       "https://cloudkms.googleapis.com",
	"container": "https://container.googleapis.com",
}

var allowedAPIHosts = map[string]bool{
	"cloudresourcemanager.googleapis.com": true,
	"iam.googleapis.com":                  true,
	"storage.googleapis.com":              true,
	"compute.googleapis.com":              true,
	"cloudkms.googleapis.com":             true,
	"container.googleapis.com":            true,
}

type ClientOptions struct {
	ProjectID          string
	Location           string
	Airgap             bool
	AccessToken        string
	ServiceAccountJSON []byte
	Scopes             string
	Timeout            time.Duration
	Now                func() time.Time
	Getenv             func(string) string

	allowTestEndpoints bool
	tokenURL           string
	apiBaseURL         string
	rootCAs            *x509.CertPool
}

type GCPClient struct {
	projectID         string
	location          string
	airgap            bool
	scopes            string
	staticAccessToken string
	rawSAJSON         []byte
	tokenURL          string
	explicitTokenURL  bool
	apiBaseURL        string
	allowTest         bool
	httpClient        *http.Client
	timeout           time.Duration
	now               func() time.Time
	getenv            func(string) string

	mu                sync.Mutex
	staticTokenLoaded bool
	cachedToken       string
	cachedExpiry      time.Time
	saLoaded          bool
	saSigner          crypto.Signer
	saAlg             string
	saEmail           string
	saPrivateKeyID    string
	saProjectID       string
	scrubMu           sync.Mutex
	scrubTokens       []string
}

func NewGCPClient(opts ClientOptions) (*GCPClient, error) {
	projectID := strings.TrimSpace(opts.ProjectID)
	if projectID != "" && !validProjectID(projectID) {
		return nil, fmt.Errorf("invalid GCP project_id")
	}
	location := strings.TrimSpace(opts.Location)
	if location != "" && location != "-" && !validLocation(location) {
		return nil, fmt.Errorf("invalid GCP location")
	}
	airgap := opts.Airgap
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if !airgap {
		airgap = isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE"))
	}
	tokenURL := ""
	explicitTokenURL := false
	if strings.TrimSpace(opts.tokenURL) != "" {
		if !opts.allowTestEndpoints {
			return nil, fmt.Errorf("custom token URL override is only allowed in tests")
		}
		validated, err := validateTokenURI(opts.tokenURL, true)
		if err != nil {
			return nil, err
		}
		tokenURL = validated
		explicitTokenURL = true
	}
	apiBaseURL := ""
	if strings.TrimSpace(opts.apiBaseURL) != "" {
		if !opts.allowTestEndpoints {
			return nil, fmt.Errorf("custom API base URL override is only allowed in tests")
		}
		u, err := validateTestBaseURL(opts.apiBaseURL)
		if err != nil {
			return nil, err
		}
		apiBaseURL = strings.TrimRight(u.String(), "/")
	}
	var roots *x509.CertPool
	if opts.allowTestEndpoints {
		roots = opts.rootCAs
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			RootCAs:          roots,
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &GCPClient{
		projectID:         projectID,
		location:          location,
		airgap:            airgap,
		scopes:            strings.TrimSpace(opts.Scopes),
		staticAccessToken: strings.TrimSpace(opts.AccessToken),
		rawSAJSON:         append([]byte(nil), opts.ServiceAccountJSON...),
		tokenURL:          tokenURL,
		explicitTokenURL:  explicitTokenURL,
		apiBaseURL:        apiBaseURL,
		allowTest:         opts.allowTestEndpoints,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		timeout: timeout,
		now:     nowFn,
		getenv:  getenv,
	}, nil
}

func validProjectID(projectID string) bool {
	return projectIDPattern.MatchString(projectID)
}

func validLocation(location string) bool {
	loc := strings.TrimSpace(location)
	if loc == "-" {
		return true
	}
	return locationPattern.MatchString(loc)
}

func validPathSegment(seg string) bool {
	return pathSegmentPattern.MatchString(seg) && !strings.Contains(seg, "..")
}

func validateTestBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Opaque != "" {
		return nil, fmt.Errorf("invalid test API base URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("test API base URL must not contain userinfo, query, or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if !allowedAPIHosts[host] && !isLoopbackHostname(host) {
		return nil, fmt.Errorf("test API base URL host is not loopback or an allowlisted Google API host")
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("test API base URL must use https")
	}
	return u, nil
}

func validateProductionAPIURL(u *url.URL) error {
	if u == nil || u.Scheme != "https" {
		return fmt.Errorf("API URL must use https")
	}
	if u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("API URL contains forbidden components")
	}
	if !allowedAPIHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("API host is not allowlisted")
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("API URL port is not allowlisted")
	}
	return nil
}

func (c *GCPClient) Airgap() bool {
	return c.airgap || isAirgapEnv(c.getenv("VULNFROG_AIRGAP_MODE"))
}

func (c *GCPClient) ProjectID() string {
	return c.projectID
}

func (c *GCPClient) bearerToken(ctx context.Context) (string, error) {
	if c.airgap {
		return "", fmt.Errorf("%w: live GCP token use refused", ErrAirgapBlocked)
	}
	if isAirgapEnv(c.getenv("VULNFROG_AIRGAP_MODE")) {
		return "", fmt.Errorf("%w: live GCP token use refused", ErrAirgapBlocked)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scrubMu.Lock()
	if !c.staticTokenLoaded {
		c.staticTokenLoaded = true
		if c.staticAccessToken == "" {
			c.staticAccessToken = strings.TrimSpace(c.getenv("GCP_ACCESS_TOKEN"))
		}
		if c.staticAccessToken != "" {
			c.scrubTokens = append(c.scrubTokens, c.staticAccessToken)
		}
	}
	staticToken := c.staticAccessToken
	c.scrubMu.Unlock()
	if staticToken != "" {
		return staticToken, nil
	}
	now := c.now().UTC()
	if c.cachedToken != "" && now.Add(30*time.Second).Before(c.cachedExpiry) {
		return c.cachedToken, nil
	}
	if err := c.loadServiceAccountLocked(); err != nil {
		return "", err
	}
	sa := &serviceAccount{
		PrivateKeyID: c.saPrivateKeyID,
		ClientEmail:  c.saEmail,
	}
	jwt, err := buildSignedJWT(sa, c.saSigner, c.saAlg, c.tokenURL, c.scopes, now)
	if err != nil {
		return "", fmt.Errorf("build service account JWT failed: %s", c.sanitize(err.Error()))
	}
	token, expiresIn, err := c.exchangeJWT(ctx, c.tokenURL, jwt)
	if err != nil {
		return "", err
	}
	skew := 60 * time.Second
	if expiresIn < 2*skew {
		skew = expiresIn / 10
	}
	c.cachedToken = token
	c.cachedExpiry = now.Add(expiresIn - skew)
	c.scrubMu.Lock()
	c.scrubTokens = append(c.scrubTokens, token)
	if len(c.scrubTokens) > 16 {
		c.scrubTokens = append([]string(nil), c.scrubTokens[len(c.scrubTokens)-16:]...)
	}
	c.scrubMu.Unlock()
	return token, nil
}

func (c *GCPClient) loadServiceAccountLocked() error {
	if c.saLoaded {
		return nil
	}
	if c.airgap || isAirgapEnv(c.getenv("VULNFROG_AIRGAP_MODE")) {
		return fmt.Errorf("%w: credential loading refused in airgap mode", ErrAirgapBlocked)
	}
	var raw []byte
	if len(c.rawSAJSON) > 0 {
		raw = c.rawSAJSON
		c.rawSAJSON = nil
	} else {
		if inline := strings.TrimSpace(c.getenv("GCP_SERVICE_ACCOUNT_JSON")); inline != "" {
			raw = []byte(inline)
		} else if credPath := strings.TrimSpace(c.getenv("GOOGLE_APPLICATION_CREDENTIALS")); credPath != "" {
			data, err := readCredentialsFile(credPath)
			if err != nil {
				return err
			}
			raw = data
		} else {
			return fmt.Errorf("GCP credentials are not configured: set GCP_ACCESS_TOKEN, GCP_SERVICE_ACCOUNT_JSON, or GOOGLE_APPLICATION_CREDENTIALS")
		}
	}
	defer clearBytes(raw)
	sa, err := parseServiceAccount(raw)
	if err != nil {
		return err
	}
	tokenURL := c.tokenURL
	if !c.explicitTokenURL {
		if c.allowTest {
			if strings.TrimSpace(sa.TokenURI) != "" {
				tokenURL, err = validateTokenURI(sa.TokenURI, true)
			} else if c.apiBaseURL != "" {
				tokenURL, err = validateTokenURI(strings.TrimRight(c.apiBaseURL, "/")+"/token", true)
			} else {
				err = fmt.Errorf("service account token_uri or tokenURL is required")
			}
		} else {
			// Production SA token_uri must strictly match Google OAuth2 endpoints.
			tokenURL, err = validateTokenURI(sa.TokenURI, false)
		}
		if err != nil {
			sa.PrivateKey = ""
			return err
		}
	}
	signer, alg, err := parseServiceAccountSigner(sa)
	sa.PrivateKey = ""
	if err != nil {
		return err
	}
	c.saSigner = signer
	c.saAlg = alg
	c.saEmail = sa.ClientEmail
	c.saPrivateKeyID = sa.PrivateKeyID
	c.saProjectID = sa.ProjectID
	c.tokenURL = tokenURL
	c.saLoaded = true
	return nil
}

func (c *GCPClient) ensureProjectID() (string, error) {
	if c.airgap {
		return "", fmt.Errorf("%w: project resolution refused", ErrAirgapBlocked)
	}
	if c.projectID != "" {
		if !validProjectID(c.projectID) {
			return "", fmt.Errorf("invalid GCP project_id")
		}
		return c.projectID, nil
	}
	for _, key := range []string{"GCP_PROJECT", "GOOGLE_CLOUD_PROJECT"} {
		if pid := strings.TrimSpace(c.getenv(key)); pid != "" {
			if !validProjectID(pid) {
				return "", fmt.Errorf("invalid GCP project_id in %s", key)
			}
			return pid, nil
		}
	}
	c.mu.Lock()
	saErr := c.loadServiceAccountLocked()
	pid := c.saProjectID
	c.mu.Unlock()
	if saErr == nil && pid != "" {
		if !validProjectID(pid) {
			return "", fmt.Errorf("service account project_id is not a valid GCP project ID")
		}
		c.projectID = pid
		return pid, nil
	}
	return "", fmt.Errorf("project_id is required for live GCP collection (set --project, project_id, GCP_PROJECT, or GOOGLE_CLOUD_PROJECT)")
}

func (c *GCPClient) effectiveLocation() string {
	loc := strings.TrimSpace(c.location)
	if loc == "" {
		return "-"
	}
	return loc
}

func (c *GCPClient) effectiveKMSLocation() string {
	loc := strings.TrimSpace(c.location)
	if loc == "" || loc == "-" {
		return "global"
	}
	return loc
}

func (c *GCPClient) sanitize(message string, extra ...string) string {
	c.scrubMu.Lock()
	tokens := append([]string(nil), c.scrubTokens...)
	if c.staticAccessToken != "" {
		tokens = append(tokens, c.staticAccessToken)
	}
	c.scrubMu.Unlock()
	all := append(tokens, extra...)
	return truncateText(scrubSecrets(message, all...), 400)
}

type GCPAPIError struct {
	Service    string
	StatusCode int
	Code       string
	Message    string
}

func (e *GCPAPIError) Error() string {
	code := e.Code
	if code == "" {
		code = fmt.Sprintf("HTTP%d", e.StatusCode)
	}
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("gcp %s request failed: %s (status %d): %s", e.Service, code, e.StatusCode, msg)
}

func AsGCPAPIError(err error) (*GCPAPIError, bool) {
	var target *GCPAPIError
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

func (c *GCPClient) getAPI(ctx context.Context, service, path string, query url.Values) ([]byte, error) {
	return c.doAPI(ctx, http.MethodGet, service, path, query, nil)
}

func (c *GCPClient) postGetIAMPolicy(ctx context.Context, projectID string) ([]byte, error) {
	if !validProjectID(projectID) {
		return nil, fmt.Errorf("invalid GCP project_id")
	}
	path := "/v3/projects/" + projectID + ":getIamPolicy"
	return c.doAPI(ctx, http.MethodPost, "crm", path, nil, []byte(`{"options":{"requestedPolicyVersion":3}}`))
}

func (c *GCPClient) doAPI(ctx context.Context, method, service, path string, query url.Values, body []byte) ([]byte, error) {
	if c.airgap {
		return nil, fmt.Errorf("%w: %s %s refused", ErrAirgapBlocked, method, service)
	}
	if isAirgapEnv(c.getenv("VULNFROG_AIRGAP_MODE")) {
		return nil, fmt.Errorf("%w: %s %s refused", ErrAirgapBlocked, method, service)
	}
	if _, ok := serviceBaseURLs[service]; !ok {
		return nil, fmt.Errorf("unknown GCP service %q", service)
	}
	isReadOnlyPost := method == http.MethodPost && service == "crm" && strings.HasSuffix(path, ":getIamPolicy") && strings.HasPrefix(path, "/v3/projects/")
	if method != http.MethodGet && !isReadOnlyPost {
		return nil, fmt.Errorf("%w: method %s on %s is not permitted", ErrNotReadOnly, method, service)
	}
	if strings.Contains(path, "://") || strings.Contains(path, "..") || !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("invalid API request path")
	}
	u, err := url.Parse(serviceBaseURLs[service] + path)
	if err != nil {
		return nil, fmt.Errorf("build GCP API URL failed")
	}
	if c.apiBaseURL != "" {
		base, baseErr := validateTestBaseURL(c.apiBaseURL)
		if baseErr != nil {
			return nil, baseErr
		}
		base.Path = strings.TrimRight(base.Path, "/") + path
		u = base
	} else if err := validateProductionAPIURL(u); err != nil {
		return nil, err
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	token, err := c.bearerToken(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, fmt.Errorf("build GCP request failed: %s", c.sanitize(err.Error(), token))
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gcp %s %s request failed: %s", service, method, c.sanitize(err.Error(), token))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("gcp %s %s rejected redirect (status %d); redirects are disabled", service, method, resp.StatusCode)
	}
	respBody, readErr := readBoundedBody(resp.Body, MaxAPIResponseBytes)
	if readErr != nil {
		return nil, fmt.Errorf("gcp %s response read failed: %s", service, c.sanitize(readErr.Error(), token))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code, msg := parseGCPError(respBody)
		if code == "" {
			code = fmt.Sprintf("HTTP%d", resp.StatusCode)
		}
		apiErr := &GCPAPIError{
			Service:    service,
			StatusCode: resp.StatusCode,
			Code:       truncateText(c.sanitize(code, token), 100),
			Message:    truncateText(c.sanitize(msg, token), 240),
		}
		return nil, apiErr
	}
	return respBody, nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		clearBytes(data)
		return nil, fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return data, nil
}

func parseGCPError(body []byte) (string, string) {
	var envelope struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &envelope) == nil {
		if envelope.Error.Message != "" {
			code := envelope.Error.Status
			if code == "" && envelope.Error.Code != 0 {
				code = fmt.Sprintf("%d", envelope.Error.Code)
			}
			return code, envelope.Error.Message
		}
		if envelope.Message != "" {
			return "", envelope.Message
		}
	}
	return "", strings.TrimSpace(string(body))
}

func validateKMSResourcePath(resource string) (string, error) {
	parts := strings.Split(strings.TrimSpace(resource), "/")
	if len(parts) != 8 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "keyRings" || parts[6] != "cryptoKeys" {
		return "", fmt.Errorf("invalid KMS crypto key resource name")
	}
	if !validPathSegment(parts[1]) || !validLocation(parts[3]) || parts[3] == "-" || !validPathSegment(parts[5]) || !validPathSegment(parts[7]) {
		return "", fmt.Errorf("invalid KMS crypto key resource identifiers")
	}
	return "/v1/" + strings.Join(parts, "/") + ":getIamPolicy", nil
}
