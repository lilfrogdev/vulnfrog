package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	defaultTimeout          = 30 * time.Second
	defaultMaxResponseBytes = 64 << 20
	maxErrorBytes           = 64 << 10
)

type Config struct {
	BaseURL           string
	APIKey            string
	BearerToken       string
	WorkspaceID       string
	UserAgent         string
	Timeout           time.Duration
	TLSConfig         *tls.Config
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
}

type Client struct {
	baseURL          string
	apiKey           string
	bearerToken      string
	workspaceID      string
	userAgent        string
	httpClient       *http.Client
	maxResponseBytes int64
}

func New(cfg Config) (*Client, error) {
	baseURL, err := normalizeBaseURL(cfg.BaseURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = newHTTPClient(cfg, baseURL)
	} else {
		httpClient = cloneHTTPClientWithRedirectPolicy(httpClient, baseURL)
	}
	userAgent := strings.TrimSpace(cfg.UserAgent)
	if userAgent == "" {
		userAgent = "vulnfrog-cli/" + version.Version
	}
	return &Client{
		baseURL:          baseURL,
		apiKey:           strings.TrimSpace(cfg.APIKey),
		bearerToken:      strings.TrimSpace(cfg.BearerToken),
		workspaceID:      strings.TrimSpace(cfg.WorkspaceID),
		userAgent:        userAgent,
		httpClient:       httpClient,
		maxResponseBytes: defaultMaxResponseBytes,
	}, nil
}

func normalizeBaseURL(raw string, allowInsecureHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid server URL %q: %v", trimmed, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid server URL %q: must start with http:// or https://", trimmed)
	}
	if scheme == "http" && !allowInsecureHTTP && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("invalid server URL %q: http requires AllowInsecureHTTP", trimmed)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func newHTTPClient(cfg Config, baseURL string) *http.Client {
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	tlsCfg := netutil.ClientTLSConfig()
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if len(tlsCfg.CurvePreferences) == 0 {
			tlsCfg.CurvePreferences = netutil.PreferredCurves()
		}
	}
	transport.TLSClientConfig = tlsCfg
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	client := &http.Client{Timeout: timeout, Transport: transport}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(baseURL, req.URL.String()) {
			return fmt.Errorf("refusing cross-origin redirect to %s", secret.SanitizeURLSecrets(req.URL.String()))
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return client
}

func cloneHTTPClientWithRedirectPolicy(httpClient *http.Client, baseURL string) *http.Client {
	if httpClient == nil {
		return nil
	}
	cloned := *httpClient
	prevCheck := httpClient.CheckRedirect
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(baseURL, req.URL.String()) {
			return fmt.Errorf("refusing cross-origin redirect to %s", secret.SanitizeURLSecrets(req.URL.String()))
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cloned
}

func sameOrigin(a, b string) bool {
	au, err := url.Parse(strings.TrimSpace(a))
	if err != nil {
		return false
	}
	bu, err := url.Parse(strings.TrimSpace(b))
	if err != nil {
		return false
	}
	if !strings.EqualFold(au.Scheme, bu.Scheme) {
		return false
	}
	if !strings.EqualFold(au.Hostname(), bu.Hostname()) {
		return false
	}
	return effectivePort(au) == effectivePort(bu)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

func (c *Client) WithWorkspace(id string) *Client {
	cloned := *c
	cloned.workspaceID = strings.TrimSpace(id)
	return &cloned
}

func (c *Client) WithAuth(apiKey, bearerToken string) *Client {
	cloned := *c
	cloned.apiKey = strings.TrimSpace(apiKey)
	cloned.bearerToken = strings.TrimSpace(bearerToken)
	return &cloned
}

func (c *Client) WithHTTPClient(httpClient *http.Client) *Client {
	cloned := *c
	cloned.httpClient = cloneHTTPClientWithRedirectPolicy(httpClient, c.baseURL)
	return &cloned
}

func requestBody[Req any](reqBody *Req) any {
	if reqBody == nil {
		return nil
	}
	return reqBody
}

func Do[Req any, Resp any](ctx context.Context, c *Client, method, path string, query url.Values, reqBody *Req) (Resp, error) {
	var out Resp
	data, status, err := send(ctx, c, method, path, query, requestBody(reqBody), "", nil)
	if err != nil {
		return out, err
	}
	if status < 200 || status >= 300 {
		return out, NewAPIError(status, data)
	}
	if status == http.StatusNoContent {
		return out, fmt.Errorf("decode response: unexpected HTTP 204 No Content")
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func DoNoContent[Req any](ctx context.Context, c *Client, method, path string, query url.Values, reqBody *Req) error {
	data, status, err := send(ctx, c, method, path, query, requestBody(reqBody), "", nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return NewAPIError(status, data)
	}
	return nil
}

func DoRaw[Req any](ctx context.Context, c *Client, method, path string, query url.Values, reqBody *Req) ([]byte, error) {
	data, status, err := send(ctx, c, method, path, query, requestBody(reqBody), "", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, NewAPIError(status, data)
	}
	return data, nil
}

func DoRawAccept[Req any](ctx context.Context, c *Client, method, path string, query url.Values, reqBody *Req, accept string) ([]byte, error) {
	data, status, err := send(ctx, c, method, path, query, requestBody(reqBody), accept, nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, NewAPIError(status, data)
	}
	return data, nil
}

func send(ctx context.Context, c *Client, method, path string, query url.Values, reqBody any, accept string, headers map[string]string) ([]byte, int, error) {
	if c == nil {
		return nil, 0, errors.New("client is nil")
	}
	if c.httpClient == nil {
		return nil, 0, errors.New("http client is nil")
	}
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var payload io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return nil, 0, fmt.Errorf("encode request: %w", err)
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if accept == "" {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", c.userAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path != "/oauth/token" {
		if c.workspaceID != "" {
			req.Header.Set("X-Workspace-ID", c.workspaceID)
		}
		switch {
		case c.bearerToken != "":
			req.Header.Set("Authorization", "Bearer "+c.bearerToken)
		case c.apiKey != "":
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, 0, fmt.Errorf("%s %s: %w", method, path, context.Canceled)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, 0, fmt.Errorf("%s %s: %w", method, path, context.DeadlineExceeded)
		}
		return nil, 0, fmt.Errorf("%s %s: %s", method, path, secret.ScrubSecrets(netutil.RedactURLError(err).Error()))
	}
	defer resp.Body.Close()
	limit := int64(c.maxResponseBytes)
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	if !success && limit > maxErrorBytes {
		limit = maxErrorBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if success && int64(len(data)) > limit {
		return nil, resp.StatusCode, fmt.Errorf("response exceeds %d byte limit", limit)
	}
	if !success && int64(len(data)) > limit {
		data = data[:limit]
	}
	return data, resp.StatusCode, nil
}
