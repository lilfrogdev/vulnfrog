package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const defaultRequestTimeout = 20 * time.Second

var (
	ErrAirgapBlocked    = errors.New("airgap mode blocks live AWS network access")
	ErrActionNotAllowed = errors.New("AWS action is not in the read-only allowlist")
)

type actionSpec struct {
	Service string
	Version string
}

var readOnlyActions = map[string]actionSpec{
	"GetCallerIdentity":      {Service: "sts", Version: "2011-06-15"},
	"GetAccountSummary":      {Service: "iam", Version: "2010-05-08"},
	"ListUsers":              {Service: "iam", Version: "2010-05-08"},
	"ListMFADevices":         {Service: "iam", Version: "2010-05-08"},
	"ListAccessKeys":         {Service: "iam", Version: "2010-05-08"},
	"ListBuckets":            {Service: "s3", Version: "2006-03-01"},
	"GetPublicAccessBlock":   {Service: "s3", Version: "2006-03-01"},
	"GetBucketEncryption":    {Service: "s3", Version: "2006-03-01"},
	"DescribeSecurityGroups": {Service: "ec2", Version: "2016-11-15"},
	"DescribeInstances":      {Service: "ec2", Version: "2016-11-15"},
}

var awsRegionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

type ClientOptions struct {
	Region      string
	EndpointURL string
	Airgap      bool
	Credentials Credentials
	RootCAs     *x509.CertPool
	Timeout     time.Duration
	Now         func() time.Time
}

type AWSClient struct {
	region     string
	endpoint   *url.URL
	airgap     bool
	creds      Credentials
	httpClient *http.Client
	timeout    time.Duration
	now        func() time.Time
}

func NewAWSClient(opts ClientOptions) (*AWSClient, error) {
	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = "us-east-1"
	}
	if !awsRegionPattern.MatchString(region) {
		return nil, fmt.Errorf("invalid AWS region %q", region)
	}
	var endpoint *url.URL
	if strings.TrimSpace(opts.EndpointURL) != "" {
		parsed, err := parseAndValidateEndpoint(opts.EndpointURL)
		if err != nil {
			return nil, err
		}
		endpoint = parsed
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			RootCAs:          opts.RootCAs,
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
	return &AWSClient{
		region:     region,
		endpoint:   endpoint,
		airgap:     opts.Airgap,
		creds:      opts.Credentials,
		httpClient: httpClient,
		timeout:    timeout,
		now:        nowFn,
	}, nil
}

func parseAndValidateEndpoint(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid AWS endpoint URL: %w", err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("AWS endpoint URL must not include user information")
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("AWS endpoint URL must not include a query or fragment")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("AWS endpoint URL requires a host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("plaintext http AWS endpoint is only allowed for loopback mock testing")
		}
	default:
		return nil, fmt.Errorf("unsupported AWS endpoint scheme %q", u.Scheme)
	}
	u.Scheme = scheme
	return u, nil
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateReadOnlyAction(service, action string) (actionSpec, error) {
	spec, ok := readOnlyActions[action]
	if !ok {
		return actionSpec{}, fmt.Errorf("%w: %s", ErrActionNotAllowed, action)
	}
	if spec.Service != service {
		return actionSpec{}, fmt.Errorf("%w: %s is not a %s action", ErrActionNotAllowed, action, service)
	}
	return spec, nil
}

func (c *AWSClient) Airgap() bool {
	return c.airgap
}

func (c *AWSClient) Region() string {
	return c.region
}

func (c *AWSClient) DoQuery(ctx context.Context, service, action string, params url.Values) ([]byte, error) {
	if c.airgap {
		return nil, fmt.Errorf("%w: %s %s", ErrAirgapBlocked, service, action)
	}
	spec, err := validateReadOnlyAction(service, action)
	if err != nil {
		return nil, err
	}
	if service == "s3" {
		return nil, fmt.Errorf("S3 actions use the REST client method")
	}
	if !c.creds.Valid() {
		return nil, fmt.Errorf("AWS credentials are not configured")
	}
	base, err := c.baseURL(service)
	if err != nil {
		return nil, err
	}
	if base.Path == "" {
		base.Path = "/"
	}
	form := url.Values{}
	for key, vals := range params {
		for _, val := range vals {
			form.Add(key, val)
		}
	}
	form.Set("Action", action)
	if spec.Version != "" {
		form.Set("Version", spec.Version)
	}
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build AWS %s request: %s", action, c.sanitize(err.Error()))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := SignRequest(req, body, c.creds, c.signingRegion(service), service, c.now()); err != nil {
		return nil, fmt.Errorf("sign AWS %s request: %s", action, c.sanitize(err.Error()))
	}
	return c.execute(req, service, action)
}

func (c *AWSClient) DoS3(ctx context.Context, action, bucket string) ([]byte, error) {
	if c.airgap {
		return nil, fmt.Errorf("%w: s3 %s", ErrAirgapBlocked, action)
	}
	if _, err := validateReadOnlyAction("s3", action); err != nil {
		return nil, err
	}
	if !c.creds.Valid() {
		return nil, fmt.Errorf("AWS credentials are not configured")
	}
	base, err := c.baseURL("s3")
	if err != nil {
		return nil, err
	}
	u := *base
	if action == "ListBuckets" {
		if u.Path == "" {
			u.Path = "/"
		}
		u.RawQuery = ""
	} else {
		bucket = strings.TrimSpace(bucket)
		if !validBucketName(bucket) {
			return nil, fmt.Errorf("invalid S3 bucket name")
		}
		prefix := strings.TrimRight(u.Path, "/")
		u.Path = prefix + "/" + bucket
		switch action {
		case "GetPublicAccessBlock":
			u.RawQuery = "publicAccessBlock="
		case "GetBucketEncryption":
			u.RawQuery = "encryption="
		default:
			return nil, fmt.Errorf("unsupported S3 read action")
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build AWS S3 %s request: %s", action, c.sanitize(err.Error()))
	}
	if err := SignRequest(req, nil, c.creds, c.signingRegion("s3"), "s3", c.now()); err != nil {
		return nil, fmt.Errorf("sign AWS S3 %s request: %s", action, c.sanitize(err.Error()))
	}
	return c.execute(req, "s3", action)
}

func validBucketName(bucket string) bool {
	if bucket == "" || len(bucket) > 63 || bucket == "." || bucket == ".." {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func (c *AWSClient) signingRegion(service string) string {
	if service == "iam" {
		return "us-east-1"
	}
	if c.region == "" {
		return "us-east-1"
	}
	return c.region
}

func (c *AWSClient) baseURL(service string) (*url.URL, error) {
	if c.endpoint != nil {
		u := *c.endpoint
		return &u, nil
	}
	region := c.region
	if region == "" {
		region = "us-east-1"
	}
	if !awsRegionPattern.MatchString(region) {
		return nil, fmt.Errorf("invalid AWS region %q", c.region)
	}
	var raw string
	switch service {
	case "iam":
		raw = "https://iam.amazonaws.com"
	case "sts":
		if region == "us-east-1" {
			raw = "https://sts.us-east-1.amazonaws.com"
		} else {
			raw = "https://sts." + region + ".amazonaws.com"
		}
	case "ec2":
		raw = "https://ec2." + region + ".amazonaws.com"
	case "s3":
		if region == "us-east-1" {
			raw = "https://s3.us-east-1.amazonaws.com"
		} else {
			raw = "https://s3." + region + ".amazonaws.com"
		}
	default:
		return nil, fmt.Errorf("unknown AWS service %q", service)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid default AWS endpoint for %s", service)
	}
	return u, nil
}

func (c *AWSClient) execute(req *http.Request, service, action string) ([]byte, error) {
	ctx := req.Context()
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
		req = req.WithContext(ctx)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s request failed: %s", service, action, c.sanitize(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location == "" {
			location = "none"
		}
		return nil, fmt.Errorf("aws %s %s rejected redirect (status %d, location %s); redirects are disabled", service, action, resp.StatusCode, c.sanitize(location))
	}
	body, readErr := readBoundedBody(resp.Body, MaxResponseBodySize)
	if readErr != nil {
		return nil, fmt.Errorf("aws %s %s response read failed: %s", service, action, c.sanitize(readErr.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAWSError(body, resp.StatusCode, service, action, c.sanitize)
	}
	return body, nil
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

type AWSError struct {
	Service    string
	Action     string
	StatusCode int
	Code       string
	Message    string
}

func (e *AWSError) Error() string {
	code := e.Code
	if code == "" {
		code = fmt.Sprintf("HTTP%d", e.StatusCode)
	}
	message := e.Message
	if message == "" {
		message = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("aws %s %s failed: %s (status %d): %s", e.Service, e.Action, code, e.StatusCode, message)
}

func AsAWSError(err error) (*AWSError, bool) {
	var target *AWSError
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

func parseAWSError(body []byte, status int, service, action string, sanitize func(string) string) *AWSError {
	var envelope struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
		Error   struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
	}
	_ = xml.Unmarshal(body, &envelope)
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
	return &AWSError{
		Service:    service,
		Action:     action,
		StatusCode: status,
		Code:       sanitize(code),
		Message:    sanitize(message),
	}
}

func (c *AWSClient) sanitize(message string) string {
	for _, secret := range []string{c.creds.SecretAccessKey, c.creds.SessionToken} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	return truncateText(message, 300)
}
