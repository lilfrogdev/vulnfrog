package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

type HealthResponse struct {
	Status     string `json:"status"`
	Version    string `json:"version"`
	Mode       string `json:"mode"`
	DemoMode   bool   `json:"demo_mode"`
	FIPSBuild  bool   `json:"fips_build"`
	AirgapMode bool   `json:"airgap_mode"`
	LogDriver  string `json:"log_driver"`
}

type HostDetailResponse struct {
	Host             models.Host                 `json:"host"`
	LatestSnapshot   *models.Snapshot            `json:"latest_snapshot,omitempty"`
	PreviousSnapshot *models.Snapshot            `json:"previous_snapshot,omitempty"`
	Findings         []models.Finding            `json:"findings"`
	AttackSurface    []models.AttackSurfaceEntry `json:"attack_surface"`
	Drift            []models.DriftEvent         `json:"drift"`
}

type InventoryPackagesResponse struct {
	Type  string                    `json:"type"`
	Items []models.InventoryPackage `json:"items"`
	Total int                       `json:"total"`
}

type InventoryContainersResponse struct {
	Type  string                      `json:"type"`
	Items []models.InventoryContainer `json:"items"`
	Total int                         `json:"total"`
}

type InventoryServicesResponse struct {
	Type  string                    `json:"type"`
	Items []models.InventoryService `json:"items"`
	Total int                       `json:"total"`
}

type CreateEnrollmentTokenResponse struct {
	Token          models.EnrollmentToken `json:"token"`
	RawToken       string                 `json:"raw_token"`
	InstallCommand string                 `json:"install_command"`
	HubURL         string                 `json:"hub_url"`
}

type hubClient struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// maxResponseBytes caps response bodies to bound memory use on hostile hubs.
const maxResponseBytes = 64 << 20

func validateHubURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid hub URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid hub URL %q: must start with http:// or https://", raw)
	}
	return nil
}

func newHubClient(baseURL, apiKey string, httpClient *http.Client) *hubClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &hubClient{
		baseURL:    normalizeHubURL(baseURL),
		apiKey:     strings.TrimSpace(apiKey),
		httpClient: httpClient,
	}
}

func (c *hubClient) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	err := c.getJSON(ctx, "/api/v1/health", nil, &out, "")
	return out, err
}

func (c *hubClient) Overview(ctx context.Context) (models.FleetOverview, error) {
	var out models.FleetOverview
	err := c.getJSON(ctx, "/api/v1/overview", nil, &out, "")
	return out, err
}

func (c *hubClient) ListHosts(ctx context.Context) ([]models.Host, error) {
	var out struct {
		Hosts []models.Host `json:"hosts"`
	}
	if err := c.getJSON(ctx, "/api/v1/hosts", nil, &out, ""); err != nil {
		return nil, err
	}
	if out.Hosts == nil {
		out.Hosts = []models.Host{}
	}
	return out.Hosts, nil
}

func (c *hubClient) HostDetail(ctx context.Context, hostID string) (HostDetailResponse, error) {
	var out HostDetailResponse
	err := c.getJSON(ctx, "/api/v1/hosts/"+url.PathEscape(hostID), nil, &out, "")
	return out, err
}

func (c *hubClient) AttackSurface(ctx context.Context, hostID, severity, q string) ([]models.AttackSurfaceEntry, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "q", q)

	var out struct {
		Entries []models.AttackSurfaceEntry `json:"entries"`
	}
	if err := c.getJSON(ctx, "/api/v1/attack-surface", params, &out, ""); err != nil {
		return nil, err
	}
	if out.Entries == nil {
		out.Entries = []models.AttackSurfaceEntry{}
	}
	return out.Entries, nil
}

func (c *hubClient) ListFindings(ctx context.Context, hostID, severity, category, status, q string, limit int) ([]models.Finding, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "category", category)
	setQueryParam(params, "status", status)
	setQueryParam(params, "q", q)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}

	var out struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := c.getJSON(ctx, "/api/v1/findings", params, &out, ""); err != nil {
		return nil, err
	}
	if out.Findings == nil {
		out.Findings = []models.Finding{}
	}
	return out.Findings, nil
}

func (c *hubClient) SuppressFinding(ctx context.Context, fingerprint, reason, hostID string, expiresHours int) error {
	body := struct {
		Fingerprint  string `json:"fingerprint"`
		Reason       string `json:"reason"`
		HostID       string `json:"host_id"`
		ExpiresHours int    `json:"expires_hours"`
	}{
		Fingerprint:  fingerprint,
		Reason:       reason,
		HostID:       hostID,
		ExpiresHours: expiresHours,
	}
	return c.postJSON(ctx, "/api/v1/findings/suppress", body, nil)
}

func (c *hubClient) UnsuppressFinding(ctx context.Context, fingerprint string) error {
	body := struct {
		Fingerprint string `json:"fingerprint"`
	}{Fingerprint: fingerprint}
	return c.postJSON(ctx, "/api/v1/findings/unsuppress", body, nil)
}

func (c *hubClient) Triage(ctx context.Context, req models.TriageRequest) (models.TriageResponse, error) {
	var out models.TriageResponse
	err := c.postJSON(ctx, "/api/v1/triage", req, &out)
	return out, err
}

func (c *hubClient) InventoryPackages(ctx context.Context, hostID, q string, limit int) (InventoryPackagesResponse, error) {
	var out InventoryPackagesResponse
	params := url.Values{}
	params.Set("type", "packages")
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", q)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	err := c.getJSON(ctx, "/api/v1/inventory", params, &out, "")
	return out, err
}

func (c *hubClient) InventoryContainers(ctx context.Context, hostID, q string, publicOnly bool, limit int) (InventoryContainersResponse, error) {
	var out InventoryContainersResponse
	params := url.Values{}
	params.Set("type", "containers")
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", q)
	if publicOnly {
		params.Set("public_only", "true")
	}
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	err := c.getJSON(ctx, "/api/v1/inventory", params, &out, "")
	return out, err
}

func (c *hubClient) InventoryServices(ctx context.Context, hostID, q string, publicOnly bool, limit int) (InventoryServicesResponse, error) {
	var out InventoryServicesResponse
	params := url.Values{}
	params.Set("type", "services")
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", q)
	if publicOnly {
		params.Set("public_only", "true")
	}
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	err := c.getJSON(ctx, "/api/v1/inventory", params, &out, "")
	return out, err
}

func (c *hubClient) ComplianceSummary(ctx context.Context) (models.ComplianceSummary, error) {
	var out models.ComplianceSummary
	err := c.getJSON(ctx, "/api/v1/compliance/summary", nil, &out, "")
	return out, err
}

func (c *hubClient) CompliancePOAMCSV(ctx context.Context) ([]byte, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/compliance/poam.csv", nil, nil, "text/csv")
}

func (c *hubClient) ComplianceOSCAL(ctx context.Context) ([]byte, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/compliance/oscal.json", nil, nil, "application/json")
}

func (c *hubClient) QueryLogs(ctx context.Context, hostID, source, category, severity, q, since string, limit int) (models.LogQueryResult, error) {
	var out models.LogQueryResult
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "source", source)
	setQueryParam(params, "category", category)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "q", q)
	setQueryParam(params, "since", since)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	err := c.getJSON(ctx, "/api/v1/logs", params, &out, "")
	return out, err
}

func (c *hubClient) FIMStatus(ctx context.Context, hostID string) (models.FIMStatusResponse, error) {
	var out models.FIMStatusResponse
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	err := c.getJSON(ctx, "/api/v1/fim", params, &out, "")
	return out, err
}

func (c *hubClient) RuntimeSummary(ctx context.Context, hostID string) (models.RuntimeSummaryResponse, error) {
	var out models.RuntimeSummaryResponse
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	err := c.getJSON(ctx, "/api/v1/runtime/summary", params, &out, "")
	return out, err
}

func (c *hubClient) RuntimeEvents(ctx context.Context, hostID, kind, severity, ruleID, q, since string, limit int) (models.RuntimeEventsResponse, error) {
	var out models.RuntimeEventsResponse
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "kind", kind)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "rule_id", ruleID)
	setQueryParam(params, "q", q)
	setQueryParam(params, "since", since)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	err := c.getJSON(ctx, "/api/v1/runtime/events", params, &out, "")
	return out, err
}

func (c *hubClient) CreateEnrollmentToken(ctx context.Context, label string, ttlHours int) (CreateEnrollmentTokenResponse, error) {
	var out CreateEnrollmentTokenResponse
	body := struct {
		Label    string `json:"label"`
		TTLHours int    `json:"ttl_hours"`
	}{Label: label, TTLHours: ttlHours}
	err := c.postJSON(ctx, "/api/v1/enrollment-tokens", body, &out)
	return out, err
}

func (c *hubClient) ListEnrollmentTokens(ctx context.Context) ([]models.EnrollmentToken, error) {
	var out struct {
		Tokens []models.EnrollmentToken `json:"tokens"`
	}
	if err := c.getJSON(ctx, "/api/v1/enrollment-tokens", nil, &out, ""); err != nil {
		return nil, err
	}
	if out.Tokens == nil {
		out.Tokens = []models.EnrollmentToken{}
	}
	return out.Tokens, nil
}

func (c *hubClient) ResolveHostID(ctx context.Context, hostRef string) (string, error) {
	ref := strings.TrimSpace(hostRef)
	if ref == "" {
		return "", nil
	}
	hosts, err := c.ListHosts(ctx)
	if err != nil {
		return "", err
	}
	for _, h := range hosts {
		if h.ID == ref {
			return h.ID, nil
		}
	}

	exact := make([]models.Host, 0)
	for _, h := range hosts {
		if strings.EqualFold(strings.TrimSpace(h.Hostname), ref) {
			exact = append(exact, h)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0].ID, nil
	case 0:
		// fall through to prefix matching
	default:
		ids := make([]string, 0, len(exact))
		for _, h := range exact {
			ids = append(ids, h.ID)
		}
		return "", fmt.Errorf("host %q is ambiguous: multiple hosts share that hostname (IDs: %s)", ref, strings.Join(ids, ", "))
	}

	lowerRef := strings.ToLower(ref)
	var matches []models.Host
	for _, h := range hosts {
		if strings.HasPrefix(h.ID, ref) || strings.HasPrefix(strings.ToLower(h.Hostname), lowerRef) {
			matches = append(matches, h)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("host %q not found", ref)
	case 1:
		return matches[0].ID, nil
	default:
		names := make([]string, 0, len(matches))
		for _, h := range matches {
			names = append(names, fmt.Sprintf("%s (%s)", h.Hostname, h.ID))
		}
		return "", fmt.Errorf("host %q is ambiguous: %s", ref, strings.Join(names, ", "))
	}
}

func (c *hubClient) getJSON(ctx context.Context, path string, params url.Values, out any, accept string) error {
	data, err := c.do(ctx, http.MethodGet, path, params, nil, accept)
	if err != nil {
		return err
	}
	return decodeAPIResponse(data, out)
}

func (c *hubClient) postJSON(ctx context.Context, path string, body, out any) error {
	data, err := c.do(ctx, http.MethodPost, path, nil, body, "")
	if err != nil {
		return err
	}
	return decodeAPIResponse(data, out)
}

func (c *hubClient) do(ctx context.Context, method, path string, params url.Values, body any, accept string) ([]byte, error) {
	if err := validateHubURL(c.baseURL); err != nil {
		return nil, err
	}
	endpoint := c.baseURL + path
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		payload = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if accept == "" {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "vulnfrog-cli/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("response exceeds %d byte limit", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{StatusCode: resp.StatusCode, Message: apiErrorMessage(resp.StatusCode, data)}
	}
	return data, nil
}

func apiErrorMessage(status int, data []byte) string {
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &payload); err == nil {
		if msg := strings.TrimSpace(payload.Error); msg != "" {
			return shortenMessage(msg)
		}
	}
	if msg := strings.TrimSpace(string(data)); msg != "" {
		return shortenMessage(msg)
	}
	return http.StatusText(status)
}

func shortenMessage(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) > 200 {
		return string(runes[:200]) + "..."
	}
	return s
}

func decodeAPIResponse(data []byte, out any) error {
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func setQueryParam(params url.Values, key, value string) {
	if v := strings.TrimSpace(value); v != "" {
		params.Set(key, v)
	}
}
