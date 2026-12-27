package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type APIError struct {
	StatusCode int
	Message    string
	Code       string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("HTTP %d", e.StatusCode)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.StatusCode == http.StatusUnauthorized {
		msg += " (hint: run 'vulnfrog login <server-url>' or set VULNFROG_URL and VULNFROG_API_KEY)"
	}
	return msg
}

type HealthResponse struct {
	Ready                *bool    `json:"ready,omitempty"`
	ReadinessReasons     []string `json:"readiness_reasons,omitempty"`
	EvidenceLevel        string   `json:"evidence_level,omitempty"`
	AnalysisPending      int      `json:"analysis_pending,omitempty"`
	AnalysisFailed       int      `json:"analysis_failed,omitempty"`
	AdvisoryStatus       string   `json:"advisory_status,omitempty"`
	OldestPendingSeconds int64    `json:"oldest_pending_seconds,omitempty"`
	Status               string   `json:"status"`
	Version              string   `json:"version"`
	Mode                 string   `json:"mode"`
	FIPSBuild            bool     `json:"fips_build"`
	FIPSEnabled          *bool    `json:"fips_enabled,omitempty"`
	FIPSEnforced         *bool    `json:"fips_enforced,omitempty"`
	FIPSModuleVersion    string   `json:"fips_module_version,omitempty"`
	AirgapMode           bool     `json:"airgap_mode"`
	LogDriver            string   `json:"log_driver"`
	LogRetentionDays     *int     `json:"log_retention_days,omitempty"`
	OIDCEnabled          bool     `json:"oidc_enabled,omitempty"`
	OIDCDisplayName      string   `json:"oidc_display_name,omitempty"`
	TLSMode              string   `json:"tls_mode,omitempty"`
	OutboxPending        int      `json:"outbox_pending,omitempty"`
	OutboxDeadLetter     int      `json:"outbox_dead_letter,omitempty"`
	LogUploadPending     int      `json:"log_upload_pending,omitempty"`
	LogUploadFailed      int      `json:"log_upload_failed,omitempty"`
}

func (h HealthResponse) fipsEffectiveEnabled() bool {
	if h.FIPSEnabled != nil {
		return *h.FIPSEnabled
	}
	return h.FIPSBuild
}
func (h HealthResponse) fipsEnforced() bool {
	return h.FIPSEnforced != nil && *h.FIPSEnforced
}
func (h HealthResponse) fipsStatusLabel() string {
	if !h.fipsEffectiveEnabled() {
		if h.FIPSModuleVersion != "" {
			return fmt.Sprintf("disabled (module %s)", h.FIPSModuleVersion)
		}
		return "disabled"
	}
	if h.fipsEnforced() {
		if h.FIPSModuleVersion != "" {
			return fmt.Sprintf("enabled (enforced, module %s)", h.FIPSModuleVersion)
		}
		return "enabled (enforced)"
	}
	if h.FIPSModuleVersion != "" {
		return fmt.Sprintf("enabled (module %s)", h.FIPSModuleVersion)
	}
	return "enabled"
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
	PairCommand    string                 `json:"pair_command,omitempty"`
	ServerURL      string                 `json:"server_url"`
}
type AuthMeResponse struct {
	Principal struct {
		Kind          string   `json:"kind"`
		ID            string   `json:"id"`
		UserID        string   `json:"user_id"`
		Email         string   `json:"email"`
		Name          string   `json:"name"`
		WorkspaceID   string   `json:"workspace_id"`
		Role          string   `json:"role"`
		Permissions   []string `json:"permissions"`
		AllWorkspaces bool     `json:"all_workspaces"`
	} `json:"principal"`
}
type optionalInt struct {
	Set   bool
	Value *int
}

func (o optionalInt) MarshalJSON() ([]byte, error) { return json.Marshal(o.Value) }

type AlertChannelUpsertRequest struct {
	ID              string                    `json:"id,omitempty"`
	Name            string                    `json:"name,omitempty"`
	Type            string                    `json:"type,omitempty"`
	Enabled         *bool                     `json:"enabled,omitempty"`
	MinSeverity     *string                   `json:"min_severity,omitempty"`
	HostTags        *map[string]string        `json:"host_tags,omitempty"`
	Categories      *[]models.FindingCategory `json:"categories,omitempty"`
	CooldownMinutes optionalInt               `json:"cooldown_minutes,omitzero"`
	TimeoutSeconds  *int                      `json:"timeout_seconds,omitempty"`
	PayloadMode     *string                   `json:"payload_mode,omitempty"`
	Config          map[string]string         `json:"config,omitempty"`
}
type TestResultResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
type WakeupUpsertRequest struct {
	ID              string                    `json:"id,omitempty"`
	Name            string                    `json:"name"`
	TargetType      string                    `json:"target_type"`
	Enabled         *bool                     `json:"enabled,omitempty"`
	MinSeverity     string                    `json:"min_severity"`
	HostTags        *map[string]string        `json:"host_tags,omitempty"`
	Categories      *[]models.FindingCategory `json:"categories,omitempty"`
	TimeoutSeconds  *int                      `json:"timeout_seconds,omitempty"`
	PayloadMode     *string                   `json:"payload_mode,omitempty"`
	Events          []string                  `json:"events,omitempty"`
	CooldownMinutes *int                      `json:"cooldown_minutes,omitempty"`
	MaxPerHour      *int                      `json:"max_per_hour,omitempty"`
	IncludeMCPToken bool                      `json:"include_mcp_token"`
	RepeatMode      string                    `json:"repeat_mode,omitempty"`
	Config          map[string]string         `json:"config,omitempty"`
}
type WakeupUpdateRequest struct {
	Name            *string                   `json:"name,omitempty"`
	TargetType      *string                   `json:"target_type,omitempty"`
	Enabled         *bool                     `json:"enabled,omitempty"`
	MinSeverity     *string                   `json:"min_severity,omitempty"`
	HostTags        *map[string]string        `json:"host_tags,omitempty"`
	Categories      *[]models.FindingCategory `json:"categories,omitempty"`
	TimeoutSeconds  *int                      `json:"timeout_seconds,omitempty"`
	PayloadMode     *string                   `json:"payload_mode,omitempty"`
	Events          *[]string                 `json:"events,omitempty"`
	CooldownMinutes *int                      `json:"cooldown_minutes,omitempty"`
	MaxPerHour      *int                      `json:"max_per_hour,omitempty"`
	IncludeMCPToken *bool                     `json:"include_mcp_token,omitempty"`
	RepeatMode      *string                   `json:"repeat_mode,omitempty"`
	Config          map[string]string         `json:"config,omitempty"`
}
type StormPolicyPatch = config.DeclarativeStormPolicy
type ScanGatePolicyPatch = config.DeclarativeScanGatePolicy
type SLAPolicyPatch = config.DeclarativeSLAPolicy
type PolicyUpdateRequest = config.DeclarativePolicy
type WakeupTestResponse struct {
	OK    bool                `json:"ok"`
	Event *models.WakeupEvent `json:"event,omitempty"`
	Error string              `json:"error,omitempty"`
}
type DeviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}
type OAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}
type MoveHostResponse struct {
	HostID          string `json:"host_id"`
	FromWorkspaceID string `json:"from_workspace_id,omitempty"`
	ToWorkspaceID   string `json:"to_workspace_id"`
}
type HostTokenStatusResponse struct {
	HostID             string `json:"host_id"`
	WorkspaceID        string `json:"workspace_id"`
	Generation         int64  `json:"generation"`
	Active             bool   `json:"active"`
	OverlapActive      bool   `json:"overlap_active"`
	PreviousValidUntil string `json:"previous_valid_until,omitempty"`
}
type RotateHostTokenRequest struct {
	ExpectedGeneration int64  `json:"expected_generation"`
	GraceSeconds       *int64 `json:"grace_seconds,omitempty"`
	Mode               string `json:"mode,omitempty"`
}
type RotateHostTokenResponse struct {
	HostID             string `json:"host_id"`
	WorkspaceID        string `json:"workspace_id"`
	Generation         int64  `json:"generation"`
	AgentToken         string `json:"agent_token"`
	PreviousValidUntil string `json:"previous_valid_until,omitempty"`
}
type RevokeHostTokenRequest struct {
	ExpectedGeneration int64  `json:"expected_generation"`
	Target             string `json:"target"`
}
type RevokeHostTokenResponse struct {
	OK         bool  `json:"ok"`
	Generation int64 `json:"generation"`
}
type CreateInviteResponse struct {
	Invite    models.WorkspaceInvite `json:"invite"`
	RawToken  string                 `json:"raw_token"`
	InviteURL string                 `json:"invite_url"`
}
type AcceptInviteResponse struct {
	Workspace    models.Workspace `json:"workspace"`
	Role         string           `json:"role"`
	Email        string           `json:"email"`
	UserID       string           `json:"user_id"`
	Created      bool             `json:"created"`
	LoginCommand string           `json:"login_command,omitempty"`
}
type hubClient struct {
	baseURL        string
	apiKey         string
	bearerToken    string
	refreshToken   string
	tokenExpiresAt time.Time
	workspace      string
	configPath     string
	tokensDirty    bool
	onTokenRefresh func(access, refresh string, expiresAt time.Time) error
	httpClient     *http.Client
	mu             sync.Mutex
	refreshMu      sync.Mutex
}

const maxResponseBytes = 64 << 20

func validateServerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid server URL %q: %v", redactURLCredentials(raw), redactURLCredentials(err.Error()))
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid server URL %q: must start with http:// or https://", redactURLCredentials(raw))
	}
	return nil
}
func validateTrustedHostTokenURL(raw string) error {
	if err := validateServerURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid server URL %q: %v", redactURLCredentials(raw), redactURLCredentials(err.Error()))
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	if strings.EqualFold(u.Scheme, "http") && isLoopbackServer(raw) {
		return nil
	}
	return errors.New("host token operations require HTTPS for non-loopback server URLs")
}
func newHubClient(baseURL, apiKey string, httpClient *http.Client, tlsMinVersion ...uint16) *hubClient {
	normalized := normalizeServerURL(baseURL)
	if httpClient == nil {
		transport := &http.Transport{}
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = base.Clone()
		}
		minVer := uint16(tls.VersionTLS12)
		if len(tlsMinVersion) > 0 {
			minVer = tlsMinVersion[0]
		}
		transport.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(minVer)
		httpClient = &http.Client{Timeout: 30 * time.Second, Transport: transport}
	} else {
		cloned := *httpClient
		httpClient = &cloned
	}
	prevCheck := httpClient.CheckRedirect
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if normalized != "" && !sameServerOrigin(normalized, req.URL.String()) {
			return fmt.Errorf("refusing cross-origin redirect to %s", redactURLCredentials(req.URL.String()))
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &hubClient{
		baseURL:    normalized,
		apiKey:     strings.TrimSpace(apiKey),
		httpClient: httpClient,
	}
}
func newHubClientFromConfig(cfg CLIConfig, configPath string, httpClient *http.Client) *hubClient {
	minVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		minVer = tls.VersionTLS12
	}
	c := newHubClient(cfg.ServerURL, cfg.APIKey, httpClient, minVer)
	c.configPath = configPath
	c.bearerToken = strings.TrimSpace(cfg.AccessToken)
	c.refreshToken = strings.TrimSpace(cfg.RefreshToken)
	c.workspace = strings.TrimSpace(cfg.Workspace)
	if cfg.TokenExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, cfg.TokenExpiresAt); err == nil {
			c.tokenExpiresAt = t.UTC()
		}
	}
	if configPath != "" {
		c.onTokenRefresh = func(access, refresh string, expiresAt time.Time) error {
			return saveOAuthTokens(configPath, access, refresh, expiresAt)
		}
	}
	return c
}
func (c *hubClient) withWorkspace(wsID string) *hubClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &hubClient{baseURL: c.baseURL, apiKey: c.apiKey, bearerToken: c.bearerToken, refreshToken: c.refreshToken, tokenExpiresAt: c.tokenExpiresAt, workspace: strings.TrimSpace(wsID), configPath: c.configPath, onTokenRefresh: c.onTokenRefresh, httpClient: c.httpClient}
}
func (c *hubClient) shouldRefreshWithin(window time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refreshToken != "" && !c.tokenExpiresAt.IsZero() &&
		time.Now().UTC().Add(window).After(c.tokenExpiresAt)
}
func (c *hubClient) shouldRefresh() bool {
	return c.shouldRefreshWithin(2 * time.Minute)
}
func (c *hubClient) hasRefreshToken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(c.refreshToken) != ""
}
func (c *hubClient) activeAuthToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bearerToken != "" {
		return c.bearerToken
	}
	return c.apiKey
}
func (c *hubClient) authSnapshot() (baseURL, workspace, bearer, apiKey string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.baseURL, c.workspace, c.bearerToken, c.apiKey
}
func (c *hubClient) reloadFromConfig(explicitKey bool) bool {
	if c.configPath == "" || explicitKey {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	diskCfg, err := loadConfigFile(c.configPath)
	if err != nil {
		return false
	}
	if diskCfg.ServerURL == "" || (c.baseURL != "" && diskCfg.ServerURL != c.baseURL) {
		return false
	}
	diskBearer := strings.TrimSpace(diskCfg.AccessToken)
	diskAPIKey := strings.TrimSpace(diskCfg.APIKey)
	diskRefresh := strings.TrimSpace(diskCfg.RefreshToken)
	if diskBearer == "" && diskAPIKey == "" {
		return false
	}
	prevToken := c.bearerToken
	if prevToken == "" {
		prevToken = c.apiKey
	}
	prevRefresh := c.refreshToken
	nextToken := diskBearer
	if nextToken == "" {
		nextToken = diskAPIKey
	}
	c.baseURL = diskCfg.ServerURL
	c.apiKey = diskAPIKey
	c.bearerToken = diskBearer
	c.refreshToken = diskRefresh
	if t, err := time.Parse(time.RFC3339, diskCfg.TokenExpiresAt); err == nil {
		c.tokenExpiresAt = t.UTC()
	} else {
		c.tokenExpiresAt = time.Time{}
	}
	if diskCfg.Workspace != "" && c.workspace == "" {
		c.workspace = diskCfg.Workspace
	}
	return nextToken != prevToken || diskRefresh != prevRefresh
}
func tokenRotatedUsable(expiresAt string, current time.Time) bool {
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(expiresAt))
	if err != nil {
		return true
	}
	exp = exp.UTC()
	if !exp.After(time.Now().UTC()) {
		return false
	}
	return time.Now().UTC().Add(30*time.Second).Before(exp) || exp.After(current)
}
func (c *hubClient) refreshTokens(ctx context.Context) error {
	return c.refreshTokensIfMatching(ctx, "")
}
func (c *hubClient) refreshTokensIfMatching(ctx context.Context, failedAccessToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	return c.refreshTokensLocked(ctx, failedAccessToken)
}
func (c *hubClient) proactiveRefreshTokens(ctx context.Context, window time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if !c.shouldRefreshWithin(window) {
		return false, nil
	}
	err := c.refreshTokensLocked(ctx, "")
	return true, err
}
func (c *hubClient) refreshTokensLocked(ctx context.Context, failedAccessToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	oldAccess := c.bearerToken
	oldRefresh := c.refreshToken
	baseURL := c.baseURL
	curExpires := c.tokenExpiresAt
	configPath := c.configPath
	dirty := c.tokensDirty
	c.mu.Unlock()
	if failedAccessToken != "" && oldAccess != "" && oldAccess != failedAccessToken && !dirty &&
		(curExpires.IsZero() || time.Now().UTC().Before(curExpires)) {
		return nil
	}
	if strings.TrimSpace(oldRefresh) == "" {
		return fmt.Errorf("no refresh token available")
	}
	refresh := func() error {
		refreshTokenToUse := oldRefresh
		if configPath != "" && !dirty {
			diskCfg, err := loadConfigFile(configPath)
			if err != nil {
				return fmt.Errorf("read config %q before refresh: %w", configPath, err)
			}
			if diskCfg.ServerURL == "" || diskCfg.ServerURL == baseURL {
				// Always adopt a rotated refresh token so we never reuse a consumed one.
				if diskCfg.RefreshToken != "" && diskCfg.RefreshToken != oldRefresh {
					refreshTokenToUse = diskCfg.RefreshToken
					c.mu.Lock()
					c.refreshToken = diskCfg.RefreshToken
					c.mu.Unlock()
				}
				rotated := strings.TrimSpace(diskCfg.AccessToken) != "" &&
					(diskCfg.AccessToken != oldAccess ||
						(diskCfg.RefreshToken != "" && diskCfg.RefreshToken != oldRefresh))
				if rotated && tokenRotatedUsable(diskCfg.TokenExpiresAt, curExpires) {
					c.mu.Lock()
					c.bearerToken = diskCfg.AccessToken
					if diskCfg.RefreshToken != "" {
						c.refreshToken = diskCfg.RefreshToken
					}
					if t, err := time.Parse(time.RFC3339, diskCfg.TokenExpiresAt); err == nil {
						c.tokenExpiresAt = t.UTC()
					}
					c.tokensDirty = false
					c.mu.Unlock()
					return nil
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		tok, err := c.RefreshOAuthToken(refreshCtx, refreshTokenToUse)
		if err != nil {
			return err
		}
		if strings.TrimSpace(tok.AccessToken) == "" {
			return fmt.Errorf("refresh response did not include an access token")
		}
		access := strings.TrimSpace(tok.AccessToken)
		nextRefresh := refreshTokenToUse
		if strings.TrimSpace(tok.RefreshToken) != "" {
			nextRefresh = strings.TrimSpace(tok.RefreshToken)
		}
		expiresAt := time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
		c.mu.Lock()
		c.bearerToken = access
		c.refreshToken = nextRefresh
		c.tokenExpiresAt = expiresAt
		c.mu.Unlock()
		if err := c.persistTokens(access, nextRefresh, expiresAt); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	if configPath != "" {
		return withConfigLock(configPath, refresh)
	}
	return refresh()
}

var errTokenPersist = errors.New("OAuth token persistence failed")

func (c *hubClient) persistTokens(access, refresh string, expiresAt time.Time) error {
	var err error
	if c.onTokenRefresh != nil {
		err = c.onTokenRefresh(access, refresh, expiresAt)
	} else if c.configPath != "" {
		err = saveOAuthTokens(c.configPath, access, refresh, expiresAt)
	}
	if err != nil {
		c.mu.Lock()
		c.tokensDirty = true
		c.mu.Unlock()
		return fmt.Errorf("%w: persist refreshed OAuth tokens to %q: %w (check file and directory permissions, then re-run 'vulnfrog login')", errTokenPersist, c.configPath, err)
	}
	c.mu.Lock()
	c.tokensDirty = false
	c.mu.Unlock()
	return nil
}
func saveOAuthTokens(path, access, refresh string, expiresAt time.Time) error {
	latest, err := loadConfigFile(path)
	if err != nil {
		return err
	}
	latest.AccessToken = access
	latest.RefreshToken = refresh
	latest.TokenExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	return saveConfigFile(path, latest)
}
func (c *hubClient) Health(ctx context.Context) (HealthResponse, error) {
	return getInto[HealthResponse](c, ctx, "/api/v1/health", nil)
}
func (c *hubClient) AuthMe(ctx context.Context) (AuthMeResponse, error) {
	return getInto[AuthMeResponse](c, ctx, "/api/v1/auth/me", nil)
}
func (c *hubClient) Overview(ctx context.Context) (models.FleetOverview, error) {
	return getInto[models.FleetOverview](c, ctx, "/api/v1/overview", nil)
}
func (c *hubClient) ListHosts(ctx context.Context, tags ...string) ([]models.Host, error) {
	params := url.Values{}
	addTagParams(params, tags)
	return getKeyedList[models.Host](c, ctx, "/api/v1/hosts", "hosts", params)
}
func (c *hubClient) GetHostTags(ctx context.Context, hostID string) (map[string]string, error) {
	return doTags(c, ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", nil)
}
func (c *hubClient) SetHostTags(ctx context.Context, hostID string, tags map[string]string) (map[string]string, error) {
	return doTags(c, ctx, http.MethodPut, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", map[string]any{"tags": tags})
}
func (c *hubClient) UpdateHostTags(ctx context.Context, hostID string, set map[string]string, unset []string) (map[string]string, error) {
	return doTags(c, ctx, http.MethodPatch, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", map[string]any{"set": set, "unset": unset})
}
func (c *hubClient) DeleteHostTag(ctx context.Context, hostID, key string) (map[string]string, error) {
	return doTags(c, ctx, http.MethodDelete, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags/"+url.PathEscape(key), nil)
}
func decodeTags(data []byte) (map[string]string, error) {
	var out struct {
		Tags map[string]string `json:"tags"`
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return nil, err
	}
	if out.Tags == nil {
		out.Tags = map[string]string{}
	}
	return out.Tags, nil
}
func addTagParams(params url.Values, tags []string) {
	for _, t := range tags {
		if v := strings.TrimSpace(t); v != "" {
			params.Add("tag", v)
		}
	}
}
func (c *hubClient) HostDetail(ctx context.Context, hostID string) (HostDetailResponse, error) {
	return getInto[HostDetailResponse](c, ctx, "/api/v1/hosts/"+url.PathEscape(hostID), nil)
}
func isValidWorkspaceID(ws string) bool {
	if !strings.HasPrefix(ws, "ws_") || len(ws) <= 3 || len(ws) > 1024 {
		return false
	}
	for i := 3; i < len(ws); i++ {
		c := ws[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}
func isValidAgentToken(tok string) bool {
	if !strings.HasPrefix(tok, "vfa_") || len(tok) != 36 {
		return false
	}
	encoded := tok[4:]
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 24 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(raw) == encoded
}
func isValidRFC3339Timestamp(ts string) bool {
	if ts == "" || ts != strings.TrimSpace(ts) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, ts)
	return err == nil
}
func (c *hubClient) GetHostTokenStatus(ctx context.Context, hostID string) (HostTokenStatusResponse, error) {
	var out HostTokenStatusResponse
	data, err := c.doHostTokenRequest(ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(hostID)+"/token-status", nil)
	if err != nil {
		return out, err
	}
	malformed := errors.New("unexpected host token status response from server")
	var raw struct {
		HostID             *string `json:"host_id"`
		WorkspaceID        *string `json:"workspace_id"`
		Generation         *int64  `json:"generation"`
		Active             *bool   `json:"active"`
		OverlapActive      *bool   `json:"overlap_active"`
		PreviousValidUntil *string `json:"previous_valid_until"`
	}
	if err := decodeHostTokenObject(data, &raw); err != nil {
		return out, malformed
	}
	if raw.HostID == nil || *raw.HostID != hostID {
		return out, malformed
	}
	if raw.WorkspaceID == nil || !isValidWorkspaceID(*raw.WorkspaceID) {
		return out, malformed
	}
	if raw.Generation == nil || *raw.Generation < 0 {
		return out, malformed
	}
	if raw.Active == nil || raw.OverlapActive == nil {
		return out, malformed
	}
	prevValidUntil := ""
	if raw.PreviousValidUntil != nil {
		prevValidUntil = *raw.PreviousValidUntil
	}
	if *raw.OverlapActive {
		if !isValidRFC3339Timestamp(prevValidUntil) {
			return out, malformed
		}
	} else if raw.PreviousValidUntil != nil {
		return out, malformed
	}
	return HostTokenStatusResponse{
		HostID:             *raw.HostID,
		WorkspaceID:        *raw.WorkspaceID,
		Generation:         *raw.Generation,
		Active:             *raw.Active,
		OverlapActive:      *raw.OverlapActive,
		PreviousValidUntil: prevValidUntil,
	}, nil
}
func (c *hubClient) RotateHostToken(ctx context.Context, hostID string, req RotateHostTokenRequest) (RotateHostTokenResponse, error) {
	var out RotateHostTokenResponse
	data, err := c.doHostTokenRequest(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(hostID)+"/rotate-token", req)
	if err != nil {
		return out, err
	}
	ambiguous := func(reason string) error {
		return fmt.Errorf("host token rotation outcome is ambiguous: %s; verify with 'vulnfrog hosts token-status %s' before retrying", reason, hostID)
	}
	var raw struct {
		HostID             *string `json:"host_id"`
		WorkspaceID        *string `json:"workspace_id"`
		Generation         *int64  `json:"generation"`
		AgentToken         *string `json:"agent_token"`
		PreviousValidUntil *string `json:"previous_valid_until"`
	}
	if err := decodeHostTokenObject(data, &raw); err != nil {
		return out, ambiguous("malformed response")
	}
	if raw.HostID == nil || *raw.HostID != hostID {
		return out, ambiguous("missing or mismatched host_id")
	}
	if raw.WorkspaceID == nil || !isValidWorkspaceID(*raw.WorkspaceID) {
		return out, ambiguous("missing or invalid workspace_id")
	}
	if raw.Generation == nil || *raw.Generation != req.ExpectedGeneration+1 {
		return out, ambiguous("missing or mismatched generation")
	}
	if raw.AgentToken == nil || !isValidAgentToken(*raw.AgentToken) {
		return out, ambiguous("missing or invalid agent_token")
	}
	effectiveMode := req.Mode
	if effectiveMode == "" {
		effectiveMode = "overlap"
	}
	prevValidUntil := ""
	if raw.PreviousValidUntil != nil {
		prevValidUntil = *raw.PreviousValidUntil
	}
	switch effectiveMode {
	case "immediate":
		if raw.PreviousValidUntil != nil {
			return out, ambiguous("unexpected previous_valid_until")
		}
	case "overlap", "replace_pending":
		if raw.PreviousValidUntil == nil || !isValidRFC3339Timestamp(*raw.PreviousValidUntil) {
			return out, ambiguous("missing or invalid previous_valid_until")
		}
	default:
		return out, ambiguous("invalid rotation mode")
	}
	return RotateHostTokenResponse{
		HostID:             *raw.HostID,
		WorkspaceID:        *raw.WorkspaceID,
		Generation:         *raw.Generation,
		AgentToken:         *raw.AgentToken,
		PreviousValidUntil: prevValidUntil,
	}, nil
}
func (c *hubClient) RevokeHostToken(ctx context.Context, hostID string, req RevokeHostTokenRequest) (RevokeHostTokenResponse, error) {
	var out RevokeHostTokenResponse
	data, err := c.doHostTokenRequest(ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(hostID)+"/revoke-token", req)
	if err != nil {
		return out, err
	}
	ambiguous := func(reason string) error {
		return fmt.Errorf("host token revocation outcome is ambiguous: %s; verify with 'vulnfrog hosts token-status %s' before retrying", reason, hostID)
	}
	var raw struct {
		OK         *bool  `json:"ok"`
		Generation *int64 `json:"generation"`
	}
	if err := decodeHostTokenObject(data, &raw); err != nil {
		return out, ambiguous("malformed response")
	}
	if raw.OK == nil || !*raw.OK {
		return out, ambiguous("ok is not true")
	}
	if raw.Generation == nil {
		return out, ambiguous("missing generation")
	}
	wantGeneration := req.ExpectedGeneration
	switch req.Target {
	case "previous":
	case "all":
		wantGeneration = req.ExpectedGeneration + 1
	default:
		return out, ambiguous("invalid revoke target")
	}
	if *raw.Generation != wantGeneration {
		return out, ambiguous("mismatched generation")
	}
	return RevokeHostTokenResponse{OK: *raw.OK, Generation: *raw.Generation}, nil
}
func decodeHostTokenObject(data []byte, out any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("response is not a JSON object")
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return errors.New("response is not valid JSON")
	}
	return nil
}
func (c *hubClient) doHostTokenRequest(ctx context.Context, method, path string, body any) ([]byte, error) {
	baseURL, _, _, _ := c.authSnapshot()
	if err := validateTrustedHostTokenURL(baseURL); err != nil {
		return nil, err
	}
	if c.shouldRefresh() {
		if err := c.refreshTokens(ctx); errors.Is(err, errTokenPersist) {
			return nil, err
		}
	}
	data, status, err := c.sendWithClient(ctx, c.hostTokenHTTPClient(), method, path, nil, body, "", nil)
	if err != nil {
		if method == http.MethodPost {
			return nil, errors.New("ambiguous host token mutation: transport or response read failed; the server may already have committed the change; verify state with 'vulnfrog hosts token-status <host-id>' before retrying")
		}
		return nil, errors.New("host token status request failed (transport error)")
	}
	if status >= 300 && status < 400 {
		return nil, &APIError{StatusCode: status, Message: "unexpected redirect"}
	}
	if status < 200 || status >= 300 {
		return nil, newSanitizedAPIError(status, data)
	}
	return data, nil
}
func (c *hubClient) hostTokenHTTPClient() *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.httpClient == nil {
		return &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}
	}
	cloned := *c.httpClient
	cloned.CheckRedirect = noRedirect
	return &cloned
}

var allowedHostTokenAPIErrors = map[string]struct{}{
	"host token operations require https":                      {},
	"stale host token generation":                              {},
	"host token rotation overlap is already active":            {},
	"no active host token overlap to replace":                  {},
	"host agent token is inactive; reprovision host":           {},
	"expected_generation is required and must be non-negative": {},
	"invalid mode":                                   {},
	"invalid rotation mode":                          {},
	"grace_seconds must be between 60 and 3600":      {},
	"grace_seconds is only allowed for overlap mode": {},
	"invalid target":                                 {},
	"target must be previous or all":                 {},
	"invalid request body":                           {},
	"host id is required":                            {},
	"host not found":                                 {},
	"conflict":                                       {},
	"unauthorized":                                   {},
	"forbidden":                                      {},
	"forbidden: missing permission hosts:rotate-token":    {},
	"forbidden: case-scoped token cannot access rest api": {},
	"database is busy":                 {},
	"request canceled":                 {},
	"rate limit exceeded":              {},
	"unable to rotate host token":      {},
	"unable to revoke host token":      {},
	"unable to load host token status": {},
}

func allowlistHostTokenAPIError(msg string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(msg))
	_, ok := allowedHostTokenAPIErrors[normalized]
	return normalized, ok
}
func newSanitizedAPIError(status int, data []byte) *APIError {
	payload, decoded := decodeAPIErrorPayload(data)
	return &APIError{
		StatusCode: status,
		Message:    sanitizedAPIErrorMessageFromPayload(status, payload, decoded),
		Code:       sanitizedAPIErrorCodeFromPayload(payload, decoded),
	}
}
func sanitizedAPIErrorMessage(status int, data []byte) string {
	payload, decoded := decodeAPIErrorPayload(data)
	return sanitizedAPIErrorMessageFromPayload(status, payload, decoded)
}
func sanitizedAPIErrorMessageFromPayload(status int, payload apiErrorPayload, decoded bool) string {
	if decoded {
		for _, candidate := range []string{payload.ErrorDescription, payload.Error} {
			msg := strings.TrimSpace(candidate)
			if msg == "" {
				continue
			}
			if safe, ok := allowlistHostTokenAPIError(msg); ok {
				return safe
			}
			return http.StatusText(status)
		}
	}
	return http.StatusText(status)
}
func sanitizedAPIErrorCode(data []byte) string {
	payload, decoded := decodeAPIErrorPayload(data)
	return sanitizedAPIErrorCodeFromPayload(payload, decoded)
}
func sanitizedAPIErrorCodeFromPayload(payload apiErrorPayload, decoded bool) string {
	if decoded {
		if code, ok := allowlistHostTokenAPIError(payload.Error); ok {
			return code
		}
	}
	return ""
}
func (c *hubClient) AttackSurface(ctx context.Context, hostID, severity, q string) ([]models.AttackSurfaceEntry, error) {
	params := url.Values{}
	setParams(params, "host_id", hostID, "severity", severity, "q", q)
	return getKeyedList[models.AttackSurfaceEntry](c, ctx, "/api/v1/attack-surface", "entries", params)
}
func (c *hubClient) ListFindings(ctx context.Context, hostID, severity, category, status, q string, limit int, tags ...string) ([]models.Finding, error) {
	params := url.Values{}
	setParams(params, "host_id", hostID, "severity", severity, "category", category, "status", status, "q", q)
	addTagParams(params, tags)
	setPositiveInt(params, "limit", limit)
	return getKeyedList[models.Finding](c, ctx, "/api/v1/findings", "findings", params)
}
func (c *hubClient) AttackPaths(ctx context.Context, hostID, severity string, limit int, tags ...string) (models.AttackPathsResponse, error) {
	params := url.Values{}
	setParams(params, "host_id", hostID, "severity", severity)
	addTagParams(params, tags)
	setPositiveInt(params, "limit", limit)
	return getInto[models.AttackPathsResponse](c, ctx, "/api/v1/attack-paths", params)
}
func (c *hubClient) HostRiskGraph(ctx context.Context, hostID string) (models.HostRiskExplanation, error) {
	return getInto[models.HostRiskExplanation](c, ctx, "/api/v1/hosts/"+url.PathEscape(hostID)+"/risk-graph", nil)
}
func (c *hubClient) RefreshAdvisories(ctx context.Context) (models.AdvisoryRefreshResult, error) {
	return postInto[models.AdvisoryRefreshResult](c, ctx, "/api/v1/advisories/refresh", struct{}{})
}
func (c *hubClient) SuppressFinding(ctx context.Context, fingerprint, reason, hostID string, expiresHours int) error {
	return c.postJSON(ctx, "/api/v1/findings/suppress", map[string]any{"fingerprint": fingerprint, "reason": reason, "host_id": hostID, "expires_hours": expiresHours}, nil)
}
func (c *hubClient) UnsuppressFinding(ctx context.Context, fingerprint string) error {
	return c.postJSON(ctx, "/api/v1/findings/unsuppress", map[string]string{"fingerprint": fingerprint}, nil)
}
func (c *hubClient) ResolveFinding(ctx context.Context, findingID string) (*models.Finding, error) {
	out, err := postInto[struct {
		Finding *models.Finding `json:"finding"`
	}](c, ctx, "/api/v1/findings/"+url.PathEscape(findingID)+"/resolve", struct{}{})
	if err != nil {
		return nil, err
	}
	if out.Finding == nil {
		return nil, fmt.Errorf("resolve response missing finding")
	}
	return out.Finding, nil
}
func (c *hubClient) Triage(ctx context.Context, req models.TriageRequest) (models.TriageResponse, error) {
	return postInto[models.TriageResponse](c, ctx, "/api/v1/triage", req)
}
func (c *hubClient) InventoryPackages(ctx context.Context, hostID, q string, limit int) (InventoryPackagesResponse, error) {
	params := url.Values{"type": {"packages"}}
	setParams(params, "host_id", hostID, "q", q)
	setPositiveInt(params, "limit", limit)
	return getInto[InventoryPackagesResponse](c, ctx, "/api/v1/inventory", params)
}
func (c *hubClient) InventoryContainers(ctx context.Context, hostID, q string, publicOnly bool, limit int) (InventoryContainersResponse, error) {
	params := url.Values{"type": {"containers"}}
	setParams(params, "host_id", hostID, "q", q)
	if publicOnly {
		params.Set("public_only", "true")
	}
	setPositiveInt(params, "limit", limit)
	return getInto[InventoryContainersResponse](c, ctx, "/api/v1/inventory", params)
}
func (c *hubClient) InventoryServices(ctx context.Context, hostID, q string, publicOnly bool, limit int) (InventoryServicesResponse, error) {
	params := url.Values{"type": {"services"}}
	setParams(params, "host_id", hostID, "q", q)
	if publicOnly {
		params.Set("public_only", "true")
	}
	setPositiveInt(params, "limit", limit)
	return getInto[InventoryServicesResponse](c, ctx, "/api/v1/inventory", params)
}

type ComplianceSummaryResponse struct {
	models.ComplianceSummary
	SLASchedule models.SLAPolicy `json:"sla_schedule"`
	CustomSLAs  bool             `json:"custom_slas,omitempty"`
}

func (c *hubClient) ComplianceSummary(ctx context.Context, tags ...string) (models.ComplianceSummary, error) {
	resp, err := c.ComplianceSummaryWithSLA(ctx, tags...)
	return resp.ComplianceSummary, err
}
func (c *hubClient) ComplianceSummaryWithSLA(ctx context.Context, tags ...string) (ComplianceSummaryResponse, error) {
	params := url.Values{}
	addTagParams(params, tags)
	return getInto[ComplianceSummaryResponse](c, ctx, "/api/v1/compliance/summary", params)
}
func (c *hubClient) CompliancePOAMCSVWithOptions(ctx context.Context, includeVerified bool, columns []string, tags ...string) ([]byte, error) {
	params := url.Values{}
	addTagParams(params, tags)
	if includeVerified {
		params.Set("include_verified", "true")
	}
	if len(columns) > 0 {
		params.Set("columns", strings.Join(columns, ","))
	}
	return c.do(ctx, http.MethodGet, "/api/v1/compliance/poam.csv", params, nil, "text/csv")
}
func (c *hubClient) ComplianceOSCALWithOptions(ctx context.Context, includeVerified bool, tags ...string) ([]byte, error) {
	params := url.Values{}
	addTagParams(params, tags)
	if includeVerified {
		params.Set("include_verified", "true")
	}
	return c.do(ctx, http.MethodGet, "/api/v1/compliance/oscal.json", params, nil, "application/json")
}
func (c *hubClient) QueryLogs(ctx context.Context, hostID, source, category, severity, q, since string, limit int, cursor ...string) (models.LogQueryResult, error) {
	params := url.Values{}
	setParams(params, "host_id", hostID, "source", source, "category", category, "severity", severity, "q", q, "since", since)
	setPositiveInt(params, "limit", limit)
	if len(cursor) > 0 {
		setQueryParam(params, "cursor", cursor[0])
	}
	return getInto[models.LogQueryResult](c, ctx, "/api/v1/logs", params)
}

type ValidateRulesRequest struct {
	Format  string `json:"format"`
	Content string `json:"content"`
}

type ValidateRulesResponse struct {
	Valid       bool                   `json:"valid"`
	Format      string                 `json:"format"`
	RuleCount   int                    `json:"rule_count"`
	Rules       []detection.Rule       `json:"rules"`
	Diagnostics []detection.Diagnostic `json:"diagnostics"`
	Errors      []string               `json:"errors"`
}

type BacktestRulesRequest struct {
	Format     string `json:"format"`
	Content    string `json:"content"`
	Since      string `json:"since"`
	HostID     string `json:"host_id"`
	Source     string `json:"source"`
	MaxEvents  int    `json:"max_events"`
	MaxSamples int    `json:"max_samples"`
}

type BacktestRulesResponse struct {
	Report      detection.BacktestReport `json:"report"`
	Diagnostics []detection.Diagnostic   `json:"diagnostics"`
}

type IngestLogsRequest struct {
	Format   string                    `json:"format"`
	Payload  string                    `json:"payload"`
	Events   []models.SecurityLogEvent `json:"events"`
	HostID   string                    `json:"host_id"`
	Hostname string                    `json:"hostname"`
	Source   string                    `json:"source"`
	DryRun   bool                      `json:"dry_run"`
}

type IngestLogsResponse struct {
	Format      string   `json:"format"`
	Accepted    int      `json:"accepted"`
	Parsed      int      `json:"parsed"`
	ParseErrors int      `json:"parse_errors"`
	DryRun      bool     `json:"dry_run"`
	Warnings    []string `json:"warnings,omitempty"`
}

func (c *hubClient) ValidateRules(ctx context.Context, req ValidateRulesRequest) (ValidateRulesResponse, error) {
	return postInto[ValidateRulesResponse](c, ctx, "/api/v1/rules/validate", req)
}

func (c *hubClient) BacktestRules(ctx context.Context, req BacktestRulesRequest) (BacktestRulesResponse, error) {
	return postInto[BacktestRulesResponse](c, ctx, "/api/v1/rules/backtest", req)
}

func (c *hubClient) IngestLogs(ctx context.Context, req IngestLogsRequest) (IngestLogsResponse, error) {
	return postInto[IngestLogsResponse](c, ctx, "/api/v1/ingest/logs", req)
}
func (c *hubClient) CryptoPosture(ctx context.Context, host string, tags ...string) (models.CryptoPostureResponse, error) {
	params := url.Values{}
	setQueryParam(params, "host", host)
	addTagParams(params, tags)
	return getInto[models.CryptoPostureResponse](c, ctx, "/api/v1/crypto", params)
}
func (c *hubClient) QueryAuditLog(ctx context.Context, action, actor, query, since string, limit int, cursor ...string) (models.LogQueryResult, error) {
	params := url.Values{}
	setParams(params, "action", action, "actor", actor, "q", query, "since", since)
	setPositiveInt(params, "limit", limit)
	if len(cursor) > 0 {
		setQueryParam(params, "cursor", cursor[0])
	}
	return getInto[models.LogQueryResult](c, ctx, "/api/v1/audit", params)
}
func (c *hubClient) VerifyAuditLog(ctx context.Context, checkpoint string) (models.AuditVerifyResult, error) {
	params := url.Values{}
	if cp := strings.TrimSpace(checkpoint); cp != "" {
		params.Set("checkpoint", cp)
	}
	return getInto[models.AuditVerifyResult](c, ctx, "/api/v1/audit/verify", params)
}
func (c *hubClient) GetPolicy(ctx context.Context) (models.Policy, error) {
	return doKeyed[models.Policy](c, ctx, http.MethodGet, "/api/v1/policy", "policy", nil)
}
func (c *hubClient) UpdatePolicy(ctx context.Context, req PolicyUpdateRequest) (models.Policy, error) {
	return doKeyed[models.Policy](c, ctx, http.MethodPut, "/api/v1/policy", "policy", req)
}
func (c *hubClient) FIMStatus(ctx context.Context, hostID string) (models.FIMStatusResponse, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	return getInto[models.FIMStatusResponse](c, ctx, "/api/v1/fim", params)
}
func (c *hubClient) RuntimeSummary(ctx context.Context, hostID string) (models.RuntimeSummaryResponse, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	return getInto[models.RuntimeSummaryResponse](c, ctx, "/api/v1/runtime/summary", params)
}
func (c *hubClient) RuntimeEvents(ctx context.Context, hostID, kind, severity, ruleID, q, since string, limit int, cursor ...string) (models.RuntimeEventsResponse, error) {
	params := url.Values{}
	setParams(params, "host_id", hostID, "kind", kind, "severity", severity, "rule_id", ruleID, "q", q, "since", since)
	setPositiveInt(params, "limit", limit)
	if len(cursor) > 0 {
		setQueryParam(params, "cursor", cursor[0])
	}
	return getInto[models.RuntimeEventsResponse](c, ctx, "/api/v1/runtime/events", params)
}
func (c *hubClient) CreateEnrollmentToken(ctx context.Context, label string, ttlMinutes int) (CreateEnrollmentTokenResponse, error) {
	return postInto[CreateEnrollmentTokenResponse](c, ctx, "/api/v1/enrollment-tokens", struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes,omitempty"`
	}{label, ttlMinutes})
}
func (c *hubClient) ListEnrollmentTokens(ctx context.Context) ([]models.EnrollmentToken, error) {
	return getListParams[models.EnrollmentToken](c, ctx, "/api/v1/enrollment-tokens", "tokens", nil)
}
func (c *hubClient) ListPairings(ctx context.Context, status string) ([]models.HostPairing, error) {
	params := url.Values{}
	setQueryParam(params, "status", status)
	return getKeyedList[models.HostPairing](c, ctx, "/api/v1/pairings", "pairings", params)
}
func (c *hubClient) ApprovePairing(ctx context.Context, code, workspace string) (models.HostPairing, error) {
	body := map[string]string{}
	if ref := strings.TrimSpace(workspace); ref != "" {
		body["workspace"] = ref
	}
	return doKeyed[models.HostPairing](c, ctx, http.MethodPost, "/api/v1/pairings/"+url.PathEscape(code)+"/approve", "pairing", body)
}
func (c *hubClient) RejectPairing(ctx context.Context, code string) (models.HostPairing, error) {
	return doKeyed[models.HostPairing](c, ctx, http.MethodPost, "/api/v1/pairings/"+url.PathEscape(code)+"/reject", "pairing", struct{}{})
}
func (c *hubClient) ListAlertChannels(ctx context.Context) ([]models.AlertChannel, error) {
	return getListParams[models.AlertChannel](c, ctx, "/api/v1/alert-channels", "channels", nil)
}
func (c *hubClient) UpsertAlertChannel(ctx context.Context, req AlertChannelUpsertRequest) (models.AlertChannel, error) {
	return doKeyed[models.AlertChannel](c, ctx, http.MethodPost, "/api/v1/alert-channels", "channel", req)
}
func (c *hubClient) upsertAlertChannelWithStatus(ctx context.Context, req AlertChannelUpsertRequest) (models.AlertChannel, bool, error) {
	data, err := c.do(ctx, http.MethodPost, "/api/v1/alert-channels", nil, req, "")
	if err != nil {
		return models.AlertChannel{}, false, err
	}
	var out struct {
		Channel   models.AlertChannel `json:"channel"`
		Unchanged bool                `json:"unchanged"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return models.AlertChannel{}, false, err
	}
	return out.Channel, out.Unchanged, nil
}
func (c *hubClient) DeleteAlertChannel(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/alert-channels/"+url.PathEscape(id))
}
func (c *hubClient) TestAlertChannel(ctx context.Context, id string) (TestResultResponse, error) {
	return postInto[TestResultResponse](c, ctx, "/api/v1/alert-channels/"+url.PathEscape(id)+"/test", struct{}{})
}
func (c *hubClient) ListAlertEvents(ctx context.Context, limit int) ([]models.AlertEvent, error) {
	params := url.Values{}
	setPositiveInt(params, "limit", limit)
	return getListParams[models.AlertEvent](c, ctx, "/api/v1/alert-events", "events", params)
}
func (c *hubClient) ListWakeups(ctx context.Context) ([]models.AgentWakeup, error) {
	return getListParams[models.AgentWakeup](c, ctx, "/api/v1/wakeups", "wakeups", nil)
}
func (c *hubClient) UpsertWakeup(ctx context.Context, req WakeupUpsertRequest) (models.AgentWakeup, error) {
	return doKeyed[models.AgentWakeup](c, ctx, http.MethodPost, "/api/v1/wakeups", "wakeup", req)
}
func (c *hubClient) UpdateWakeup(ctx context.Context, id string, req WakeupUpdateRequest) (models.AgentWakeup, error) {
	return doKeyed[models.AgentWakeup](c, ctx, http.MethodPut, "/api/v1/wakeups/"+url.PathEscape(id), "wakeup", req)
}
func (c *hubClient) DeleteWakeup(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/wakeups/"+url.PathEscape(id))
}
func (c *hubClient) TestWakeup(ctx context.Context, id string) (WakeupTestResponse, error) {
	return postInto[WakeupTestResponse](c, ctx, "/api/v1/wakeups/"+url.PathEscape(id)+"/test", struct{}{})
}
func (c *hubClient) ListWakeupEvents(ctx context.Context, limit int) ([]models.WakeupEvent, error) {
	params := url.Values{}
	setPositiveInt(params, "limit", limit)
	return getListParams[models.WakeupEvent](c, ctx, "/api/v1/wakeups/events", "events", params)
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
func (c *hubClient) StartDeviceAuth(ctx context.Context, clientID, scope string) (DeviceAuthResponse, error) {
	var out DeviceAuthResponse
	body := map[string]string{"client_id": clientID, "scope": scope}
	data, status, err := c.send(ctx, http.MethodPost, "/oauth/device", nil, body, "")
	if err != nil {
		return out, err
	}
	if status < 200 || status >= 300 {
		return out, newAPIError(status, data)
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return out, err
	}
	return out, nil
}
func (c *hubClient) PollDeviceToken(ctx context.Context, deviceCode, clientID string) (OAuthTokenResponse, string, error) {
	var out OAuthTokenResponse
	body := map[string]string{
		"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
		"device_code": deviceCode,
		"client_id":   clientID,
	}
	data, status, err := c.send(ctx, http.MethodPost, "/oauth/token", nil, body, "")
	if err != nil {
		return out, "", err
	}
	if status == http.StatusBadRequest {
		apiErr := newAPIError(status, data)
		return out, apiErr.Code, apiErr
	}
	if status < 200 || status >= 300 {
		return out, "", newAPIError(status, data)
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return out, "", err
	}
	return out, "", nil
}
func (c *hubClient) RefreshOAuthToken(ctx context.Context, refreshToken string) (OAuthTokenResponse, error) {
	var out OAuthTokenResponse
	body := map[string]string{"grant_type": "refresh_token", "refresh_token": refreshToken}
	data, status, err := c.send(ctx, http.MethodPost, "/oauth/token", nil, body, "")
	if err != nil {
		return out, err
	}
	if status < 200 || status >= 300 {
		return out, newAPIError(status, data)
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return out, err
	}
	return out, nil
}
func (c *hubClient) RevokeOAuthToken(ctx context.Context, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	body := map[string]string{"token": token}
	data, status, err := c.send(ctx, http.MethodPost, "/oauth/revoke", nil, body, "")
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return newAPIError(status, data)
	}
	return nil
}
func (c *hubClient) ListWorkspaces(ctx context.Context) ([]models.WorkspaceSummary, error) {
	return getListParams[models.WorkspaceSummary](c, ctx, "/api/v1/workspaces", "workspaces", nil)
}
func (c *hubClient) CreateWorkspace(ctx context.Context, name, slug string) (models.Workspace, error) {
	return doKeyed[models.Workspace](c, ctx, http.MethodPost, "/api/v1/workspaces", "workspace", map[string]string{"name": name, "slug": slug})
}
func (c *hubClient) DeleteWorkspace(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/workspaces/"+url.PathEscape(id))
}
func (c *hubClient) MoveHost(ctx context.Context, hostID, targetWorkspace string) (MoveHostResponse, error) {
	return doKeyed[MoveHostResponse](c, ctx, http.MethodPost, "/api/v1/hosts/"+url.PathEscape(hostID)+"/move", "", map[string]string{"target_workspace_id": targetWorkspace})
}
func (c *hubClient) ListRoles(ctx context.Context) ([]models.WorkspaceRole, error) {
	return getListParams[models.WorkspaceRole](c, ctx, "/api/v1/roles", "roles", nil)
}
func (c *hubClient) CreateRole(ctx context.Context, name, description string, permissions []string) (models.WorkspaceRole, error) {
	return doKeyed[models.WorkspaceRole](c, ctx, http.MethodPost, "/api/v1/roles", "role", map[string]any{"name": name, "description": description, "permissions": permissions})
}
func (c *hubClient) UpdateRole(ctx context.Context, id string, name, description *string, permissions *[]string) (models.WorkspaceRole, error) {
	body := map[string]any{}
	if name != nil {
		body["name"] = *name
	}
	if description != nil {
		body["description"] = *description
	}
	if permissions != nil {
		body["permissions"] = *permissions
	}
	return doKeyed[models.WorkspaceRole](c, ctx, http.MethodPatch, "/api/v1/roles/"+url.PathEscape(id), "role", body)
}
func (c *hubClient) DeleteRole(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/roles/"+url.PathEscape(id))
}
func (c *hubClient) ListMembers(ctx context.Context) ([]models.WorkspaceMember, error) {
	return getListParams[models.WorkspaceMember](c, ctx, "/api/v1/members", "members", nil)
}
func (c *hubClient) SetMemberRole(ctx context.Context, userID, roleRef string) (models.WorkspaceMember, error) {
	return doKeyed[models.WorkspaceMember](c, ctx, http.MethodPatch, "/api/v1/members/"+url.PathEscape(userID), "member", roleBody(roleRef))
}
func (c *hubClient) RemoveMember(ctx context.Context, userID string) error {
	return delPath(c, ctx, "/api/v1/members/"+url.PathEscape(userID))
}
func (c *hubClient) ListInvites(ctx context.Context) ([]models.WorkspaceInvite, error) {
	return getListParams[models.WorkspaceInvite](c, ctx, "/api/v1/invites", "invites", nil)
}
func (c *hubClient) CreateInvite(ctx context.Context, email, roleRef string, ttlHours int) (CreateInviteResponse, error) {
	body := roleBody(roleRef)
	body["email"], body["ttl_hours"] = email, ttlHours
	return doKeyed[CreateInviteResponse](c, ctx, http.MethodPost, "/api/v1/invites", "", body)
}
func (c *hubClient) RevokeInvite(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/invites/"+url.PathEscape(id))
}
func (c *hubClient) AcceptInvite(ctx context.Context, token, password string) (AcceptInviteResponse, error) {
	return doKeyed[AcceptInviteResponse](c, ctx, http.MethodPost, "/api/v1/invites/accept", "", map[string]string{"token": token, "password": password})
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
	return c.doWithHeaders(ctx, method, path, params, body, accept, nil)
}
func (c *hubClient) doWithHeaders(ctx context.Context, method, path string, params url.Values, body any, accept string, headers map[string]string) ([]byte, error) {
	baseURL, _, _, _ := c.authSnapshot()
	if err := validateServerURL(baseURL); err != nil {
		return nil, err
	}
	authenticated := strings.HasPrefix(path, "/api/v1/")
	proactiveRefreshed := false
	if authenticated && c.shouldRefresh() {
		// Persistence failures are fatal; other refresh errors fall through to the request.
		err := c.refreshTokens(ctx)
		if errors.Is(err, errTokenPersist) {
			return nil, err
		}
		proactiveRefreshed = err == nil
	}
	data, status, err := c.sendWithHeaders(ctx, method, path, params, body, accept, headers)
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized && authenticated && !proactiveRefreshed && c.hasRefreshToken() {
		if rerr := c.refreshTokens(ctx); errors.Is(rerr, errTokenPersist) {
			return nil, rerr
		} else if rerr == nil {
			data, status, err = c.sendWithHeaders(ctx, method, path, params, body, accept, headers)
			if err != nil {
				return nil, err
			}
		}
	}
	if status < 200 || status >= 300 {
		return nil, newAPIError(status, data)
	}
	return data, nil
}
func (c *hubClient) send(ctx context.Context, method, path string, params url.Values, body any, accept string) ([]byte, int, error) {
	return c.sendWithHeaders(ctx, method, path, params, body, accept, nil)
}
func (c *hubClient) sendWithHeaders(ctx context.Context, method, path string, params url.Values, body any, accept string, headers map[string]string) ([]byte, int, error) {
	return c.sendWithClient(ctx, c.httpClient, method, path, params, body, accept, headers)
}
func (c *hubClient) sendWithClient(ctx context.Context, client *http.Client, method, path string, params url.Values, body any, accept string, headers map[string]string) ([]byte, int, error) {
	baseURL, workspace, bearer, apiKey := c.authSnapshot()
	endpoint := baseURL + path
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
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
	req.Header.Set("User-Agent", "vulnfrog-cli/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path != "/oauth/token" {
		if workspace != "" {
			req.Header.Set("X-Workspace-ID", workspace)
		}
		switch {
		case bearer != "":
			req.Header.Set("Authorization", "Bearer "+bearer)
		case apiKey != "":
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("response exceeds %d byte limit", maxResponseBytes)
	}
	return data, resp.StatusCode, nil
}

type apiErrorPayload struct {
	Error            string
	ErrorDescription string
}

func decodeAPIErrorPayload(data []byte) (apiErrorPayload, bool) {
	var raw struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription json.RawMessage `json:"error_description"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return apiErrorPayload{}, false
	}
	var payload apiErrorPayload
	if len(raw.Error) > 0 {
		_ = json.Unmarshal(raw.Error, &payload.Error)
	}
	if len(raw.ErrorDescription) > 0 {
		_ = json.Unmarshal(raw.ErrorDescription, &payload.ErrorDescription)
	}
	return payload, true
}
func newAPIError(status int, data []byte) *APIError {
	payload, decoded := decodeAPIErrorPayload(data)
	return &APIError{
		StatusCode: status,
		Message:    apiErrorMessageFromPayload(status, data, payload, decoded),
		Code:       apiErrorCodeFromPayload(payload, decoded),
	}
}
func apiErrorCodeFromPayload(payload apiErrorPayload, decoded bool) string {
	if decoded {
		return strings.TrimSpace(payload.Error)
	}
	return ""
}
func apiErrorMessage(status int, data []byte) string {
	payload, decoded := decodeAPIErrorPayload(data)
	return apiErrorMessageFromPayload(status, data, payload, decoded)
}
func apiErrorMessageFromPayload(status int, data []byte, payload apiErrorPayload, decoded bool) string {
	if decoded {
		if msg := strings.TrimSpace(payload.ErrorDescription); msg != "" {
			return shortenMessage(msg)
		}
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
func decodeList[T any](data []byte, key string) ([]T, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(data, &env); err == nil {
		if raw, ok := env[key]; ok {
			var out []T
			if err := json.Unmarshal(raw, &out); err != nil {
				return nil, fmt.Errorf("decode response: %w", err)
			}
			return nonNilSlice(out), nil
		}
	}
	var arr []T
	if err := json.Unmarshal(data, &arr); err == nil {
		return nonNilSlice(arr), nil
	}
	for _, raw := range env {
		if len(raw) > 0 && raw[0] == '[' {
			var out []T
			if err := json.Unmarshal(raw, &out); err == nil {
				return nonNilSlice(out), nil
			}
		}
	}
	return nil, fmt.Errorf("decode response: unexpected list shape")
}
func decodeObject[T any](data []byte, key string) (T, error) {
	var out T
	var env map[string]json.RawMessage
	if err := json.Unmarshal(data, &env); err == nil {
		if raw, ok := env[key]; ok {
			if err := json.Unmarshal(raw, &out); err != nil {
				return out, fmt.Errorf("decode response: %w", err)
			}
			return out, nil
		}
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}
func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
func getInto[T any](c *hubClient, ctx context.Context, path string, params url.Values) (out T, err error) {
	err = c.getJSON(ctx, path, params, &out, "")
	return
}
func postInto[T any](c *hubClient, ctx context.Context, path string, body any) (out T, err error) {
	err = c.postJSON(ctx, path, body, &out)
	return
}
func doKeyed[T any](c *hubClient, ctx context.Context, method, path, key string, body any) (T, error) {
	data, err := c.do(ctx, method, path, nil, body, "")
	if err != nil {
		var zero T
		return zero, err
	}
	return decodeObject[T](data, key)
}
func getListParams[T any](c *hubClient, ctx context.Context, path, key string, params url.Values) ([]T, error) {
	data, err := c.do(ctx, http.MethodGet, path, params, nil, "")
	if err != nil {
		return nil, err
	}
	return decodeList[T](data, key)
}
func delPath(c *hubClient, ctx context.Context, path string) error {
	_, err := c.do(ctx, http.MethodDelete, path, nil, nil, "")
	return err
}
func setPositiveInt(p url.Values, key string, v int) {
	if v > 0 {
		p.Set(key, strconv.Itoa(v))
	}
}
func setParams(p url.Values, kv ...string) {
	for i := 0; i+1 < len(kv); i += 2 {
		setQueryParam(p, kv[i], kv[i+1])
	}
}
func getKeyedList[T any](c *hubClient, ctx context.Context, path, key string, params url.Values) ([]T, error) {
	data, err := c.do(ctx, http.MethodGet, path, params, nil, "")
	if err != nil {
		return nil, err
	}
	var env map[string]json.RawMessage
	_ = json.Unmarshal(data, &env)
	var out []T
	if err := json.Unmarshal(env[key], &out); err == nil {
		return nonNilSlice(out), nil
	}
	return getListParams[T](c, ctx, path, key, params)
}
func doTags(c *hubClient, ctx context.Context, method, path string, body any) (map[string]string, error) {
	data, err := c.do(ctx, method, path, nil, body, "")
	if err != nil {
		return nil, err
	}
	return decodeTags(data)
}
func roleBody(roleRef string) map[string]any {
	if strings.HasPrefix(roleRef, "rol_") {
		return map[string]any{"role_id": roleRef}
	}
	return map[string]any{"role_name": roleRef}
}
func findBy[A any](list []A, name string, getName func(A) string) *A {
	if i := slices.IndexFunc(list, func(v A) bool { return strings.EqualFold(getName(v), name) }); i >= 0 {
		return &list[i]
	}
	return nil
}
func mapSlice[A, B any](in []A, fn func(A) B) []B {
	out := make([]B, 0, len(in))
	for _, v := range in {
		out = append(out, fn(v))
	}
	return out
}
func sortedStrings(v []string) []string { return slices.Sorted(slices.Values(v)) }
func setQueryParam(params url.Values, key, value string) {
	if v := strings.TrimSpace(value); v != "" {
		params.Set(key, v)
	}
}
func sanitizeExportURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if raw == "" || err != nil || config.IsDeclarativeMasked(raw) || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	return u.String()
}
func exportConfig(cfg map[string]string, keys []string) map[string]string {
	out := map[string]string{}
	for _, k := range keys {
		v, ok := cfg[k]
		if !ok || config.IsDeclarativeSecretKey(k) || config.IsDeclarativeMasked(v) {
			continue
		}
		if !exportURLKeys[k] {
			out[k] = v
		} else if s := sanitizeExportURL(v); s != "" {
			out[k] = s
		}
	}
	return out
}
func jsonOut[T any](in any) (out T) {
	raw, _ := json.Marshal(in)
	_ = json.Unmarshal(raw, &out)
	return
}
func declPolicyFromModel(p models.Policy) *config.DeclarativePolicy {
	out := addr(jsonOut[config.DeclarativePolicy](p))
	if sg := out.ScanGate; sg != nil && sg.Exceptions != nil {
		active := slices.DeleteFunc(*sg.Exceptions, func(ex models.ScanException) bool { return !ex.ExpiresAt.After(time.Now().UTC()) })
		sg.Exceptions = nil
		if len(active) > 0 {
			sg.Exceptions = &active
		}
	}
	return out
}
func declChannelFromModel(ch models.AlertChannel) config.DeclarativeAlertChannel {
	out := jsonOut[config.DeclarativeAlertChannel](ch)
	out.Workspace, out.Config = ch.WorkspaceID, exportConfig(ch.Config, alertExportKeys[strings.ToLower(string(ch.Type))])
	return out
}
func declWakeupFromModel(wk models.AgentWakeup) config.DeclarativeWakeup {
	out := jsonOut[config.DeclarativeWakeup](wk)
	out.Workspace, out.Config = wk.WorkspaceID, exportConfig(wk.Config, wakeupExportKeys[strings.ToLower(string(wk.TargetType))])
	return out
}
func declRolesFromModels(wsID string, roles []models.WorkspaceRole) []config.DeclarativeRole {
	kept := slices.DeleteFunc(slices.Clone(roles), func(r models.WorkspaceRole) bool { _, system := models.SystemRolePermissions(r.Name); return system })
	return mapSlice(kept, func(r models.WorkspaceRole) config.DeclarativeRole {
		return config.DeclarativeRole{Workspace: wsID, Name: r.Name, Description: r.Description, Permissions: sortedStrings(r.Permissions)}
	})
}

type configPlanItem struct {
	Kind, Action, Workspace, Name string
	Err                           error
}
type configRuntimeError struct{ error }

func (e configRuntimeError) Unwrap() error { return e.error }

type httpDeclarativeStore struct {
	c                 *hubClient
	dryRun            bool
	items             []configPlanItem
	ws                map[string]models.WorkspaceSummary
	existed, failedWS map[string]bool
	roles             map[string][]models.WorkspaceRole
	chans             map[string][]models.AlertChannel
	wakeups           map[string][]models.AgentWakeup
	policies          map[string]*config.DeclarativePolicy
	preserved         map[string]map[string]bool
	prepareErr        error
}

func newHTTPDeclarativeStore(c *hubClient, dryRun bool) *httpDeclarativeStore {
	return &httpDeclarativeStore{c: c, dryRun: dryRun, existed: map[string]bool{}, failedWS: map[string]bool{}, roles: map[string][]models.WorkspaceRole{},
		chans: map[string][]models.AlertChannel{}, wakeups: map[string][]models.AgentWakeup{}, policies: map[string]*config.DeclarativePolicy{}, preserved: map[string]map[string]bool{}}
}
func blankMaskedSecrets(cfg map[string]string) map[string]string {
	out := maps.Clone(cfg)
	for k, v := range out {
		if config.IsDeclarativeSecretKey(k) && config.IsDeclarativeMasked(v) {
			out[k] = ""
		}
	}
	return out
}
func (s *httpDeclarativeStore) preserveConfig(key string, raw, existing map[string]string) {
	out := map[string]bool{}
	for _, k := range strings.Fields("routing_key secret bot_token password auth_header webhook_url token bearer_token webhook_secret") {
		if config.IsDeclarativeUnresolvedEnv(raw[k]) {
			continue
		}
		masked := config.IsDeclarativeMasked(raw[k])
		out[k] = raw[k] == "" || masked
		if _, ok := existing[k]; ok && masked {
			raw[k] = ""
		}
	}
	s.preserved[key] = out
}
func configsMatch(incoming, existing map[string]string) bool {
	out := map[string]string{}
	maps.Copy(out, existing)
	for k, v := range incoming {
		if !config.IsDeclarativeMasked(v) && !(exportURLKeys[k] && v != "" && existing[k] != "" && v == sanitizeExportURL(existing[k])) {
			out[k] = v
		}
	}
	return maps.Equal(existing, out)
}
func alertChannelEqual(e, d models.AlertChannel, desired map[string]string) bool {
	orig := e.Config
	e.ID, e.WorkspaceID, e.CreatedAt, e.UpdatedAt, e.Config = "", "", time.Time{}, time.Time{}, nil
	d.ID, d.WorkspaceID, d.CreatedAt, d.UpdatedAt, d.Config = "", "", time.Time{}, time.Time{}, nil
	return reflect.DeepEqual(e, d) && configsMatch(desired, orig)
}
func wakeupEqual(e, d models.AgentWakeup, desired map[string]string) bool {
	orig := e.Config
	e.ID, e.WorkspaceID, e.CreatedAt, e.UpdatedAt, e.Config = "", "", time.Time{}, time.Time{}, nil
	d.ID, d.WorkspaceID, d.CreatedAt, d.UpdatedAt, d.Config = "", "", time.Time{}, time.Time{}, nil
	e.DelegatedByType, e.DelegatedByUserID, e.DelegatedByKeyID, e.DelegatedPerms = "", "", "", nil
	d.DelegatedByType, d.DelegatedByUserID, d.DelegatedByKeyID, d.DelegatedPerms = "", "", "", nil
	return reflect.DeepEqual(e, d) && configsMatch(desired, orig)
}
func policiesEqual(a, b models.Policy) bool {
	a.UpdatedAt, b.UpdatedAt = time.Time{}, time.Time{}
	a.RuntimeAllowlist, b.RuntimeAllowlist = append([]string{}, a.RuntimeAllowlist...), append([]string{}, b.RuntimeAllowlist...)
	a.CanaryPaths, b.CanaryPaths = append([]string{}, a.CanaryPaths...), append([]string{}, b.CanaryPaths...)
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	return bytes.Equal(ra, rb)
}
func policyReqFromDecl(p models.Policy, dp *config.DeclarativePolicy) PolicyUpdateRequest {
	req := jsonOut[PolicyUpdateRequest](dp)
	if dp == nil {
		return req
	}
	fillPatch(reflect.ValueOf(&req).Elem(), reflect.ValueOf(p))
	if dp.Storm != nil {
		req.Storm = addr(jsonOut[StormPolicyPatch](dp.Storm))
	}
	return req
}
func fillPatch(dst, src reflect.Value) {
	for i := 0; i < dst.NumField(); i++ {
		df := dst.Field(i)
		if df.IsNil() {
			continue
		}
		sf := src.FieldByName(dst.Type().Field(i).Name)
		if sf.Kind() == reflect.Pointer && sf.IsNil() {
			df.Elem().SetZero()
			if df.Elem().Kind() != reflect.Struct {
				df.SetZero()
			}
			continue
		}
		if sf.Kind() == reflect.Pointer {
			sf = sf.Elem()
		}
		switch {
		case sf.Kind() == reflect.Struct:
			fillPatch(df.Elem(), sf)
		case sf.Kind() == reflect.Slice:
			df.Elem().Set(reflect.AppendSlice(reflect.MakeSlice(df.Elem().Type(), 0, sf.Len()), sf))
		default:
			df.Elem().Set(sf.Convert(df.Elem().Type()))
		}
	}
}
func (s *httpDeclarativeStore) record(kind, action, ws, name string, err error) error {
	s.items = append(s.items, configPlanItem{kind, action, ws, name, err})
	return nil
}
func (s *httpDeclarativeStore) upsert(kind, ws, name string, exists, same bool, write func() error) error {
	if s.failedWS[ws] {
		return s.record(kind, "failed", ws, name, errWorkspaceFailed)
	}
	action := map[bool]string{true: "created", false: map[bool]string{true: "unchanged", false: "updated"}[same]}[!exists]
	if action != "unchanged" && !s.dryRun {
		if err := write(); err != nil {
			return s.record(kind, "failed", ws, name, err)
		}
	}
	return s.record(kind, action, ws, name, nil)
}
func (s *httpDeclarativeStore) loadWS(ctx context.Context) error {
	if s.ws != nil {
		return nil
	}
	list, err := s.c.ListWorkspaces(ctx)
	if err != nil {
		return err
	}
	s.ws, s.existed = map[string]models.WorkspaceSummary{}, map[string]bool{}
	for _, w := range list {
		id := strings.ToLower(w.ID)
		s.ws[id], s.existed[w.ID] = w, true
		for _, k := range []string{strings.ToLower(strings.TrimSpace(w.Name)), strings.TrimPrefix(id, "ws_")} {
			if _, ok := s.ws[k]; k != "" && !ok {
				s.ws[k] = w
			}
		}
	}
	return nil
}
func (s *httpDeclarativeStore) lookupWS(ctx context.Context, ref string) (*models.Workspace, error) {
	if err := s.loadWS(ctx); err != nil {
		return nil, configRuntimeError{err}
	}
	if w, ok := s.ws[strings.ToLower(strings.TrimSpace(ref))]; ok {
		return &models.Workspace{ID: w.ID, Name: w.Name}, nil
	}
	return nil, models.ErrNotFound
}
func (s *httpDeclarativeStore) GetWorkspace(ctx context.Context, id string) (*models.Workspace, error) {
	return s.lookupWS(ctx, id)
}
func (s *httpDeclarativeStore) GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error) {
	return s.lookupWS(ctx, name)
}
func (s *httpDeclarativeStore) EnsureWorkspace(ctx context.Context, ws models.Workspace) error {
	if err := s.loadWS(ctx); err != nil {
		return configRuntimeError{err}
	}
	if s.existed[ws.ID] {
		return s.record("workspace", "unchanged", ws.ID, ws.Name, nil)
	}
	slug, ok := strings.CutPrefix(ws.ID, "ws_")
	if !ok || slug == "" || strings.Trim(slug, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		s.failedWS[ws.ID] = true
		return s.record("workspace", "failed", ws.ID, ws.Name, fmt.Errorf("workspace %q cannot be created by the API (id must be ws_<slug>)", ws.ID))
	}
	if !s.dryRun {
		if created, err := s.c.CreateWorkspace(ctx, ws.Name, slug); err != nil || created.ID != ws.ID {
			s.failedWS[ws.ID] = true
			if err == nil {
				err = fmt.Errorf("created workspace id %q did not match %q", created.ID, ws.ID)
			}
			return s.record("workspace", "failed", ws.ID, ws.Name, err)
		}
	}
	s.ws[strings.ToLower(ws.ID)] = models.WorkspaceSummary{ID: ws.ID, Name: ws.Name}
	return s.record("workspace", "created", ws.ID, ws.Name, nil)
}
func (s *httpDeclarativeStore) GetPolicy(ctx context.Context, wsID string) (*models.Policy, error) {
	if err := s.loadWS(ctx); err != nil {
		return nil, configRuntimeError{err}
	}
	if !s.existed[wsID] {
		return nil, models.ErrNotFound
	}
	p, err := s.c.withWorkspace(wsID).GetPolicy(ctx)
	if err != nil {
		return nil, configRuntimeError{err}
	}
	return &p, nil
}
func (s *httpDeclarativeStore) UpsertPolicy(ctx context.Context, p models.Policy) error {
	ws, existing := p.WorkspaceID, models.DefaultPolicy(p.WorkspaceID)
	if s.existed[ws] {
		got, err := s.GetPolicy(ctx, ws)
		if err != nil {
			return s.record("policy", "failed", ws, ws, err)
		}
		existing = *got
	}
	return s.upsert("policy", ws, ws, true, policiesEqual(p, existing), func() error {
		return ignoreFirst(s.c.withWorkspace(ws).UpdatePolicy(ctx, policyReqFromDecl(p, s.policies[ws])))
	})
}
func loadList[T any](ctx context.Context, s *httpDeclarativeStore, wsID string, cache map[string][]T, fetch func(string) ([]T, error), scrub func(*T)) ([]T, error) {
	if list, ok := cache[wsID]; ok {
		return list, nil
	}
	if err := s.loadWS(ctx); err != nil {
		return nil, configRuntimeError{err}
	}
	raw := []T{}
	if s.existed[wsID] {
		var err error
		if raw, err = fetch(wsID); err != nil {
			return nil, configRuntimeError{err}
		}
	}
	for i := range raw {
		scrub(&raw[i])
	}
	cache[wsID] = raw
	return raw, nil
}
func (s *httpDeclarativeStore) GetWorkspaceRoleByName(ctx context.Context, wsID, name string) (*models.WorkspaceRole, error) {
	if _, err := loadList(ctx, s, wsID, s.roles, func(id string) ([]models.WorkspaceRole, error) { return s.c.withWorkspace(id).ListRoles(ctx) }, func(*models.WorkspaceRole) {}); err != nil {
		return nil, configRuntimeError{err}
	}
	if r := findBy(s.roles[wsID], name, func(v models.WorkspaceRole) string { return v.Name }); r != nil && !r.IsSystem {
		return r, nil
	}
	return nil, models.ErrNotFound
}
func (s *httpDeclarativeStore) CreateWorkspaceRole(ctx context.Context, r models.WorkspaceRole) error {
	return s.upsert("role", r.WorkspaceID, r.Name, false, false, func() error {
		return ignoreFirst(s.c.withWorkspace(r.WorkspaceID).CreateRole(ctx, r.Name, r.Description, r.Permissions))
	})
}
func (s *httpDeclarativeStore) UpdateWorkspaceRole(ctx context.Context, r models.WorkspaceRole) error {
	e := findBy(s.roles[r.WorkspaceID], r.Name, func(v models.WorkspaceRole) string { return v.Name })
	same := e != nil && e.Description == r.Description && slices.Equal(sortedStrings(e.Permissions), sortedStrings(r.Permissions))
	perms := r.Permissions
	return s.upsert("role", r.WorkspaceID, r.Name, true, same, func() error {
		return ignoreFirst(s.c.withWorkspace(r.WorkspaceID).UpdateRole(ctx, r.ID, nil, &r.Description, &perms))
	})
}
func (s *httpDeclarativeStore) ListAlertChannels(ctx context.Context, wsID string) ([]models.AlertChannel, error) {
	return loadList(ctx, s, wsID, s.chans, func(id string) ([]models.AlertChannel, error) { return s.c.withWorkspace(id).ListAlertChannels(ctx) }, func(ch *models.AlertChannel) { ch.Config = blankMaskedSecrets(ch.Config) })
}
func (s *httpDeclarativeStore) UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error {
	ws, name := ch.WorkspaceID, ch.Name
	if s.failedWS[ws] {
		return s.record("alert_channel", "failed", ws, name, errWorkspaceFailed)
	}
	existing := findBy(s.chans[ws], name, func(c models.AlertChannel) string { return c.Name })
	var existingCfg map[string]string
	if existing != nil {
		existingCfg = existing.Config
	}
	desired := s.outgoingConfig("alert_channel\x00"+ws+"\x00"+strings.ToLower(strings.TrimSpace(name)), ch.Config, existingCfg)
	if existing != nil && alertChannelEqual(*existing, ch, desired) {
		return s.record("alert_channel", "unchanged", ws, name, nil)
	}
	action := map[bool]string{true: "created", false: "updated"}[existing == nil]
	if s.dryRun {
		return s.record("alert_channel", action, ws, name, nil)
	}
	enabled, minSev, mode := ch.Enabled, string(ch.MinSeverity), ch.RouteOptions.PayloadMode
	req := AlertChannelUpsertRequest{Name: name, Type: string(ch.Type), Enabled: &enabled, MinSeverity: &minSev, HostTags: &ch.RouteOptions.HostTags, Categories: &ch.RouteOptions.Categories, CooldownMinutes: optionalInt{Set: true, Value: ch.CooldownMinutes}, TimeoutSeconds: ch.RouteOptions.TimeoutSeconds, PayloadMode: &mode, Config: desired}
	if existing != nil {
		req.ID = existing.ID
	}
	_, unchanged, err := s.c.withWorkspace(ws).upsertAlertChannelWithStatus(ctx, req)
	if err != nil {
		return s.record("alert_channel", "failed", ws, name, err)
	}
	if unchanged {
		action = "unchanged"
	}
	return s.record("alert_channel", action, ws, name, nil)
}
func (s *httpDeclarativeStore) ListAgentWakeups(ctx context.Context, wsID string) ([]models.AgentWakeup, error) {
	return loadList(ctx, s, wsID, s.wakeups, func(id string) ([]models.AgentWakeup, error) { return s.c.withWorkspace(id).ListWakeups(ctx) }, func(wk *models.AgentWakeup) { wk.Config = blankMaskedSecrets(wk.Config) })
}
func (s *httpDeclarativeStore) UpsertAgentWakeup(ctx context.Context, w models.AgentWakeup) error {
	ws, name := w.WorkspaceID, w.Name
	existing := findBy(s.wakeups[ws], name, func(v models.AgentWakeup) string { return v.Name })
	var existingCfg map[string]string
	if existing != nil {
		existingCfg = existing.Config
	}
	desired := s.outgoingConfig("wakeup\x00"+ws+"\x00"+strings.ToLower(strings.TrimSpace(name)), w.Config, existingCfg)
	same := existing != nil && wakeupEqual(*existing, w, desired)
	return s.upsert("wakeup", ws, name, existing != nil, same, func() error {
		enabled, minSev, cooldown, maxPer, include, mode := w.Enabled, string(w.MinSeverity), w.CooldownMinutes, w.MaxPerHour, w.IncludeMCPToken, w.RouteOptions.PayloadMode
		req := WakeupUpsertRequest{Name: name, TargetType: string(w.TargetType), Enabled: &enabled, MinSeverity: minSev, HostTags: &w.RouteOptions.HostTags, Categories: &w.RouteOptions.Categories, CooldownMinutes: &cooldown, MaxPerHour: &maxPer, IncludeMCPToken: include, RepeatMode: w.RepeatMode, Events: w.Events, TimeoutSeconds: w.RouteOptions.TimeoutSeconds, PayloadMode: &mode, Config: desired}
		if existing != nil {
			req.ID = existing.ID
		}
		return ignoreFirst(s.c.withWorkspace(ws).UpsertWakeup(ctx, req))
	})
}
func (s *httpDeclarativeStore) outgoingConfig(rk string, cfg, existing map[string]string) map[string]string {
	out := maps.Clone(cfg)
	maps.DeleteFunc(out, func(k, v string) bool {
		return s.preserved[rk][k] || (exportURLKeys[k] && v != "" && existing[k] != "" && v == sanitizeExportURL(existing[k]))
	})
	return out
}
func (s *httpDeclarativeStore) declWSID(ws config.DeclarativeWorkspace) (string, string) {
	id, slug := strings.TrimSpace(ws.ID), strings.TrimSpace(ws.Slug)
	name := briefFirstNonEmpty(strings.TrimSpace(ws.Name), id, slug)
	if id == "" && slug != "" {
		id = "ws_" + strings.ToLower(slug)
	}
	if id == "" && name != "" {
		if w, ok := s.ws[strings.ToLower(name)]; ok {
			return w.ID, name
		}
		id = "ws_" + briefFirstNonEmpty(strings.Trim(regexp.MustCompile("[^a-z0-9_-]+").ReplaceAllString(strings.ToLower(name), "-"), "-"), "workspace")
	}
	return id, name
}
func existingConfig[T any](list []T, name string, pick func(T) (string, map[string]string)) map[string]string {
	if e := findBy(list, name, func(v T) string { n, _ := pick(v); return n }); e != nil {
		_, cfg := pick(*e)
		return cfg
	}
	return nil
}
func (s *httpDeclarativeStore) prepare(ctx context.Context, decl *config.DeclarativeConfig) {
	if err := s.loadWS(ctx); err != nil {
		s.prepareErr = err
		return
	}
	s.ws[""] = models.WorkspaceSummary{ID: models.DefaultWorkspaceID}
	liveNames := map[string]string{}
	for _, w := range s.ws {
		if w.ID != "" && strings.TrimSpace(w.Name) != "" {
			liveNames[strings.ToLower(strings.TrimSpace(w.Name))] = w.ID
		}
	}
	declAliases := maps.Clone(s.ws)
	for _, ws := range decl.Workspaces {
		id, name := s.declWSID(ws)
		if id == "" {
			continue
		}
		s.policies[id] = ws.Policy
		if other, ok := liveNames[strings.ToLower(strings.TrimSpace(name))]; ok && other != id {
			s.prepareErr = fmt.Errorf("workspace %q cannot be created: name %q is already used by workspace %s", id, strings.TrimSpace(name), other)
			return
		}
		if !s.existed[id] {
			if slug, ok := strings.CutPrefix(id, "ws_"); !ok || !validSlug(slug) {
				s.prepareErr = fmt.Errorf("workspace %q cannot be created by the API (id must be ws_<slug>)", id)
				return
			}
		}
		aliases := []string{id, strings.TrimSpace(ws.Slug), strings.TrimPrefix(strings.ToLower(id), "ws_"), strings.TrimSpace(name)}
		if slug := strings.ToLower(strings.TrimSpace(ws.Slug)); slug != "" {
			aliases = append(aliases, "ws_"+slug)
		}
		for _, alias := range aliases {
			if k := strings.ToLower(strings.TrimSpace(alias)); k != "" {
				declAliases[k] = models.WorkspaceSummary{ID: id, Name: name}
			}
		}
	}
	wsRef := func(ref string) string {
		ref = strings.ToLower(strings.TrimSpace(ref))
		if w, ok := declAliases[ref]; ok {
			return w.ID
		}
		return "ws_" + ref
	}
	for i := range decl.AlertChannels {
		c := &decl.AlertChannels[i]
		ws := wsRef(c.Workspace)
		list, _ := s.ListAlertChannels(ctx, ws)
		s.preserveConfig("alert_channel\x00"+ws+"\x00"+strings.ToLower(strings.TrimSpace(c.Name)), c.Config, existingConfig(list, c.Name, func(v models.AlertChannel) (string, map[string]string) { return v.Name, v.Config }))
	}
	for i := range decl.Wakeups {
		w := &decl.Wakeups[i]
		ws := wsRef(w.Workspace)
		list, _ := s.ListAgentWakeups(ctx, ws)
		s.preserveConfig("wakeup\x00"+ws+"\x00"+strings.ToLower(strings.TrimSpace(w.Name)), w.Config, existingConfig(list, w.Name, func(v models.AgentWakeup) (string, map[string]string) { return v.Name, v.Config }))
	}
}

var alertExportKeys = map[string][]string{"discord": {}, "slack": {}, "telegram": {"chat_id", "api_base"}, "pagerduty": {"endpoint"}, "email": {"smtp_host", "smtp_port", "from", "to", "username", "require_starttls"}, "webhook": {"url"}}
var wakeupExportKeys = map[string][]string{"openclaw": {"url", "agent_id", "wake_mode", "endpoint_mode", "deliver", "prompt_template"}, "hermes": {"url", "prompt_template"}, "agent_webhook": {"url", "prompt_template"}}
var exportURLKeys = map[string]bool{"url": true, "api_base": true, "endpoint": true}
var errWorkspaceFailed = errors.New("workspace creation failed")
