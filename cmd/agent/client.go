package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	maxResponseBody              = 64 << 10
	maxSnapshotUncompressedBytes = 4 << 20
	snapshotPath                 = "/api/v1/ingest/snapshot"
	snapshotRefsPath             = "/api/v1/ingest/snapshot/refs"
	logsPath                     = "/api/v1/agent/logs"
	runtimePath                  = "/api/v1/agent/runtime"
	pairStartPath                = "/api/v1/agents/pair/start"
	pairPollPath                 = "/api/v1/agents/pair/poll"
	minRetryAfter                = 1 * time.Second
	maxRetryAfter                = 60 * time.Second
)

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(header)
	if s == "" {
		return 0, false
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		secs, err := strconv.ParseInt(s, 10, 64)
		if errors.Is(err, strconv.ErrRange) {
			return maxRetryAfter, true
		}
		if err != nil {
			return 0, false
		}
		if secs <= int64(minRetryAfter/time.Second) {
			return minRetryAfter, true
		}
		if secs >= int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d < minRetryAfter {
			d = minRetryAfter
		}
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	return 0, false
}

// Package-level so tests can shrink them instead of waiting out real timeouts.
var (
	defaultRequestTimeout     = 15 * time.Second
	eventSubmitTimeout        = 30 * time.Second
	snapshotSubmitTimeout     = 180 * time.Second
	inventoryRefInlineCeiling = 24 * time.Hour
)

type Client struct {
	ServerURL string
	Token     string
	HTTP      *http.Client

	mu                                   sync.Mutex
	supportsInventoryRefs                bool
	confirmedHostID                      string
	confirmedPackagesSHA256              string
	confirmedContainerPackagesSHA256     string
	lastInlinePackagesAt                 time.Time
	lastInlineContainerPackagesAt        time.Time
	lastInlinePackagesAttemptAt          time.Time
	lastInlineContainerPackagesAttemptAt time.Time
}

func NewClient(serverURL, token string, insecureSkipTLS bool, tlsMinVersion ...uint16) *Client {
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	minVer := uint16(tls.VersionTLS12)
	if len(tlsMinVersion) > 0 && tlsMinVersion[0] != 0 {
		minVer = tlsMinVersion[0]
	}
	tlsCfg := netutil.ClientTLSConfigWithMinVersion(minVer)
	if insecureSkipTLS {
		tlsCfg.InsecureSkipVerify = true
	}
	transport.TLSClientConfig = tlsCfg
	transport.MaxIdleConns = 8
	transport.MaxIdleConnsPerHost = 4
	return &Client{
		ServerURL: strings.TrimRight(serverURL, "/"),
		Token:     token,
		HTTP:      &http.Client{Timeout: defaultRequestTimeout, Transport: transport},
	}
}

// httpClientFor reuses the shared transport/connection pool with a per-operation timeout.
func (c *Client) httpClientFor(timeout time.Duration) *http.Client {
	if c.HTTP == nil {
		return &http.Client{Timeout: timeout}
	}
	if c.HTTP.Timeout == timeout {
		return c.HTTP
	}
	clone := *c.HTTP
	clone.Timeout = timeout
	return &clone
}

type apiStatusError struct {
	Method     string
	Path       string
	StatusCode int
	Status     string
	Body       string
	Code       string
	RetryAfter time.Duration
}

func parseAPIErrorCode(raw []byte) string {
	var payload struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Code)
}

func isInventoryRefMissingError(err error) bool {
	var statusErr *apiStatusError
	return errors.As(err, &statusErr) &&
		statusErr.StatusCode == http.StatusConflict &&
		statusErr.Code == models.ErrorCodeInventoryRefMissing
}

func isInventoryRefsUnsupportedError(err error) bool {
	var statusErr *apiStatusError
	return errors.As(err, &statusErr) &&
		(statusErr.StatusCode == http.StatusNotFound || statusErr.StatusCode == http.StatusMethodNotAllowed)
}

func isInventoryRefsPath(path string) bool {
	base, _, _ := strings.Cut(path, "?")
	return base == "/api/v1/ingest/heartbeat" || strings.HasPrefix(base, snapshotPath)
}

func (e *apiStatusError) Error() string {
	status := e.Status
	if status == "" {
		status = fmt.Sprintf("%d", e.StatusCode)
	}
	msg := e.Body
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("%s %s: %s: %s", e.Method, e.Path, status, msg)
}

func isRetryable(err error) bool {
	var statusErr *apiStatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == http.StatusRequestTimeout,
			statusErr.StatusCode == http.StatusTooManyRequests:
			return true
		case statusErr.StatusCode >= 500 && statusErr.StatusCode <= 599:
			return true
		default:
			return false
		}
	}
	return true
}

type EnrollRequest struct {
	EnrollmentToken string            `json:"enrollment_token"`
	Hostname        string            `json:"hostname"`
	OS              string            `json:"os"`
	Distro          string            `json:"distro"`
	DistroVersion   string            `json:"distro_version"`
	Kernel          string            `json:"kernel"`
	Arch            string            `json:"arch"`
	AgentVersion    string            `json:"agent_version"`
	IPs             []string          `json:"ips"`
	Tags            map[string]string `json:"tags"`
}

type EnrollResponse struct {
	HostID      string `json:"host_id"`
	AgentToken  string `json:"agent_token"`
	WorkspaceID string `json:"workspace_id"`
}

type PairStartRequest struct {
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Distro        string            `json:"distro"`
	DistroVersion string            `json:"distro_version,omitempty"`
	Kernel        string            `json:"kernel,omitempty"`
	Arch          string            `json:"arch"`
	IPs           []string          `json:"ips"`
	AgentVersion  string            `json:"agent_version"`
	Tags          map[string]string `json:"tags,omitempty"`
	WorkspaceID   string            `json:"workspace_id,omitempty"`
}

type PairStartResponse struct {
	PairingID       string    `json:"pairing_id"`
	PairingCode     string    `json:"pairing_code"`
	PollSecret      string    `json:"poll_secret"`
	ExpiresAt       time.Time `json:"expires_at"`
	IntervalSeconds int       `json:"interval_seconds"`
}

type PairPollRequest struct {
	PairingID  string `json:"pairing_id"`
	PollSecret string `json:"poll_secret"`
}

type PairPollResponse struct {
	Status          string `json:"status"`
	HostID          string `json:"host_id,omitempty"`
	WorkspaceID     string `json:"workspace_id,omitempty"`
	AgentToken      string `json:"agent_token,omitempty"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	Error           string `json:"error,omitempty"`
}

type HeartbeatRequest struct {
	AgentVersion       string `json:"agent_version"`
	UptimeSeconds      int64  `json:"uptime_seconds,omitempty"`
	AgentUptimeSeconds *int64 `json:"agent_uptime_seconds,omitempty"`
}

type HeartbeatResponse struct {
	OK            bool   `json:"ok"`
	HostID        string `json:"host_id"`
	Status        string `json:"status"`
	EvidenceEpoch string `json:"evidence_epoch,omitempty"`
}

type SnapshotRequest struct {
	CollectedAt   time.Time                     `json:"collected_at"`
	Facts         models.SnapshotFacts          `json:"facts"`
	Tags          map[string]string             `json:"tags"`
	SnapshotMode  string                        `json:"snapshot_mode,omitempty"`
	InventoryHash string                        `json:"inventory_hash,omitempty"`
	InventoryRefs *models.SnapshotInventoryRefs `json:"inventory_refs,omitempty"`
}

type SnapshotResponse struct {
	SnapshotID     string                        `json:"snapshot_id"`
	HostID         string                        `json:"host_id"`
	PostureScore   int                           `json:"posture_score"`
	FindingCounts  models.SeverityCounts         `json:"finding_counts"`
	DriftCount     int                           `json:"drift_count"`
	Status         string                        `json:"status,omitempty"`
	AnalysisStatus string                        `json:"analysis_status,omitempty"`
	InventoryRefs  *models.SnapshotInventoryRefs `json:"inventory_refs,omitempty"`
}

type PendingPairing struct {
	PairingID       string            `json:"pairing_id"`
	PairingCode     string            `json:"pairing_code,omitempty"`
	PollSecret      string            `json:"poll_secret"`
	ServerURL       string            `json:"server_url"`
	Tags            map[string]string `json:"tags,omitempty"`
	ExpiresAt       time.Time         `json:"expires_at,omitempty"`
	IntervalSeconds int               `json:"interval_seconds,omitempty"`
}

type LogsRequest struct {
	Events []models.SecurityLogEvent `json:"events"`
}

type LogsResponse struct {
	Accepted        int `json:"accepted"`
	FindingsCreated int `json:"findings_created"`
}

type RuntimeRequest struct {
	Events []models.RuntimeEvent `json:"events"`
}

type RuntimeResponse struct {
	Accepted        int `json:"accepted"`
	FindingsCreated int `json:"findings_created"`
}

func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	var resp EnrollResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/ingest/enroll", false, req, &resp)
	return resp, err
}

func (c *Client) PairStart(ctx context.Context, req PairStartRequest) (PairStartResponse, error) {
	var resp PairStartResponse
	err := c.do(ctx, http.MethodPost, pairStartPath, false, req, &resp)
	return resp, err
}

// PairPoll returns the decoded body for the expected pairing states (200/202/403/410).
func (c *Client) PairPoll(ctx context.Context, req PairPollRequest) (PairPollResponse, int, error) {
	var resp PairPollResponse
	raw, err := json.Marshal(req)
	if err != nil {
		return resp, 0, fmt.Errorf("encode %s: %w", pairPollPath, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ServerURL+pairPollPath, bytes.NewReader(raw))
	if err != nil {
		return resp, 0, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	client := c.httpClientFor(defaultRequestTimeout)
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return resp, 0, err
	}
	defer drainAndClose(httpResp.Body)

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBody))
	if err != nil {
		return resp, httpResp.StatusCode, fmt.Errorf("read %s response: %w", pairPollPath, err)
	}
	switch httpResp.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusForbidden, http.StatusGone:
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &resp); err != nil {
				return resp, httpResp.StatusCode, fmt.Errorf("decode %s: %w", pairPollPath, err)
			}
		}
		return resp, httpResp.StatusCode, nil
	default:
		statusErr := &apiStatusError{
			Method:     http.MethodPost,
			Path:       pairPollPath,
			StatusCode: httpResp.StatusCode,
			Status:     httpResp.Status,
			Body:       strings.TrimSpace(string(body)),
			Code:       parseAPIErrorCode(body),
		}
		if httpResp.StatusCode == http.StatusTooManyRequests || (httpResp.StatusCode >= 500 && httpResp.StatusCode <= 599) {
			if ra, ok := parseRetryAfter(httpResp.Header.Get("Retry-After"), time.Now()); ok {
				statusErr.RetryAfter = ra
			}
		}
		return resp, httpResp.StatusCode, statusErr
	}
}

func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (HeartbeatResponse, error) {
	var resp HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/ingest/heartbeat", true, req, &resp)
	return resp, err
}

type snapshotInlineDigests struct {
	isFullMode          bool
	pkgDigest           string
	pkgAttemptedInline  bool
	pkgTruncated        bool
	cpkgDigest          string
	cpkgAttemptedInline bool
	cpkgTruncated       bool
}

func cloneSnapshotRequest(req SnapshotRequest) SnapshotRequest {
	out := req
	if req.Facts.CollectorReports != nil {
		out.Facts.CollectorReports = maps.Clone(req.Facts.CollectorReports)
	}
	if req.InventoryRefs != nil {
		refs := *req.InventoryRefs
		out.InventoryRefs = &refs
	}
	return out
}

func snapshotSentInlineDigests(req SnapshotRequest) snapshotInlineDigests {
	isFull := req.SnapshotMode == models.SnapshotModeFull
	sent := snapshotInlineDigests{
		isFullMode:          isFull,
		pkgTruncated:        req.Facts.CollectorReports["packages"].Truncated,
		cpkgTruncated:       req.Facts.CollectorReports["container_packages"].Truncated,
		pkgAttemptedInline:  isFull && (req.InventoryRefs == nil || req.InventoryRefs.PackagesSHA256 == ""),
		cpkgAttemptedInline: isFull && (req.InventoryRefs == nil || req.InventoryRefs.ContainerPackagesSHA256 == ""),
	}
	if sent.pkgAttemptedInline && !sent.pkgTruncated && len(req.Facts.Packages) > 0 {
		if _, digest, err := models.CanonicalPackagesJSON(req.Facts.Packages); err == nil {
			sent.pkgDigest = digest
		}
	}
	if sent.cpkgAttemptedInline && !sent.cpkgTruncated && len(req.Facts.ContainerPackages) > 0 {
		if _, digest, err := models.CanonicalContainerPackagesJSON(req.Facts.ContainerPackages); err == nil {
			sent.cpkgDigest = digest
		}
	}
	return sent
}

func (c *Client) SubmitSnapshot(ctx context.Context, req SnapshotRequest) (SnapshotResponse, error) {
	now := agentNowFn()
	cand := cloneSnapshotRequest(req)
	usedRef := c.prepareSnapshotInventoryRefs(&cand, now, false)
	path := snapshotPath + "?async=1"
	if usedRef {
		path = snapshotRefsPath + "?async=1"
	}
	resp, sentInline, err := c.sendSnapshotEnvelope(ctx, cand, path)
	if err == nil {
		c.recordAcceptedSnapshot(resp, agentNowFn(), sentInline)
		return resp, nil
	}
	if !usedRef || !(isInventoryRefMissingError(err) || isInventoryRefsUnsupportedError(err)) {
		return resp, err
	}
	if ctx.Err() != nil {
		return resp, ctx.Err()
	}
	if isInventoryRefMissingError(err) {
		c.clearConfirmedInventoryRefs()
	} else {
		c.disableInventoryRefs()
	}
	fallback := cloneSnapshotRequest(req)
	fallback.InventoryRefs = nil
	resp, sentInline, err = c.sendSnapshotEnvelope(ctx, fallback, snapshotPath+"?async=1")
	if err != nil {
		return resp, err
	}
	c.recordAcceptedSnapshot(resp, agentNowFn(), sentInline)
	return resp, nil
}

func (c *Client) sendSnapshotEnvelope(ctx context.Context, req SnapshotRequest, path string) (SnapshotResponse, snapshotInlineDigests, error) {
	var resp SnapshotResponse
	if err := boundSnapshotRequest(&req); err != nil {
		return resp, snapshotInlineDigests{}, err
	}
	sentInline := snapshotSentInlineDigests(req)
	body, uncompressed, err := gzipJSON(path, req)
	if err != nil {
		return resp, sentInline, err
	}
	if uncompressed > maxSnapshotUncompressedBytes {
		return resp, sentInline, fmt.Errorf("snapshot envelope %d bytes exceeds %d byte limit", uncompressed, maxSnapshotUncompressedBytes)
	}
	err = c.sendWithTimeout(ctx, http.MethodPost, path, true, body, "gzip", snapshotSubmitTimeout, &resp)
	return resp, sentInline, err
}

func (c *Client) prepareSnapshotInventoryRefs(req *SnapshotRequest, now time.Time, forceInline bool) bool {
	var pkgDigest, containerDigest string
	if len(req.Facts.Packages) > 0 {
		if _, digest, err := models.CanonicalPackagesJSON(req.Facts.Packages); err == nil {
			pkgDigest = digest
		}
	}
	if len(req.Facts.ContainerPackages) > 0 {
		if _, digest, err := models.CanonicalContainerPackagesJSON(req.Facts.ContainerPackages); err == nil {
			containerDigest = digest
		}
	}

	c.mu.Lock()
	eligible := c.supportsInventoryRefs && !forceInline
	pkgMatch := eligible &&
		c.confirmedPackagesSHA256 != "" &&
		!c.lastInlinePackagesAt.IsZero() &&
		now.Sub(c.lastInlinePackagesAt) < inventoryRefInlineCeiling &&
		pkgDigest != "" && pkgDigest == c.confirmedPackagesSHA256
	containerMatch := eligible &&
		c.confirmedContainerPackagesSHA256 != "" &&
		!c.lastInlineContainerPackagesAt.IsZero() &&
		now.Sub(c.lastInlineContainerPackagesAt) < inventoryRefInlineCeiling &&
		containerDigest != "" && containerDigest == c.confirmedContainerPackagesSHA256
	c.mu.Unlock()

	req.InventoryRefs = nil
	var refs models.SnapshotInventoryRefs
	if pkgMatch {
		refs.PackagesSHA256 = pkgDigest
		req.Facts.Packages = nil
	}
	if containerMatch {
		refs.ContainerPackagesSHA256 = containerDigest
		req.Facts.ContainerPackages = nil
	}
	if refs.IsEmpty() {
		return false
	}
	req.InventoryRefs = &refs
	return true
}

func (c *Client) recordAcceptedSnapshot(resp SnapshotResponse, now time.Time, sentInline snapshotInlineDigests) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if resp.HostID != "" && c.confirmedHostID != "" && resp.HostID != c.confirmedHostID {
		c.clearConfirmedInventoryRefsLocked()
	}
	if resp.HostID != "" {
		c.confirmedHostID = resp.HostID
	}
	if !c.supportsInventoryRefs {
		c.clearConfirmedInventoryRefsLocked()
		return
	}
	if sentInline.pkgAttemptedInline {
		c.lastInlinePackagesAttemptAt = now
	}
	if sentInline.cpkgAttemptedInline {
		c.lastInlineContainerPackagesAttemptAt = now
	}
	if resp.InventoryRefs == nil {
		c.confirmedPackagesSHA256 = ""
		c.lastInlinePackagesAt = time.Time{}
		c.confirmedContainerPackagesSHA256 = ""
		c.lastInlineContainerPackagesAt = time.Time{}
		return
	}
	c.recordInventoryBlockLocked(
		resp.InventoryRefs.PackagesSHA256,
		sentInline.pkgDigest,
		sentInline.pkgAttemptedInline,
		sentInline.pkgTruncated,
		&c.confirmedPackagesSHA256,
		&c.lastInlinePackagesAt,
		now,
	)
	c.recordInventoryBlockLocked(
		resp.InventoryRefs.ContainerPackagesSHA256,
		sentInline.cpkgDigest,
		sentInline.cpkgAttemptedInline,
		sentInline.cpkgTruncated,
		&c.confirmedContainerPackagesSHA256,
		&c.lastInlineContainerPackagesAt,
		now,
	)
}

func (c *Client) recordInventoryBlockLocked(respDigest, sentDigest string, attemptedInline, truncated bool, confirmed *string, lastInline *time.Time, now time.Time) {
	switch {
	case respDigest == "" || !models.IsValidInventoryDigest(respDigest):
		*confirmed = ""
		*lastInline = time.Time{}
	case truncated:
		*confirmed = ""
		*lastInline = time.Time{}
	case sentDigest != "" && respDigest == sentDigest:
		*confirmed = sentDigest
		*lastInline = now
	case attemptedInline:
		*confirmed = ""
		*lastInline = time.Time{}
	default:
		if *confirmed != respDigest || lastInline.IsZero() {
			*confirmed = ""
			*lastInline = time.Time{}
		}
	}
}

func (c *Client) needsInlineRefresh(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.supportsInventoryRefs {
		return false
	}
	if c.confirmedPackagesSHA256 != "" &&
		!c.lastInlinePackagesAt.IsZero() &&
		now.Sub(c.lastInlinePackagesAt) >= inventoryRefInlineCeiling &&
		(c.lastInlinePackagesAttemptAt.IsZero() || now.Sub(c.lastInlinePackagesAttemptAt) >= inventoryRefInlineCeiling) {
		return true
	}
	if c.confirmedContainerPackagesSHA256 != "" &&
		!c.lastInlineContainerPackagesAt.IsZero() &&
		now.Sub(c.lastInlineContainerPackagesAt) >= inventoryRefInlineCeiling &&
		(c.lastInlineContainerPackagesAttemptAt.IsZero() || now.Sub(c.lastInlineContainerPackagesAttemptAt) >= inventoryRefInlineCeiling) {
		return true
	}
	return false
}

func (c *Client) clearConfirmedInventoryRefsLocked() {
	c.confirmedPackagesSHA256 = ""
	c.confirmedContainerPackagesSHA256 = ""
	c.lastInlinePackagesAt = time.Time{}
	c.lastInlineContainerPackagesAt = time.Time{}
	c.lastInlinePackagesAttemptAt = time.Time{}
	c.lastInlineContainerPackagesAttemptAt = time.Time{}
}

func (c *Client) clearConfirmedInventoryRefs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearConfirmedInventoryRefsLocked()
}

func (c *Client) disableInventoryRefs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.supportsInventoryRefs = false
	c.clearConfirmedInventoryRefsLocked()
}

func (c *Client) observeCapabilities(path, header string, authoritative bool) {
	if !isInventoryRefsPath(path) {
		return
	}
	supported := models.HasCapability(header, models.CapabilityInventoryRefsV1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !supported && !authoritative {
		return
	}
	if !supported && c.supportsInventoryRefs {
		c.clearConfirmedInventoryRefsLocked()
	}
	c.supportsInventoryRefs = supported
}

func (c *Client) SubmitLogs(ctx context.Context, req LogsRequest) (LogsResponse, error) {
	var resp LogsResponse
	body, _, err := gzipJSON(logsPath, req)
	if err != nil {
		return resp, err
	}
	err = c.sendWithTimeout(ctx, http.MethodPost, logsPath, true, body, "gzip", eventSubmitTimeout, &resp)
	return resp, err
}

func (c *Client) SubmitRuntimeEvents(ctx context.Context, req RuntimeRequest) (RuntimeResponse, error) {
	var resp RuntimeResponse
	body, _, err := gzipJSON(runtimePath, req)
	if err != nil {
		return resp, err
	}
	err = c.sendWithTimeout(ctx, http.MethodPost, runtimePath, true, body, "gzip", eventSubmitTimeout, &resp)
	return resp, err
}

func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func gzipJSON(path string, payload any) (*bytes.Buffer, int64, error) {
	var compressed bytes.Buffer
	zw := gzipWriters.Get().(*gzip.Writer)
	zw.Reset(&compressed)
	defer func() { zw.Reset(io.Discard); gzipWriters.Put(zw) }()
	cw := &countingWriter{w: zw}
	if err := json.NewEncoder(cw).Encode(payload); err != nil {
		return nil, 0, fmt.Errorf("encode %s: %w", path, err)
	}
	if err := zw.Close(); err != nil {
		return nil, 0, fmt.Errorf("compress %s: %w", path, err)
	}
	return &compressed, cw.n, nil
}

func markReportTruncated(facts *models.SnapshotFacts, name string) {
	if facts.CollectorReports == nil {
		facts.CollectorReports = make(map[string]models.CollectorReport)
	}
	rep, ok := facts.CollectorReports[name]
	if !ok {
		rep = models.CollectorReport{
			Status:          models.CollectorStatusPartial,
			CoverageVersion: models.CurrentCoverageVersion,
		}
	}
	rep.Status = models.CollectorStatusPartial
	if rep.Error == "" {
		rep.Error = "snapshot envelope truncated"
	}
	rep.Authoritative = false
	rep.Truncated = true
	now := agentNowFn().UTC()
	rep.Observation = &models.Observation{
		State:         models.ObservationStateUnknown,
		Reason:        models.ObservationReasonTruncated,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &now,
		Detail:        "snapshot envelope truncated",
	}
	facts.CollectorReports[name] = rep
}

func trimSnapshotToEnvelope(req *SnapshotRequest) bool {
	facts := &req.Facts
	switch {
	case facts.CryptoAssets != nil:
		facts.CryptoAssets = nil
		markReportTruncated(facts, "crypto_assets")
	case len(facts.LoadedLibraries) > 0:
		facts.LoadedLibraries = nil
		markReportTruncated(facts, "loaded_libraries")
	case len(facts.FIM) > 0:
		facts.FIM = facts.FIM[:len(facts.FIM)/2]
		markReportTruncated(facts, "fim")
	case len(facts.StaleLibraries) > 0:
		facts.StaleLibraries = nil
		markReportTruncated(facts, "stale_libraries")
	case len(facts.ContainerPackages) > 0:
		facts.ContainerPackages = facts.ContainerPackages[:len(facts.ContainerPackages)/2]
		markReportTruncated(facts, "container_packages")
	case len(facts.Packages) > 0:
		facts.Packages = facts.Packages[:len(facts.Packages)/2]
		markReportTruncated(facts, "packages")
	case len(facts.TLSCerts) > 0:
		facts.TLSCerts = facts.TLSCerts[:len(facts.TLSCerts)/2]
		markReportTruncated(facts, "tls")
	case len(facts.Processes) > 0:
		facts.Processes = facts.Processes[:len(facts.Processes)/2]
		markReportTruncated(facts, "processes")
	default:
		return false
	}
	return true
}

func boundSnapshotRequest(req *SnapshotRequest) error {
	for range 64 {
		var counter countingWriter
		counter.w = io.Discard
		if err := json.NewEncoder(&counter).Encode(*req); err != nil {
			return fmt.Errorf("encode %s: %w", snapshotPath, err)
		}
		if counter.n <= maxSnapshotUncompressedBytes {
			return nil
		}
		if !trimSnapshotToEnvelope(req) {
			return fmt.Errorf("snapshot envelope %d bytes exceeds %d byte limit", counter.n, maxSnapshotUncompressedBytes)
		}
	}
	return fmt.Errorf("snapshot envelope exceeds %d byte limit after bounding", maxSnapshotUncompressedBytes)
}

func submitWithRetry[T any](ctx context.Context, client *Client, path string, payload any, timeout time.Duration) (T, error) {
	return submitWithRetryAbort[T](ctx, nil, client, path, payload, timeout)
}

func submitWithRetryAbort[T any](ctx context.Context, abort <-chan struct{}, client *Client, path string, payload any, timeout time.Duration) (T, error) {
	var result T
	body, uncompressed, err := gzipJSON(path, payload)
	if err != nil {
		return result, err
	}
	if (path == snapshotPath+"?async=1" || path == snapshotRefsPath+"?async=1") && uncompressed > maxSnapshotUncompressedBytes {
		return result, fmt.Errorf("snapshot envelope %d bytes exceeds %d byte limit", uncompressed, maxSnapshotUncompressedBytes)
	}
	err = withRetryUntil(ctx, abort, func() error {
		var resp T
		if err := client.sendWithTimeout(ctx, http.MethodPost, path, true, bytes.NewReader(body.Bytes()), "gzip", timeout, &resp); err != nil {
			return err
		}
		result = resp
		return nil
	})
	return result, err
}

func (c *Client) do(ctx context.Context, method, path string, auth bool, payload, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode %s: %w", path, err)
		}
		body = bytes.NewReader(raw)
	}
	return c.sendWithTimeout(ctx, method, path, auth, body, "", defaultRequestTimeout, out)
}

func (c *Client) sendWithTimeout(ctx context.Context, method, path string, auth bool, body io.Reader, contentEncoding string, timeout time.Duration, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.ServerURL+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if contentEncoding != "" {
		req.Header.Set("Content-Encoding", contentEncoding)
	}
	if auth {
		if c.Token == "" {
			return fmt.Errorf("%s: agent token required", path)
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.httpClientFor(timeout).Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("read %s response: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		statusErr := &apiStatusError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(raw)),
			Code:       parseAPIErrorCode(raw),
		}
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
			if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				statusErr.RetryAfter = ra
			}
		}
		return statusErr
	}
	c.observeCapabilities(path, resp.Header.Get(models.CapabilityHeader), true)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return nil
}

func loadAgentToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func saveAgentToken(path, token string) error {
	if token == "" {
		return errors.New("empty agent token")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".agent-token-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func pendingPairingPath(stateFile string) string {
	return stateFile + ".pending"
}

func savePendingPairing(path string, pending PendingPairing) error {
	raw, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".pending-pairing-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadPendingPairing(path string) (*PendingPairing, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pending PendingPairing
	if err := json.Unmarshal(raw, &pending); err != nil {
		return nil, err
	}
	return &pending, nil
}
