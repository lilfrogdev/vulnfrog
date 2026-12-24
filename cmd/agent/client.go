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
	defaultRequestTimeout = 15 * time.Second
	eventSubmitTimeout    = 30 * time.Second
	snapshotSubmitTimeout = 180 * time.Second
)

type Client struct {
	ServerURL string
	Token     string
	HTTP      *http.Client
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
	RetryAfter time.Duration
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
	CollectedAt   time.Time            `json:"collected_at"`
	Facts         models.SnapshotFacts `json:"facts"`
	Tags          map[string]string    `json:"tags"`
	SnapshotMode  string               `json:"snapshot_mode,omitempty"`
	InventoryHash string               `json:"inventory_hash,omitempty"`
}

type SnapshotResponse struct {
	SnapshotID     string                `json:"snapshot_id"`
	HostID         string                `json:"host_id"`
	PostureScore   int                   `json:"posture_score"`
	FindingCounts  models.SeverityCounts `json:"finding_counts"`
	DriftCount     int                   `json:"drift_count"`
	Status         string                `json:"status,omitempty"`
	AnalysisStatus string                `json:"analysis_status,omitempty"`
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

func (c *Client) SubmitSnapshot(ctx context.Context, req SnapshotRequest) (SnapshotResponse, error) {
	var resp SnapshotResponse
	if err := boundSnapshotRequest(&req); err != nil {
		return resp, err
	}
	body, uncompressed, err := gzipJSON(snapshotPath, req)
	if err != nil {
		return resp, err
	}
	if uncompressed > maxSnapshotUncompressedBytes {
		return resp, fmt.Errorf("snapshot envelope %d bytes exceeds %d byte limit", uncompressed, maxSnapshotUncompressedBytes)
	}
	err = c.sendWithTimeout(ctx, http.MethodPost, snapshotPath+"?async=1", true, body, "gzip", snapshotSubmitTimeout, &resp)
	return resp, err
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
	if rep.Status == "" || rep.Status == models.CollectorStatusComplete {
		rep.Status = models.CollectorStatusPartial
	}
	if rep.Error == "" {
		rep.Error = "snapshot envelope truncated"
	}
	rep.Authoritative = false
	rep.Truncated = true
	facts.CollectorReports[name] = rep
}

func trimSnapshotToEnvelope(req *SnapshotRequest) bool {
	facts := &req.Facts
	switch {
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
	if path == snapshotPath+"?async=1" && uncompressed > maxSnapshotUncompressedBytes {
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
		}
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
			if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				statusErr.RetryAfter = ra
			}
		}
		return statusErr
	}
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
