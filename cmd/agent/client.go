package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const maxResponseBody = 64 << 10

type Client struct {
	HubURL string
	Token  string
	HTTP   *http.Client
}

func NewClient(hubURL, token string, insecureSkipTLS bool) *Client {
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	if insecureSkipTLS {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &Client{
		HubURL: strings.TrimRight(hubURL, "/"),
		Token:  token,
		HTTP:   &http.Client{Timeout: 15 * time.Second, Transport: transport},
	}
}

type apiStatusError struct {
	Method     string
	Path       string
	StatusCode int
	Status     string
	Body       string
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
		return statusErr.StatusCode < 400 || statusErr.StatusCode >= 500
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

type HeartbeatRequest struct {
	AgentVersion  string `json:"agent_version"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type HeartbeatResponse struct {
	OK     bool   `json:"ok"`
	HostID string `json:"host_id"`
	Status string `json:"status"`
}

type SnapshotRequest struct {
	CollectedAt   time.Time            `json:"collected_at"`
	Facts         models.SnapshotFacts `json:"facts"`
	Tags          map[string]string    `json:"tags"`
	SnapshotMode  string               `json:"snapshot_mode,omitempty"`
	InventoryHash string               `json:"inventory_hash,omitempty"`
}

type SnapshotResponse struct {
	SnapshotID    string                `json:"snapshot_id"`
	HostID        string                `json:"host_id"`
	PostureScore  int                   `json:"posture_score"`
	FindingCounts models.SeverityCounts `json:"finding_counts"`
	DriftCount    int                   `json:"drift_count"`
}

func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	var resp EnrollResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/ingest/enroll", false, req, &resp)
	return resp, err
}

func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (HeartbeatResponse, error) {
	var resp HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/ingest/heartbeat", true, req, &resp)
	return resp, err
}

func (c *Client) SubmitSnapshot(ctx context.Context, req SnapshotRequest) (SnapshotResponse, error) {
	var resp SnapshotResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/ingest/snapshot", true, req, &resp)
	return resp, err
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

	req, err := http.NewRequestWithContext(ctx, method, c.HubURL+path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		if c.Token == "" {
			return fmt.Errorf("%s: agent token required", path)
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("read %s response: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &apiStatusError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(raw)),
		}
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
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
