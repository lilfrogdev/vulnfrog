package wazuh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	defaultClientTimeout = 30 * time.Second
	defaultPageSize      = 500
	maxPageSize          = 500
	DefaultMaxAgents     = 50000
	defaultMaxPages      = 200
	defaultMaxTotalBytes = int64(64 << 20)
	maxAuthBodyBytes     = int64(1 << 20)
	maxPageBodyBytes     = int64(8 << 20)
	maxExportBytes       = int64(32 << 20)
	maxClientWarnings    = 100
)

type ClientConfig struct {
	BaseURL       string
	Username      string
	Password      string
	CACertPEM     []byte
	TLSMinVersion uint16
	Timeout       time.Duration
	PageSize      int
	MaxAgents     int
	MaxPages      int
	MaxTotalBytes int64
	AllowLoopback bool
	AllowPrivate  bool
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		TLSMinVersion: tls.VersionTLS12,
		Timeout:       defaultClientTimeout,
		PageSize:      defaultPageSize,
		MaxAgents:     DefaultMaxAgents,
		MaxPages:      defaultMaxPages,
		MaxTotalBytes: defaultMaxTotalBytes,
	}
}

type AgentOS struct {
	Name     string `json:"name,omitempty"`
	Platform string `json:"platform,omitempty"`
	Version  string `json:"version,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Uname    string `json:"uname,omitempty"`
}

type Agent struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	IP         string   `json:"ip"`
	RegisterIP string   `json:"registerIP,omitempty"`
	Status     string   `json:"status"`
	Version    string   `json:"version,omitempty"`
	Groups     []string `json:"group,omitempty"`
	NodeName   string   `json:"node_name,omitempty"`
	OS         AgentOS  `json:"os"`
}

type ListAgentsResult struct {
	Agents    []Agent
	Truncated bool
	Warnings  []string
}

type Client struct {
	baseURL       string
	username      string
	password      string
	pageSize      int
	maxAgents     int
	maxPages      int
	maxTotalBytes int64
	httpClient    *http.Client
}

func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL, err := netutil.ValidateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("wazuh: invalid base URL: %w", err)
	}
	if !strings.HasPrefix(strings.ToLower(baseURL), "https://") {
		return nil, errors.New("wazuh: base URL must use https://")
	}
	policy := netutil.EgressPolicy{
		AllowLoopback:   cfg.AllowLoopback,
		AllowPrivate:    cfg.AllowPrivate,
		FollowRedirects: false,
		ProxyFromEnv:    false,
	}
	if _, err := policy.ValidateURL(baseURL); err != nil {
		return nil, fmt.Errorf("wazuh: base URL rejected by egress policy: %w", err)
	}
	tlsCfg := netutil.ClientTLSConfigWithMinVersion(cfg.TLSMinVersion)
	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
			return nil, errors.New("wazuh: CA certificate PEM is invalid")
		}
		tlsCfg.RootCAs = pool
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	pageSize := cfg.PageSize
	if pageSize <= 0 || pageSize > maxPageSize {
		pageSize = defaultPageSize
	}
	maxAgents := cfg.MaxAgents
	if maxAgents <= 0 || maxAgents > DefaultMaxAgents {
		maxAgents = DefaultMaxAgents
	}
	maxPages := cfg.MaxPages
	if maxPages <= 0 || maxPages > defaultMaxPages {
		maxPages = defaultMaxPages
	}
	maxTotalBytes := cfg.MaxTotalBytes
	if maxTotalBytes <= 0 || maxTotalBytes > defaultMaxTotalBytes {
		maxTotalBytes = defaultMaxTotalBytes
	}
	return &Client{
		baseURL:       baseURL,
		username:      cfg.Username,
		password:      cfg.Password,
		pageSize:      pageSize,
		maxAgents:     maxAgents,
		maxPages:      maxPages,
		maxTotalBytes: maxTotalBytes,
		httpClient:    policy.Client(timeout, tlsCfg),
	}, nil
}

type authEnvelope struct {
	Error int `json:"error"`
	Data  *struct {
		Token string `json:"token"`
	} `json:"data"`
}

type parsedAgentsEnvelope struct {
	agents        []Agent
	truncated     bool
	totalAffected int
	totalFailed   int
}

func agentsPayloadInvalidJSON(online bool) error {
	if online {
		return errors.New("wazuh: agents response is not valid JSON")
	}
	return errors.New("wazuh: export is not valid JSON")
}

func parseAgentsEnvelope(data []byte, online bool, maxAgents int) (parsedAgentsEnvelope, error) {
	var out parsedAgentsEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return out, agentsPayloadInvalidJSON(online)
	}
	errorCode := 0
	dataObj := false
	dataInvalidType := false
	affectedPresent := false
	affectedValid := false
	seenTopKeys := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return out, agentsPayloadInvalidJSON(online)
		}
		key, ok := keyTok.(string)
		if !ok {
			return out, agentsPayloadInvalidJSON(online)
		}
		if _, dup := seenTopKeys[key]; dup {
			return out, agentsPayloadInvalidJSON(online)
		}
		seenTopKeys[key] = struct{}{}
		switch key {
		case "error":
			if err := dec.Decode(&errorCode); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		case "data":
			dataObj = false
			dataInvalidType = false
			tok, err := dec.Token()
			if err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
			if tok == nil {
				continue
			}
			if delim, ok := tok.(json.Delim); ok && delim == '{' {
				dataObj = true
				if err := parseAgentsDataObject(dec, &out, maxAgents, &affectedPresent, &affectedValid); err != nil {
					return out, agentsPayloadInvalidJSON(online)
				}
				continue
			}
			dataInvalidType = true
			if err := skipJSONValueAfterToken(dec, tok); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return out, agentsPayloadInvalidJSON(online)
	}
	if err := ensureSingleJSONValue(dec); err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if errorCode != 0 {
		if online {
			return out, fmt.Errorf("wazuh: agents API error code %d", errorCode)
		}
		return out, fmt.Errorf("wazuh: export reported error code %d", errorCode)
	}
	if !dataObj {
		if online {
			if dataInvalidType {
				return out, errors.New("wazuh: agents response data must be an object")
			}
			return out, errors.New("wazuh: agents response missing data")
		}
		if dataInvalidType {
			return out, errors.New("wazuh: export data must be an object containing affected_items")
		}
		return out, errors.New("wazuh: export missing data.affected_items")
	}
	if !affectedPresent {
		if online {
			return out, errors.New("wazuh: agents response missing data.affected_items")
		}
		return out, errors.New("wazuh: export missing data.affected_items")
	}
	if !affectedValid {
		if online {
			return out, errors.New("wazuh: agents response data.affected_items must be an array")
		}
		return out, errors.New("wazuh: export data.affected_items must be an array")
	}
	return out, nil
}

func parseAgentsDataObject(dec *json.Decoder, out *parsedAgentsEnvelope, maxAgents int, affectedPresent, affectedValid *bool) error {
	seenDataKeys := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("invalid JSON object key")
		}
		if _, dup := seenDataKeys[key]; dup {
			return errors.New("duplicate JSON object key")
		}
		seenDataKeys[key] = struct{}{}
		switch key {
		case "affected_items":
			*affectedPresent = true
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if delim, ok := tok.(json.Delim); ok && delim == '[' {
				*affectedValid = true
				agents, truncated, err := decodeAgentArray(dec, maxAgents)
				if err != nil {
					return err
				}
				out.agents = agents
				out.truncated = truncated
				continue
			}
			*affectedValid = false
			out.agents = nil
			out.truncated = false
			if err := skipJSONValueAfterToken(dec, tok); err != nil {
				return err
			}
		case "total_affected_items":
			if err := dec.Decode(&out.totalAffected); err != nil {
				return err
			}
		case "total_failed_items":
			if err := dec.Decode(&out.totalFailed); err != nil {
				return err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return errors.New("invalid JSON object")
	}
	return nil
}

func decodeAgentArray(dec *json.Decoder, maxAgents int) ([]Agent, bool, error) {
	initialCap := maxAgents
	if initialCap > defaultPageSize {
		initialCap = defaultPageSize
	}
	if initialCap < 0 {
		initialCap = 0
	}
	agents := make([]Agent, 0, initialCap)
	truncated := false
	for dec.More() {
		if len(agents) >= maxAgents {
			truncated = true
			for dec.More() {
				if err := skipJSONValue(dec); err != nil {
					return nil, false, err
				}
			}
			break
		}
		var agent Agent
		if err := dec.Decode(&agent); err != nil {
			return nil, false, err
		}
		agents = appendAgentBounded(agents, maxAgents, agent)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return nil, false, errors.New("invalid JSON array")
	}
	return agents, truncated, nil
}

func appendAgentBounded(agents []Agent, maxAgents int, agent Agent) []Agent {
	if len(agents) == cap(agents) {
		newCap := cap(agents) * 2
		if newCap < 8 {
			newCap = 8
		}
		if maxAgents < newCap {
			newCap = maxAgents
		}
		if newCap <= len(agents) {
			newCap = len(agents) + 1
		}
		grown := make([]Agent, len(agents), newCap)
		copy(grown, agents)
		agents = grown
	}
	return append(agents, agent)
}

func appendAgentsBounded(dst []Agent, maxAgents int, items []Agent) []Agent {
	for _, item := range items {
		if len(dst) >= maxAgents {
			break
		}
		dst = appendAgentBounded(dst, maxAgents, item)
	}
	return dst
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return skipJSONValueAfterToken(dec, tok)
}

func skipJSONValueAfterToken(dec *json.Decoder, tok json.Token) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func ensureSingleJSONValue(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func (c *Client) authenticate(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/security/user/authenticate", nil)
	if err != nil {
		return "", errors.New("wazuh: could not build authentication request")
	}
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.username, c.password)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("wazuh: authentication request failed: %w", netutil.RedactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("wazuh: authentication failed with HTTP status %d", resp.StatusCode)
	}
	body, err := readBounded(resp.Body, maxAuthBodyBytes)
	if err != nil {
		return "", err
	}
	env, err := parseAuthEnvelope(body)
	if err != nil {
		return "", err
	}
	if env.Error != 0 {
		return "", fmt.Errorf("wazuh: authentication API error code %d", env.Error)
	}
	if env.Data == nil || strings.TrimSpace(env.Data.Token) == "" {
		return "", errors.New("wazuh: authentication response missing token")
	}
	token := strings.TrimSpace(env.Data.Token)
	for _, r := range token {
		if r <= 0x20 || r == 0x7f {
			return "", errors.New("wazuh: authentication token contains invalid characters")
		}
	}
	return token, nil
}

func parseAuthEnvelope(body []byte) (authEnvelope, error) {
	var env authEnvelope
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return env, errors.New("wazuh: authentication response is not valid JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return env, errors.New("wazuh: authentication response is not valid JSON")
	}
	seenTop := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return env, errors.New("wazuh: authentication response is not valid JSON")
		}
		key, ok := keyTok.(string)
		if !ok {
			return env, errors.New("wazuh: authentication response is not valid JSON")
		}
		if _, dup := seenTop[key]; dup {
			return env, errors.New("wazuh: authentication response is not valid JSON")
		}
		seenTop[key] = struct{}{}
		switch key {
		case "error":
			if err := dec.Decode(&env.Error); err != nil {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
		case "data":
			dtok, err := dec.Token()
			if err != nil {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
			if dtok == nil {
				continue
			}
			delim, ok := dtok.(json.Delim)
			if !ok || delim != '{' {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
			data := &struct {
				Token string `json:"token"`
			}{}
			seenData := make(map[string]struct{}, 2)
			for dec.More() {
				dkTok, err := dec.Token()
				if err != nil {
					return env, errors.New("wazuh: authentication response is not valid JSON")
				}
				dk, ok := dkTok.(string)
				if !ok {
					return env, errors.New("wazuh: authentication response is not valid JSON")
				}
				if _, dup := seenData[dk]; dup {
					return env, errors.New("wazuh: authentication response is not valid JSON")
				}
				seenData[dk] = struct{}{}
				if dk == "token" {
					if err := dec.Decode(&data.Token); err != nil {
						return env, errors.New("wazuh: authentication response is not valid JSON")
					}
				} else if err := skipJSONValue(dec); err != nil {
					return env, errors.New("wazuh: authentication response is not valid JSON")
				}
			}
			endData, err := dec.Token()
			if err != nil {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
			if ed, ok := endData.(json.Delim); !ok || ed != '}' {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
			env.Data = data
		default:
			if err := skipJSONValue(dec); err != nil {
				return env, errors.New("wazuh: authentication response is not valid JSON")
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return env, errors.New("wazuh: authentication response is not valid JSON")
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return env, errors.New("wazuh: authentication response is not valid JSON")
	}
	if err := ensureSingleJSONValue(dec); err != nil {
		return env, errors.New("wazuh: authentication response is not valid JSON")
	}
	return env, nil
}

func (c *Client) ListAgents(ctx context.Context) (ListAgentsResult, error) {
	var result ListAgentsResult
	if ctx == nil {
		ctx = context.Background()
	}
	token, err := c.authenticate(ctx)
	if err != nil {
		return result, err
	}
	offset := 0
	var totalBytes int64
	seenPages := make(map[string]struct{})
	seenAgentIDs := make(map[string]struct{})
	for pagesFetched := 0; ; pagesFetched++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if pagesFetched >= c.maxPages {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent pagination stopped after %d pages", c.maxPages))
			break
		}
		remainingAgents := c.maxAgents - len(result.Agents)
		if remainingAgents <= 0 {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent list truncated at max agents limit %d", c.maxAgents))
			break
		}
		remainingBytes := c.maxTotalBytes - totalBytes
		if remainingBytes <= 0 {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent response exceeded total byte budget of %d bytes", c.maxTotalBytes))
			break
		}
		pageURL := fmt.Sprintf("%s/agents?offset=%d&limit=%d", c.baseURL, offset, c.pageSize)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return result, errors.New("wazuh: could not build agents request")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return result, fmt.Errorf("wazuh: agents request failed: %w", netutil.RedactURLError(err))
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return result, fmt.Errorf("wazuh: agents request failed with HTTP status %d", resp.StatusCode)
		}
		pageLimit := maxPageBodyBytes
		if remainingBytes < pageLimit {
			pageLimit = remainingBytes
		}
		body, readErr := readBounded(resp.Body, pageLimit)
		_ = resp.Body.Close()
		if readErr != nil {
			if errors.Is(readErr, errResponseTooLarge) && pageLimit == remainingBytes {
				result.Truncated = true
				result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent response exceeded total byte budget of %d bytes", c.maxTotalBytes))
				break
			}
			return result, readErr
		}
		totalBytes += int64(len(body))
		if len(result.Agents) >= c.maxAgents {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent list truncated at max agents limit %d", c.maxAgents))
			break
		}
		remainingAgents = c.maxAgents - len(result.Agents)
		parsed, err := parseAgentsEnvelope(body, true, remainingAgents)
		if err != nil {
			return result, err
		}
		if parsed.totalFailed > 0 {
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh reported %d failed agent items", parsed.totalFailed))
		}
		items := parsed.agents
		total := parsed.totalAffected
		if len(items) > 0 {
			sig := agentPageSignature(items)
			if _, seen := seenPages[sig]; seen {
				result.Truncated = true
				result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh returned a repeated agent page at offset %d", offset))
				break
			}
			seenPages[sig] = struct{}{}
		}
		uniqueItems := make([]Agent, 0, len(items))
		dupFound := false
		for _, ag := range items {
			idKey := strings.TrimSpace(ag.ID)
			if idKey != "" {
				if _, seen := seenAgentIDs[idKey]; seen {
					dupFound = true
					continue
				}
				seenAgentIDs[idKey] = struct{}{}
			}
			uniqueItems = append(uniqueItems, ag)
		}
		if dupFound && len(uniqueItems) == 0 && len(items) > 0 {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh returned a repeated agent page at offset %d", offset))
			break
		}
		if parsed.truncated {
			result.Agents = appendAgentsBounded(result.Agents, c.maxAgents, uniqueItems)
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent list truncated at max agents limit %d", c.maxAgents))
			break
		}
		if len(items) == 0 {
			if offset < total {
				result.Truncated = true
				result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh returned an empty page at offset %d before total_affected_items %d", offset, total))
			}
			break
		}
		result.Agents = appendAgentsBounded(result.Agents, c.maxAgents, uniqueItems)
		if dupFound {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh returned duplicate agent IDs at offset %d", offset))
			break
		}
		offset += len(items)
		if offset >= total {
			break
		}
		if len(result.Agents) >= c.maxAgents {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agent list truncated at max agents limit %d", c.maxAgents))
			break
		}
	}
	return result, nil
}

func agentPageSignature(items []Agent) string {
	var b strings.Builder
	for _, item := range items {
		b.WriteString(item.ID)
		b.WriteByte(0)
	}
	return b.String()
}

func addClientWarning(warnings []string, msg string) []string {
	if len(warnings) >= maxClientWarnings {
		return warnings
	}
	return append(warnings, msg)
}

var errResponseTooLarge = errors.New("response exceeds byte limit")

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, errors.New("wazuh: could not read response body")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("wazuh: %w (%d bytes)", errResponseTooLarge, limit)
	}
	return data, nil
}

func ParseAgentsExportWithMeta(r io.Reader) (ListAgentsResult, error) {
	var result ListAgentsResult
	if r == nil {
		return result, errors.New("wazuh: export reader is required")
	}
	data, err := readBounded(r, maxExportBytes)
	if err != nil {
		return result, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return result, errors.New("wazuh: export is empty")
	}
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(data))
		tok, err := dec.Token()
		if err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '[' {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		agents, truncated, err := decodeAgentArray(dec, DefaultMaxAgents)
		if err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		if err := ensureSingleJSONValue(dec); err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		result.Agents = agents
		if result.Agents == nil {
			result.Agents = []Agent{}
		}
		if truncated {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export truncated at max agents limit %d", DefaultMaxAgents))
		}
	case '{':
		parsed, err := parseAgentsEnvelope(data, false, DefaultMaxAgents)
		if err != nil {
			return result, err
		}
		result.Agents = parsed.agents
		if result.Agents == nil {
			result.Agents = []Agent{}
		}
		if parsed.totalAffected > len(result.Agents) {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("offline export contains %d of %d reported agents; coverage report is partial", len(result.Agents), parsed.totalAffected))
		}
		if parsed.totalFailed > 0 {
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export reported %d failed agent entries", parsed.totalFailed))
		}
		if parsed.truncated {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export truncated at max agents limit %d", DefaultMaxAgents))
		}
	default:
		return result, errors.New("wazuh: export must be a JSON array or a Wazuh data envelope")
	}
	return result, nil
}

func ParseAgentsExport(r io.Reader) ([]Agent, error) {
	res, err := ParseAgentsExportWithMeta(r)
	if err != nil {
		return nil, err
	}
	return res.Agents, nil
}
