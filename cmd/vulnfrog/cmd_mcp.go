package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	maxMCPLineBytes          = 16 << 20
	mcpLegacyProtocolVersion = "2025-03-26"
	mcpModernProtocolVersion = "2026-07-28"
)

type mcpRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpForwardHeaders struct {
	ProtocolVersion string
	Method          string
	Name            string
}

func (a *cliApp) cmdMCP(args []string, g globalFlags) int {
	p := a.newParser("mcp", &g)
	configFlag := p.fs.String("config", "", "path to CLI config file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog mcp [--url URL] [--key KEY] [--workspace ID] [--config FILE]")
	}

	configPath := strings.TrimSpace(*configFlag)
	if configPath == "" {
		path, err := a.effectiveConfigPath()
		if err != nil {
			return a.errf("%v", err)
		}
		configPath = path
	}
	cfg, err := resolveConfigWithTLS(g.URL, g.Key, g.Workspace, g.ClientTLSMinVersion, g.ClientTLSMinVersionSet, configPath)
	if err != nil {
		return a.errf("%v", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}

	httpClient := a.httpClient
	if httpClient == nil {
		transport := &http.Transport{}
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = base.Clone()
		}
		transport.TLSClientConfig = netutil.ClientTLSConfigWithMinVersion(tlsMinVer)
		httpClient = &http.Client{Timeout: 60 * time.Second, Transport: transport}
	}
	client := newHubClientFromConfig(cfg, configPath, httpClient)
	explicitKey := strings.TrimSpace(g.Key) != "" || strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")) != ""

	streamHTTPClient := *httpClient
	streamHTTPClient.Timeout = 0
	rootCtx, cancelAll := context.WithCancel(context.Background())
	bridge := &mcpStdioBridge{
		app:          a,
		client:       client,
		streamClient: client,
		explicitKey:  explicitKey,
		rootCtx:      rootCtx,
		cancelAll:    cancelAll,
		streamHTTP:   &streamHTTPClient,
		streams:      make(map[string]*activeMCPStream),
	}
	bridge.start()
	defer cancelAll()

	reader := bufio.NewReaderSize(a.stdin, 64*1024)
	stdinCh := make(chan stdinReadResult)
	go func() {
		for {
			line, tooLong, err := readLineWithLimit(reader, maxMCPLineBytes)
			item := stdinReadResult{line: line, tooLong: tooLong, err: err}
			select {
			case stdinCh <- item:
			case <-bridge.outBroken:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	exitCode := 0
loop:
	for {
		select {
		case <-bridge.outBroken:
			exitCode = 1
			break loop
		default:
		}
		select {
		case <-bridge.outBroken:
			exitCode = 1
			break loop
		case item := <-stdinCh:
			if item.tooLong {
				bridge.writeStdoutBounded(rootCtx, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid request: message exceeds 16 MiB limit"}}`)
				if item.err != nil {
					if errors.Is(item.err, io.EOF) {
						break loop
					}
					bridge.writeStderr("vulnfrog mcp: read stdin: %v\n", item.err)
					exitCode = 1
					break loop
				}
				continue
			}
			if item.err != nil {
				if errors.Is(item.err, io.EOF) {
					if len(bytes.TrimSpace(item.line)) > 0 {
						bridge.handleLine(item.line)
					}
					break loop
				}
				bridge.writeStderr("vulnfrog mcp: read stdin: %v\n", item.err)
				exitCode = 1
				break loop
			}
			if len(bytes.TrimSpace(item.line)) == 0 {
				continue
			}
			bridge.handleLine(item.line)
		}
	}
	if err := bridge.closeAndWait(); err != nil {
		bridge.writeStderr("vulnfrog mcp: %v\n", err)
		exitCode = 1
	}
	return exitCode
}

type stdinReadResult struct {
	line    []byte
	tooLong bool
	err     error
}

func readLineWithLimit(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			if len(buf)+len(chunk) > maxBytes+1 {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err != nil:
			if tooLong {
				return nil, true, err
			}
			return trimLineEnding(buf), false, err
		default:
			if tooLong {
				return nil, true, nil
			}
			return trimLineEnding(buf), false, nil
		}
	}
}

func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

func (a *cliApp) handleMCPLine(ctx context.Context, client *hubClient, explicitKey bool, sessionID *string, line []byte) {
	protocolVersion := ""
	a.handleMCPLineState(ctx, client, explicitKey, sessionID, &protocolVersion, line)
}

func isModernMCPMethod(method string) bool {
	return method == "server/discover" || strings.HasPrefix(method, "events/")
}

func mcpRequestTargetName(method string, params json.RawMessage) string {
	if len(bytes.TrimSpace(params)) == 0 {
		return ""
	}
	switch method {
	case "tools/call", "prompts/get", "events/poll", "events/stream", "events/subscribe", "events/unsubscribe":
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(params, &p) == nil {
			return p.Name
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(params, &p) == nil {
			return p.URI
		}
	}
	return ""
}

func bodyMetaProtocolVersion(params json.RawMessage) string {
	if len(bytes.TrimSpace(params)) == 0 {
		return ""
	}
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &p) != nil || p.Meta == nil {
		return ""
	}
	var v string
	if json.Unmarshal(p.Meta["io.modelcontextprotocol/protocolVersion"], &v) != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

func encodeMCPHeaderName(name string) string {
	if name == "" {
		return ""
	}
	needs := strings.HasPrefix(name, "=?base64?") || strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ")
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			needs = true
			break
		}
	}
	if !needs {
		return name
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(name)) + "?="
}

func mcpForwardHeadersFor(env mcpRPCEnvelope, protocolVersion *string) mcpForwardHeaders {
	bodyVersion := bodyMetaProtocolVersion(env.Params)
	if env.Method == "initialize" && bodyVersion != mcpModernProtocolVersion && protocolVersion != nil {
		*protocolVersion = ""
	}
	reqVersion := bodyVersion
	if reqVersion == "" {
		if isModernMCPMethod(env.Method) {
			reqVersion = mcpModernProtocolVersion
		} else if protocolVersion != nil && *protocolVersion != "" && env.Method != "initialize" {
			reqVersion = *protocolVersion
		}
	}
	var h mcpForwardHeaders
	if reqVersion == mcpModernProtocolVersion {
		h.ProtocolVersion = mcpModernProtocolVersion
	} else if env.Method == "server/discover" && (bodyVersion != "" || reqVersion == mcpModernProtocolVersion) {
		h.ProtocolVersion = reqVersion
	}
	if reqVersion == mcpModernProtocolVersion || env.Method == "server/discover" || strings.HasPrefix(env.Method, "events/") {
		if env.Method != "" {
			h.Method = env.Method
		}
		if target := mcpRequestTargetName(env.Method, env.Params); target != "" {
			h.Name = encodeMCPHeaderName(target)
		}
	}
	return h
}

func (a *cliApp) handleMCPLineState(ctx context.Context, client *hubClient, explicitKey bool, sessionID *string, protocolVersion *string, line []byte) {
	var env mcpRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		a.writeMCPRaw(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: invalid JSON"}}`)
		return
	}
	hasID := len(bytes.TrimSpace(env.ID)) > 0
	fwd := mcpForwardHeadersFor(env, protocolVersion)

	baseURL, _, _, _ := client.authSnapshot()
	if baseURL == "" || client.activeAuthToken() == "" {
		client.reloadFromConfig(explicitKey)
		baseURL, _, _, _ = client.authSnapshot()
	}
	if baseURL == "" || client.activeAuthToken() == "" {
		a.mcpAuthRequired(hasID, env.ID, baseURL)
		return
	}

	proactiveAttempted, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second)
	if errors.Is(rerr, errTokenPersist) {
		a.mcpTransportError(hasID, env.ID, rerr)
		return
	}
	proactiveRefreshed := proactiveAttempted && rerr == nil

	status, body, contentType, respSession, respProtocol, usedToken, err := client.mcpPostWithHeaders(ctx, *sessionID, line, fwd)
	if respSession != "" {
		*sessionID = respSession
	}
	if err != nil {
		a.mcpTransportError(hasID, env.ID, err)
		return
	}

	if status == http.StatusUnauthorized {
		retried := false
		if !proactiveRefreshed && client.hasRefreshToken() {
			if rerr := client.refreshTokensIfMatching(ctx, usedToken); errors.Is(rerr, errTokenPersist) {
				a.mcpTransportError(hasID, env.ID, rerr)
				return
			} else if rerr == nil {
				retried = true
				status, body, contentType, respSession, respProtocol, usedToken, err = client.mcpPostWithHeaders(ctx, *sessionID, line, fwd)
				if respSession != "" {
					*sessionID = respSession
				}
				if err != nil {
					a.mcpTransportError(hasID, env.ID, err)
					return
				}
			}
		}
		// Reload saved credentials once so `vulnfrog login` recovers an already-running bridge.
		if status == http.StatusUnauthorized && client.reloadFromConfig(explicitKey) {
			if _, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second); errors.Is(rerr, errTokenPersist) {
				a.mcpTransportError(hasID, env.ID, rerr)
				return
			}
			retried = true
			status, body, contentType, respSession, respProtocol, usedToken, err = client.mcpPostWithHeaders(ctx, *sessionID, line, fwd)
			if respSession != "" {
				*sessionID = respSession
			}
			if err != nil {
				a.mcpTransportError(hasID, env.ID, err)
				return
			}
		}
		if !retried || status == http.StatusUnauthorized {
			a.mcpAuthRequired(hasID, env.ID, baseURL)
			return
		}
	}

	if protocolVersion != nil && hasID && status >= 200 && status < 300 && mcpResponseSucceeded(env.ID, contentType, body) {
		if env.Method == "server/discover" || (fwd.ProtocolVersion == mcpModernProtocolVersion && respProtocol == mcpModernProtocolVersion) {
			*protocolVersion = mcpModernProtocolVersion
		}
	}

	a.emitMCPResponse(hasID, env.ID, status, body, contentType)
}

func (c *hubClient) mcpPost(ctx context.Context, sessionID string, payload []byte) (int, []byte, string, string, error) {
	status, body, contentType, respSession, _, _, err := c.mcpPostWithHeaders(ctx, sessionID, payload, mcpForwardHeaders{})
	return status, body, contentType, respSession, err
}

func (c *hubClient) mcpPostWithHeaders(ctx context.Context, sessionID string, payload []byte, headers mcpForwardHeaders) (int, []byte, string, string, string, string, error) {
	req, usedToken, err := c.newMCPPostRequest(ctx, sessionID, payload, headers)
	if err != nil {
		return 0, nil, "", "", "", usedToken, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, "", "", "", usedToken, err
	}
	defer resp.Body.Close()
	respProtocol := resp.Header.Get("MCP-Protocol-Version")

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, resp.Header.Get("Content-Type"), resp.Header.Get("Mcp-Session-Id"), respProtocol, usedToken, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return resp.StatusCode, nil, resp.Header.Get("Content-Type"), resp.Header.Get("Mcp-Session-Id"), respProtocol, usedToken,
			fmt.Errorf("response exceeds %d byte limit", maxResponseBytes)
	}
	return resp.StatusCode, data, resp.Header.Get("Content-Type"), resp.Header.Get("Mcp-Session-Id"), respProtocol, usedToken, nil
}

func (c *hubClient) mcpPostStream(ctx context.Context, streamHTTP *http.Client, sessionID string, payload []byte, headers mcpForwardHeaders) (*http.Response, string, error) {
	if streamHTTP == nil {
		streamHTTP = c.httpClient
	}
	req, usedToken, err := c.newMCPPostRequest(ctx, sessionID, payload, headers)
	if err != nil {
		return nil, usedToken, err
	}
	resp, err := streamHTTP.Do(req)
	return resp, usedToken, err
}

func (c *hubClient) newMCPPostRequest(ctx context.Context, sessionID string, payload []byte, headers mcpForwardHeaders) (*http.Request, string, error) {
	baseURL, workspace, bearer, apiKey := c.authSnapshot()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/mcp", bytes.NewReader(payload))
	if err != nil {
		return nil, "", err
	}
	token := bearer
	if token == "" {
		token = apiKey
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "vulnfrog-cli/"+version.Version)
	if workspace != "" {
		req.Header.Set("X-Workspace-ID", workspace)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if headers.ProtocolVersion != "" {
		req.Header.Set("MCP-Protocol-Version", headers.ProtocolVersion)
	}
	if headers.Method != "" {
		req.Header.Set("Mcp-Method", headers.Method)
	}
	if headers.Name != "" {
		req.Header.Set("Mcp-Name", headers.Name)
	}
	return req, token, nil
}

func (a *cliApp) emitMCPResponse(hasID bool, id json.RawMessage, status int, body []byte, contentType string) {
	switch {
	case status == http.StatusAccepted || status == http.StatusNoContent:
		return
	case status < 200 || status >= 300:
		if !hasID {
			fmt.Fprintf(a.stderr, "vulnfrog mcp: notification rejected: HTTP %d (%s)\n", status, http.StatusText(status))
			return
		}
		if mcpErrorPayload(body) && a.emitMCPJSON(body) {
			return
		}
		message := fmt.Sprintf("HTTP %d: %s", status, mcpHTTPMessage(status, body))
		code := -32000
		if status == http.StatusForbidden {
			code = -32003
		}
		a.writeMCPError(id, code, message)
		return
	}
	if !hasID {
		return
	}

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream") {
		a.emitMCPSSE(body)
		return
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && string(trimmed) != "null" {
		if !a.emitMCPJSON(trimmed) {
			a.writeMCPError(id, -32000, "invalid JSON-RPC response from server")
		}
	}
}

func (a *cliApp) emitMCPSSE(body []byte) {
	for _, payload := range parseStrictSSEPayloads(body) {
		_ = a.emitMCPJSON(payload)
	}
}

func (a *cliApp) emitMCPJSON(data []byte) bool {
	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		fmt.Fprintf(a.stderr, "vulnfrog mcp: drop invalid JSON response: %v\n", err)
		return false
	}
	a.writeMCPRaw(buf.String())
	return true
}

func (a *cliApp) writeMCPError(id json.RawMessage, code int, message string) {
	payload := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id}
	payload.Error.Code = code
	payload.Error.Message = message
	data, err := json.Marshal(payload)
	if err != nil {
		a.writeMCPRaw(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}`)
		return
	}
	a.writeMCPRaw(string(data))
}

func (a *cliApp) writeMCPRaw(payload string) {
	fmt.Fprintln(a.stdout, payload)
}

func (a *cliApp) mcpAuthRequired(hasID bool, id json.RawMessage, serverURL string) {
	if hasID {
		a.writeMCPError(id, -32001, mcpAuthRequiredMessage(serverURL))
		return
	}
	fmt.Fprintf(a.stderr, "vulnfrog mcp: %s\n", mcpAuthRequiredMessage(serverURL))
}

func (a *cliApp) mcpTransportError(hasID bool, id json.RawMessage, err error) {
	if hasID {
		if errors.Is(err, errTokenPersist) {
			fmt.Fprintf(a.stderr, "vulnfrog mcp: %v\n", err)
		}
		a.writeMCPError(id, -32000, err.Error())
		return
	}
	fmt.Fprintf(a.stderr, "vulnfrog mcp: %v\n", err)
}

func mcpAuthRequiredMessage(serverURL string) string {
	server := strings.TrimSpace(serverURL)
	if server == "" {
		server = "<server-url>"
	}
	return "Vulnfrog authentication required. Run 'vulnfrog login " + server + "' in your terminal, then retry."
}

func mcpHTTPMessage(status int, body []byte) string {
	if msg := strings.TrimSpace(apiErrorMessage(status, body)); msg != "" {
		return msg
	}
	return http.StatusText(status)
}

func mcpResponseSucceeded(reqID json.RawMessage, contentType string, body []byte) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream") {
		var dataLines []string
		valid, hasResult := true, false
		flush := func() {
			if len(dataLines) == 0 {
				return
			}
			payload := strings.Join(dataLines, "\n")
			dataLines = dataLines[:0]
			if strings.TrimSpace(payload) == "" {
				return
			}
			ok, result := mcpJSONRPCResultOK(reqID, []byte(payload))
			if !ok {
				valid = false
				return
			}
			if result {
				hasResult = true
			}
		}
		rem := body
		for len(rem) > 0 {
			idx := bytes.IndexByte(rem, '\n')
			if idx < 0 {
				if len(dataLines) > 0 || bytes.HasPrefix(rem, []byte("data:")) {
					return false
				}
				break
			}
			line := string(bytes.TrimSuffix(rem[:idx], []byte("\r")))
			rem = rem[idx+1:]
			if line == "" {
				flush()
				if !valid {
					return false
				}
				continue
			}
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimPrefix(line[len("data:"):], " "))
			}
		}
		if len(dataLines) > 0 {
			return false
		}
		return valid && hasResult
	}
	ok, hasResult := mcpJSONRPCResultOK(reqID, body)
	return ok && hasResult
}

func mcpJSONRPCResultOK(reqID json.RawMessage, data []byte) (bool, bool) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(data), &env); err != nil || env == nil {
		return false, false
	}
	var version string
	if json.Unmarshal(env["jsonrpc"], &version) != nil || version != "2.0" {
		return false, false
	}
	if _, hasErr := env["error"]; hasErr {
		return false, false
	}
	resRaw, exists := env["result"]
	if !exists {
		return true, false
	}
	idRaw, hasID := env["id"]
	if !hasID || !mcpJSONIDEqual(reqID, idRaw) {
		return false, false
	}
	resTrim := bytes.TrimSpace(resRaw)
	if len(resTrim) == 0 || resTrim[0] != '{' {
		return false, false
	}
	return true, true
}

func mcpJSONIDEqual(a, b json.RawMessage) bool {
	ka, okA := canonicalRPCIDKey(a)
	kb, okB := canonicalRPCIDKey(b)
	return okA && okB && ka == kb
}

func mcpErrorPayload(body []byte) bool {
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &env); err != nil {
		return false
	}
	errRaw := bytes.TrimSpace(env.Error)
	return env.JSONRPC == "2.0" && len(errRaw) > 0 && string(errRaw) != "null"
}
