package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxRPCLineBytes = 40 << 20

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type RPCServer struct {
	In     io.Reader
	Out    io.Writer
	Getenv func(string) string
	Now    func() time.Time
}

func NewRPCServer(in io.Reader, out io.Writer) *RPCServer {
	return &RPCServer{In: in, Out: out, Getenv: os.Getenv, Now: time.Now}
}

func (s *RPCServer) Serve() error {
	if s.In == nil || s.Out == nil {
		return fmt.Errorf("RPC input and output are required")
	}
	reader := bufio.NewReaderSize(s.In, 64*1024)
	for {
		line, readErr := readLineBounded(reader, maxRPCLineBytes)
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			resp, ok := s.HandleLine(trimmed)
			if ok {
				if _, err := s.Out.Write(append(resp, '\n')); err != nil {
					return err
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func readLineBounded(reader *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > max {
			return nil, fmt.Errorf("JSON-RPC line exceeds %d bytes", max)
		}
		line = append(line, fragment...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return line, err
		}
		return line, nil
	}
}

func (s *RPCServer) HandleLine(line []byte) ([]byte, bool) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return s.encodeResponse(nil, nil, &rpcError{Code: -32700, Message: "parse error"})
	}
	hasID := len(req.ID) > 0
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return s.encodeResponse(req.ID, nil, &rpcError{Code: -32600, Message: "invalid request"})
	}
	result, rpcErr := s.dispatch(req.Method, req.Params)
	if rpcErr != nil {
		if !hasID {
			return nil, false
		}
		return s.encodeResponse(req.ID, nil, rpcErr)
	}
	if !hasID {
		return nil, false
	}
	return s.encodeResponse(req.ID, result, nil)
}

func (s *RPCServer) encodeResponse(id json.RawMessage, result any, rpcErr *rpcError) ([]byte, bool) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: id}
	if rpcErr != nil {
		resp.Error = rpcErr
	} else {
		resp.Result = result
	}
	data, err := json.Marshal(resp)
	if err != nil {
		data, _ = json.Marshal(rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32603, Message: "internal error"},
		})
	}
	return data, true
}

func (s *RPCServer) dispatch(method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "plugin/describe":
		return DescriptorForPlugin(), nil
	case "scan/run":
		return s.handleScanRun(params)
	case "mcp/call":
		return s.handleMCPCall(params)
	case "mcp/read_resource":
		return s.handleMCPReadResource(params)
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found: " + method}
	}
}

func (s *RPCServer) env(key string) string {
	if s.Getenv == nil {
		return os.Getenv(key)
	}
	return s.Getenv(key)
}

func (s *RPCServer) handleScanRun(params json.RawMessage) (any, *rpcError) {
	var envelope struct {
		ScanRequest
		Scanner  string            `json:"scanner,omitempty"`
		HostRoot string            `json:"host_root,omitempty"`
		TargetID string            `json:"target_id,omitempty"`
		Options  map[string]string `json:"options,omitempty"`
		Target   *struct {
			HostRoot string            `json:"host_root,omitempty"`
			TargetID string            `json:"target_id,omitempty"`
			Options  map[string]string `json:"options,omitempty"`
		} `json:"target,omitempty"`
		DeadlineUnixMS int64 `json:"deadline_unix_ms,omitempty"`
	}
	if len(bytes.TrimSpace(params)) > 0 && string(bytes.TrimSpace(params)) != "null" {
		if err := json.Unmarshal(params, &envelope); err != nil {
			return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid params: "+err.Error(), s.env)}
		}
	}
	if scanner := strings.TrimSpace(envelope.Scanner); scanner != "" && scanner != CollectorName {
		return nil, &rpcError{Code: -32602, Message: redactSecrets("unknown scanner: "+scanner, s.env)}
	}
	req := envelope.ScanRequest
	opts := envelope.Options
	if len(opts) == 0 && envelope.Target != nil {
		opts = envelope.Target.Options
	}
	if len(opts) > 0 {
		if req.SnapshotFile == "" && opts["snapshot_file"] != "" {
			req.SnapshotFile = opts["snapshot_file"]
		}
		if len(req.SnapshotJSON) == 0 && opts["snapshot_json"] != "" {
			req.SnapshotJSON = json.RawMessage(opts["snapshot_json"])
		}
		if !req.Live && strings.EqualFold(strings.TrimSpace(opts["live"]), "true") {
			req.Live = true
		}
		if req.SubscriptionID == "" && opts["subscription_id"] != "" {
			req.SubscriptionID = opts["subscription_id"]
		}
		if len(req.Checks) == 0 && strings.TrimSpace(opts["checks"]) != "" {
			for _, part := range strings.Split(opts["checks"], ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					req.Checks = append(req.Checks, trimmed)
				}
			}
		}
		if isAirgapOption(opts["airgap"]) || isAirgapOption(opts["airgap_mode"]) {
			req.Airgap = true
			req.AirgapMode = true
		}
	}
	if isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE")) {
		req.AirgapMode = true
		req.Airgap = true
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if envelope.DeadlineUnixMS > 0 {
		ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(envelope.DeadlineUnixMS))
		defer cancel()
	}
	result, err := performScan(ctx, req, s.env, s.Now)
	if err != nil {
		return nil, rpcErrorFrom(err, s.env)
	}
	return result, nil
}

func isAirgapOption(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

type mcpCallParams struct {
	Name           string          `json:"name"`
	Tool           string          `json:"tool"`
	ToolName       string          `json:"tool_name"`
	Arguments      json.RawMessage `json:"arguments"`
	Args           json.RawMessage `json:"args"`
	Input          json.RawMessage `json:"input"`
	AirgapMode     bool            `json:"airgap_mode"`
	Airgap         bool            `json:"airgap"`
	SnapshotFile   string          `json:"snapshot_file"`
	Snapshot       json.RawMessage `json:"snapshot"`
	Live           bool            `json:"live"`
	SubscriptionID string          `json:"subscription_id"`
	Checks         []string        `json:"checks"`
}

type mcpToolArguments struct {
	SnapshotFile   string          `json:"snapshot_file,omitempty"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Live           bool            `json:"live,omitempty"`
	SubscriptionID string          `json:"subscription_id,omitempty"`
	Checks         []string        `json:"checks,omitempty"`
}

func (s *RPCServer) handleMCPCall(params json.RawMessage) (any, *rpcError) {
	var call mcpCallParams
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, &rpcError{Code: -32602, Message: "invalid params: missing MCP tool call"}
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid params: "+err.Error(), s.env)}
	}
	name := strings.TrimSpace(call.Name)
	if name == "" {
		name = strings.TrimSpace(call.Tool)
	}
	if name == "" {
		name = strings.TrimSpace(call.ToolName)
	}
	if name == "" {
		return nil, &rpcError{Code: -32602, Message: "invalid params: missing tool name"}
	}
	if name != ToolName {
		return nil, &rpcError{Code: -32602, Message: "unknown tool: " + name}
	}
	var args mcpToolArguments
	rawArgs := bytes.TrimSpace(call.Arguments)
	if len(rawArgs) == 0 || string(rawArgs) == "null" {
		rawArgs = bytes.TrimSpace(call.Args)
	}
	if len(rawArgs) == 0 || string(rawArgs) == "null" {
		rawArgs = bytes.TrimSpace(call.Input)
	}
	if len(rawArgs) == 0 || string(rawArgs) == "null" {
		args = mcpToolArguments{
			SnapshotFile:   call.SnapshotFile,
			Snapshot:       call.Snapshot,
			Live:           call.Live,
			SubscriptionID: call.SubscriptionID,
			Checks:         call.Checks,
		}
		rawArgs = nil
	}
	if len(rawArgs) > 0 {
		if rawArgs[0] == '"' {
			var encoded string
			if err := json.Unmarshal(rawArgs, &encoded); err != nil {
				return nil, &rpcError{Code: -32602, Message: "invalid tool arguments"}
			}
			rawArgs = []byte(encoded)
		}
		decoder := json.NewDecoder(bytes.NewReader(rawArgs))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&args); err != nil {
			return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid tool arguments: "+err.Error(), s.env)}
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, &rpcError{Code: -32602, Message: "invalid tool arguments: trailing data"}
		}
	}
	airgap := call.AirgapMode || call.Airgap
	if isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE")) {
		airgap = true
	}
	req := ScanRequest{
		SnapshotFile:   args.SnapshotFile,
		Snapshot:       args.Snapshot,
		Live:           args.Live,
		SubscriptionID: args.SubscriptionID,
		Checks:         args.Checks,
		AirgapMode:     airgap,
		Airgap:         airgap,
	}
	result, err := performScan(context.Background(), req, s.env, s.Now)
	if err != nil {
		return nil, rpcErrorFrom(err, s.env)
	}
	return result, nil
}

type mcpReadResourceParams struct {
	URI          string          `json:"uri"`
	ResourceURI  string          `json:"resource_uri"`
	SnapshotFile string          `json:"snapshot_file"`
	Snapshot     json.RawMessage `json:"snapshot"`
	Checks       []string        `json:"checks"`
	AirgapMode   bool            `json:"airgap_mode"`
	Airgap       bool            `json:"airgap"`
}

type postureSummary struct {
	URI              string           `json:"uri"`
	Name             string           `json:"name"`
	Plugin           string           `json:"plugin"`
	Version          string           `json:"version"`
	Scanner          string           `json:"scanner"`
	Status           string           `json:"status"`
	Authoritative    bool             `json:"authoritative"`
	FindingCount     int              `json:"finding_count"`
	BySeverity       map[string]int   `json:"by_severity,omitempty"`
	Domains          []string         `json:"domains"`
	Checks           []string         `json:"checks"`
	Rules            []string         `json:"rules"`
	SnapshotProvided bool             `json:"snapshot_provided"`
	CollectorReport  *CollectorReport `json:"collector_report,omitempty"`
	Findings         []Finding        `json:"findings,omitempty"`
	Summary          *Summary         `json:"summary,omitempty"`
}

func (s *RPCServer) handleMCPReadResource(params json.RawMessage) (any, *rpcError) {
	if len(bytes.TrimSpace(params)) == 0 || string(bytes.TrimSpace(params)) == "null" {
		return nil, &rpcError{Code: -32602, Message: "invalid params: missing resource URI"}
	}
	var req mcpReadResourceParams
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid params: "+err.Error(), s.env)}
	}
	uri := req.URI
	if uri == "" {
		uri = req.ResourceURI
	}
	if uri != ResourceURI {
		return nil, &rpcError{Code: -32602, Message: "invalid resource URI"}
	}
	summary := postureSummary{
		URI:              ResourceURI,
		Name:             ResourceName,
		Plugin:           PluginName,
		Version:          PluginVersion,
		Scanner:          CollectorName,
		Status:           "unavailable",
		Domains:          append([]string(nil), domainOrder...),
		Checks:           append([]string(nil), pluginCapabilities...),
		Rules:            sortedRuleIDs(),
		SnapshotProvided: false,
	}
	if strings.TrimSpace(req.SnapshotFile) != "" || len(bytes.TrimSpace(req.Snapshot)) > 0 && string(bytes.TrimSpace(req.Snapshot)) != "null" {
		airgap := req.AirgapMode || req.Airgap || isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE"))
		scanReq := ScanRequest{
			SnapshotFile: req.SnapshotFile,
			Snapshot:     req.Snapshot,
			Checks:       req.Checks,
			AirgapMode:   airgap,
			Airgap:       airgap,
		}
		result, err := performScan(context.Background(), scanReq, s.env, s.Now)
		if err != nil {
			return nil, rpcErrorFrom(err, s.env)
		}
		summary.Status = result.CollectorReport.Status
		summary.Authoritative = result.CollectorReport.Authoritative
		summary.FindingCount = len(result.Findings)
		summary.BySeverity = result.Summary.BySeverity
		summary.SnapshotProvided = true
		report := result.CollectorReport
		summary.CollectorReport = &report
		summary.Findings = result.Findings
		resultSummary := result.Summary
		summary.Summary = &resultSummary
	}
	text, err := json.Marshal(summary)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "failed to encode posture summary"}
	}
	return map[string]any{
		"uri":       ResourceURI,
		"name":      ResourceName,
		"mime_type": ResourceMimeType,
		"contents": []map[string]any{{
			"uri":      ResourceURI,
			"mimeType": ResourceMimeType,
			"text":     string(text),
		}},
	}, nil
}

func sortedRuleIDs() []string {
	out := make([]string, 0, len(ruleTable))
	for id := range ruleTable {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func rpcErrorFrom(err error, getenv func(string) string) *rpcError {
	code := -32000
	var invalid invalidParamsError
	if errors.As(err, &invalid) {
		code = -32602
	}
	message := formatErrorForOutput(err, getenv)
	if errors.Is(err, ErrAirgapBlocked) {
		code = -32000
	}
	return &rpcError{Code: code, Message: message}
}

func formatErrorForOutput(err error, getenv func(string) string) string {
	if errors.Is(err, ErrAirgapBlocked) {
		return scrubSecretsText(err.Error())
	}
	return redactSecrets(err.Error(), getenv)
}

type invalidParamsError struct {
	message string
}

func (e invalidParamsError) Error() string {
	return e.message
}

func invalidParamsf(format string, args ...any) error {
	return invalidParamsError{message: fmt.Sprintf(format, args...)}
}

func performScan(ctx context.Context, req ScanRequest, getenv func(string) string, nowFn func() time.Time) (*ScanResult, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if _, err := parseChecks(req.Checks); err != nil {
		return nil, invalidParamsf("%s", err.Error())
	}
	snapshotFile := strings.TrimSpace(req.SnapshotFile)
	inlineRaw, err := selectInlineSnapshot(req)
	if err != nil {
		return nil, err
	}
	hasInline := len(inlineRaw) > 0
	sources := 0
	if snapshotFile != "" {
		sources++
	}
	if hasInline {
		sources++
	}
	if req.Live {
		sources++
	}
	if sources == 0 {
		return nil, invalidParamsf("one of snapshot_file, snapshot/snapshot_json, or live=true is required")
	}
	if sources > 1 {
		return nil, invalidParamsf("provide exactly one of snapshot_file, snapshot/snapshot_json, or live=true")
	}
	airgap := req.AirgapMode || req.Airgap || isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE"))
	var snapshot *SubscriptionSnapshot
	if req.Live {
		if airgap {
			return nil, fmt.Errorf("%w: live Azure scan refused before any credential or endpoint use", ErrAirgapBlocked)
		}
		subscriptionID := strings.TrimSpace(req.SubscriptionID)
		if subscriptionID == "" {
			subscriptionID = strings.TrimSpace(getenv("AZURE_SUBSCRIPTION_ID"))
		}
		if subscriptionID == "" {
			return nil, fmt.Errorf("live mode requires AZURE_SUBSCRIPTION_ID or subscription_id")
		}
		client, err := NewAzureClient(ClientOptions{
			TenantID:       strings.TrimSpace(getenv("AZURE_TENANT_ID")),
			ClientID:       strings.TrimSpace(getenv("AZURE_CLIENT_ID")),
			ClientSecret:   getenv("AZURE_CLIENT_SECRET"),
			AccessToken:    strings.TrimSpace(getenv("AZURE_ACCESS_TOKEN")),
			SubscriptionID: subscriptionID,
			Airgap:         false,
			Now:            nowFn,
		})
		if err != nil {
			return nil, err
		}
		liveSnap, err := CollectLiveSnapshot(ctx, client)
		if err != nil {
			return nil, err
		}
		snapshot = liveSnap
	} else if snapshotFile != "" {
		loaded, err := loadSnapshotFile(snapshotFile)
		if err != nil {
			return nil, err
		}
		snapshot = loaded
	} else {
		loaded, err := decodeInlineSnapshot(inlineRaw)
		if err != nil {
			return nil, err
		}
		snapshot = loaded
	}
	opts := EvaluateOptions{Checks: req.Checks}
	if nowFn != nil {
		opts.Now = nowFn()
	}
	result, err := EvaluateSnapshot(snapshot, opts)
	if err != nil {
		return nil, invalidParamsf("%s", err.Error())
	}
	return result, nil
}

func selectInlineSnapshot(req ScanRequest) ([]byte, error) {
	rawA := bytes.TrimSpace(req.Snapshot)
	rawB := bytes.TrimSpace(req.SnapshotJSON)
	hasA := len(rawA) > 0 && string(rawA) != "null"
	hasB := len(rawB) > 0 && string(rawB) != "null"
	if hasA && hasB {
		return nil, invalidParamsf("provide only one of snapshot and snapshot_json")
	}
	if hasA {
		return rawA, nil
	}
	if hasB {
		return rawB, nil
	}
	return nil, nil
}

func loadSnapshotFile(path string) (*SubscriptionSnapshot, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, invalidParamsf("read snapshot_file: path is empty")
	}
	clean := filepath.Clean(trimmed)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	defer root.Close()
	base := filepath.Base(clean)
	info, err := root.Lstat(base)
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, invalidParamsf("snapshot_file must be a regular file")
	}
	if info.Size() > MaxSnapshotFileSize {
		return nil, invalidParamsf("snapshot_file exceeds %d bytes", MaxSnapshotFileSize)
	}
	file, err := root.Open(base)
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, invalidParamsf("stat snapshot_file: %v", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() > MaxSnapshotFileSize {
		return nil, invalidParamsf("snapshot_file must be a regular file no larger than %d bytes", MaxSnapshotFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxSnapshotFileSize+1))
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	if len(data) > MaxSnapshotFileSize {
		return nil, invalidParamsf("snapshot_file exceeds %d bytes", MaxSnapshotFileSize)
	}
	return decodeSnapshotBytes(data)
}

func decodeInlineSnapshot(raw []byte) (*SubscriptionSnapshot, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, invalidParamsf("inline snapshot is empty")
	}
	if len(trimmed) > MaxSnapshotFileSize {
		return nil, invalidParamsf("inline snapshot exceeds %d bytes", MaxSnapshotFileSize)
	}
	if trimmed[0] == '"' {
		var encoded string
		if err := json.Unmarshal(trimmed, &encoded); err != nil {
			return nil, invalidParamsf("decode inline snapshot string: %v", err)
		}
		return decodeSnapshotBytes([]byte(encoded))
	}
	return decodeSnapshotBytes(trimmed)
}

func decodeSnapshotBytes(data []byte) (*SubscriptionSnapshot, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, invalidParamsf("snapshot JSON is empty")
	}
	if len(trimmed) > MaxSnapshotFileSize {
		return nil, invalidParamsf("snapshot JSON exceeds %d bytes", MaxSnapshotFileSize)
	}
	if trimmed[0] != '{' {
		return nil, invalidParamsf("snapshot JSON must be an object")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	var snapshot SubscriptionSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return nil, invalidParamsf("parse snapshot JSON: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, invalidParamsf("parse snapshot JSON: trailing data")
	}
	return &snapshot, nil
}

func redactSecrets(message string, getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, key := range []string{"AZURE_CLIENT_SECRET", "AZURE_ACCESS_TOKEN"} {
		value := getenv(key)
		if value != "" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
	}
	message = scrubSecretsText(message)
	return truncateText(message, maxTextBytes)
}

func redactedEndpoint(value string) string {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Host == "" {
		return "[invalid endpoint]"
	}
	return u.Scheme + "://" + u.Host
}
