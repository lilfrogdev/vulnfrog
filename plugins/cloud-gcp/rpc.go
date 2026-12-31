package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
		if !hasID {
			return nil, false
		}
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
	if result == nil {
		return s.encodeResponse(req.ID, nil, &rpcError{Code: -32603, Message: "internal error"})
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
	data = bytes.ReplaceAll(data, []byte("\r"), nil)
	data = bytes.ReplaceAll(data, []byte("\n"), nil)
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
	case "mcp/read_resource", "resources/read":
		return s.handleMCPReadResource(params)
	default:
		msg := truncateText(scrubSecrets("method not found: "+method), 120)
		return nil, &rpcError{Code: -32601, Message: msg}
	}
}

func (s *RPCServer) env(key string) string {
	if s.Getenv == nil {
		return os.Getenv(key)
	}
	return s.Getenv(key)
}

func decodeChecksJSON(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list, nil
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		return splitCSVList(str), nil
	}
	return nil, fmt.Errorf("checks must be an array of strings or a comma-separated string")
}

func splitCSVList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func isTruthyOption(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func (s *RPCServer) handleScanRun(params json.RawMessage) (any, *rpcError) {
	var envelope struct {
		Scanner  string            `json:"scanner"`
		HostRoot string            `json:"host_root"`
		TargetID string            `json:"target_id"`
		Options  map[string]string `json:"options"`
		Target   *struct {
			HostRoot string            `json:"host_root"`
			TargetID string            `json:"target_id"`
			Options  map[string]string `json:"options"`
		} `json:"target"`
		DeadlineUnixMS int64           `json:"deadline_unix_ms"`
		AirgapMode     bool            `json:"airgap_mode"`
		Airgap         bool            `json:"airgap"`
		SnapshotFile   string          `json:"snapshot_file"`
		Snapshot       json.RawMessage `json:"snapshot"`
		SnapshotJSON   json.RawMessage `json:"snapshot_json"`
		Live           bool            `json:"live"`
		ProjectID      string          `json:"project_id"`
		Project        string          `json:"project"`
		Location       string          `json:"location"`
		Checks         json.RawMessage `json:"checks"`
	}
	trimmedParams := bytes.TrimSpace(params)
	if len(trimmedParams) > 0 && string(trimmedParams) != "null" {
		if trimmedParams[0] != '{' {
			return nil, &rpcError{Code: -32602, Message: "invalid params: expected JSON object"}
		}
		if err := json.Unmarshal(trimmedParams, &envelope); err != nil {
			return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid params: "+err.Error(), s.env)}
		}
	}
	if scanner := strings.TrimSpace(envelope.Scanner); scanner != "" && scanner != CollectorName {
		return nil, &rpcError{Code: -32602, Message: "unknown scanner: " + truncateText(scrubSecrets(scanner), 64)}
	}
	checks, checkErr := decodeChecksJSON(envelope.Checks)
	if checkErr != nil {
		return nil, &rpcError{Code: -32602, Message: checkErr.Error()}
	}
	req := ScanRequest{
		SnapshotFile: envelope.SnapshotFile,
		Snapshot:     envelope.Snapshot,
		SnapshotJSON: envelope.SnapshotJSON,
		Live:         envelope.Live,
		ProjectID:    envelope.ProjectID,
		Project:      envelope.Project,
		Location:     envelope.Location,
		Checks:       checks,
		AirgapMode:   envelope.AirgapMode,
		Airgap:       envelope.Airgap,
	}
	opts := envelope.Options
	if len(opts) == 0 && envelope.Target != nil {
		opts = envelope.Target.Options
	}
	if len(opts) > 0 {
		if req.SnapshotFile == "" && strings.TrimSpace(opts["snapshot_file"]) != "" {
			req.SnapshotFile = strings.TrimSpace(opts["snapshot_file"])
		}
		if len(bytes.TrimSpace(req.Snapshot)) == 0 && strings.TrimSpace(opts["snapshot"]) != "" {
			val := strings.TrimSpace(opts["snapshot"])
			if strings.HasPrefix(val, "{") || strings.HasPrefix(val, "\"") {
				req.Snapshot = json.RawMessage(val)
			}
		}
		if len(bytes.TrimSpace(req.SnapshotJSON)) == 0 && strings.TrimSpace(opts["snapshot_json"]) != "" {
			val := strings.TrimSpace(opts["snapshot_json"])
			req.SnapshotJSON = json.RawMessage(val)
		}
		if !req.Live && isTruthyOption(opts["live"]) {
			req.Live = true
		}
		if req.ProjectID == "" && strings.TrimSpace(opts["project_id"]) != "" {
			req.ProjectID = strings.TrimSpace(opts["project_id"])
		}
		if req.ProjectID == "" && req.Project == "" && strings.TrimSpace(opts["project"]) != "" {
			req.ProjectID = strings.TrimSpace(opts["project"])
		}
		if req.Location == "" && strings.TrimSpace(opts["location"]) != "" {
			req.Location = strings.TrimSpace(opts["location"])
		}
		if len(req.Checks) == 0 && strings.TrimSpace(opts["checks"]) != "" {
			val := strings.TrimSpace(opts["checks"])
			if strings.HasPrefix(val, "[") {
				var list []string
				if err := json.Unmarshal([]byte(val), &list); err == nil {
					req.Checks = list
				}
			}
			if len(req.Checks) == 0 {
				req.Checks = splitCSVList(val)
			}
		}
		if isTruthyOption(opts["airgap_mode"]) || isTruthyOption(opts["airgap"]) {
			req.AirgapMode = true
			req.Airgap = true
		}
	}
	if req.Airgap {
		req.AirgapMode = true
	}
	ctx := context.Background()
	if envelope.DeadlineUnixMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(envelope.DeadlineUnixMS))
		defer cancel()
	}
	result, err := performScan(ctx, req, s.env, s.Now)
	if err != nil {
		return nil, rpcErrorFrom(err, s.env)
	}
	return result, nil
}

type mcpCallParams struct {
	WorkspaceID  string          `json:"workspace_id"`
	Name         string          `json:"name"`
	Tool         string          `json:"tool"`
	ToolName     string          `json:"tool_name"`
	Arguments    json.RawMessage `json:"arguments"`
	Args         json.RawMessage `json:"args"`
	Input        json.RawMessage `json:"input"`
	AirgapMode   bool            `json:"airgap_mode"`
	Airgap       bool            `json:"airgap"`
	SnapshotFile string          `json:"snapshot_file"`
	Snapshot     json.RawMessage `json:"snapshot"`
	Live         bool            `json:"live"`
	ProjectID    string          `json:"project_id"`
	Location     string          `json:"location"`
	Checks       []string        `json:"checks"`
}

// Fields match the declared MCP input_schema exactly (additionalProperties: false).
type mcpToolArguments struct {
	SnapshotFile string          `json:"snapshot_file,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	Live         bool            `json:"live,omitempty"`
	ProjectID    string          `json:"project_id,omitempty"`
	Location     string          `json:"location,omitempty"`
	Checks       []string        `json:"checks,omitempty"`
}

func (s *RPCServer) handleMCPCall(params json.RawMessage) (any, *rpcError) {
	trimmedParams := bytes.TrimSpace(params)
	if len(trimmedParams) == 0 || string(trimmedParams) == "null" {
		return nil, &rpcError{Code: -32602, Message: "invalid params: missing MCP tool call"}
	}
	var call mcpCallParams
	if err := json.Unmarshal(trimmedParams, &call); err != nil {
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
	if name != "gcp_scan_project" {
		return nil, &rpcError{Code: -32602, Message: "unknown tool: " + truncateText(redactSecrets(name, s.env), 64)}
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
			SnapshotFile: call.SnapshotFile,
			Snapshot:     call.Snapshot,
			Live:         call.Live,
			ProjectID:    call.ProjectID,
			Location:     call.Location,
			Checks:       call.Checks,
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
		trimmedArgs := bytes.TrimSpace(rawArgs)
		if len(trimmedArgs) == 0 || trimmedArgs[0] != '{' {
			return nil, &rpcError{Code: -32602, Message: "invalid tool arguments: expected JSON object"}
		}
		decoder := json.NewDecoder(bytes.NewReader(trimmedArgs))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&args); err != nil {
			return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid tool arguments: "+err.Error(), s.env)}
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, &rpcError{Code: -32602, Message: "invalid tool arguments: trailing data"}
		}
	}
	airgap := call.AirgapMode || call.Airgap || isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE"))
	req := ScanRequest{
		SnapshotFile: args.SnapshotFile,
		Snapshot:     args.Snapshot,
		Live:         args.Live,
		ProjectID:    args.ProjectID,
		Location:     args.Location,
		Checks:       args.Checks,
		AirgapMode:   airgap,
		Airgap:       airgap,
	}
	result, err := performScan(context.Background(), req, s.env, s.Now)
	if err != nil {
		return nil, rpcErrorFrom(err, s.env)
	}
	return result, nil
}

func (s *RPCServer) handleMCPReadResource(params json.RawMessage) (any, *rpcError) {
	var p struct {
		URI          string          `json:"uri"`
		SnapshotFile string          `json:"snapshot_file"`
		Snapshot     json.RawMessage `json:"snapshot"`
		SnapshotJSON json.RawMessage `json:"snapshot_json"`
		Live         bool            `json:"live"`
		ProjectID    string          `json:"project_id"`
		Location     string          `json:"location"`
		Checks       json.RawMessage `json:"checks"`
		AirgapMode   bool            `json:"airgap_mode"`
		Airgap       bool            `json:"airgap"`
	}
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, &rpcError{Code: -32602, Message: "invalid params: uri is required"}
	}
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return nil, &rpcError{Code: -32602, Message: redactSecrets("invalid params: "+err.Error(), s.env)}
	}
	if p.URI != PostureResourceURI {
		return nil, &rpcError{Code: -32602, Message: "invalid resource URI: expected " + PostureResourceURI}
	}
	checks, checkErr := decodeChecksJSON(p.Checks)
	if checkErr != nil {
		return nil, &rpcError{Code: -32602, Message: checkErr.Error()}
	}
	summary := map[string]any{
		"uri":             PostureResourceURI,
		"name":            "GCP CSPM Posture",
		"mime_type":       MCPResourceMimeType,
		"status":          "unavailable",
		"authoritative":   false,
		"complete":        false,
		"truncated":       false,
		"finding_count":   0,
		"by_severity":     map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		"unknown_domains": append([]string(nil), domainOrder...),
	}
	inlineRaw, inlineErr := selectInlineSnapshot(ScanRequest{Snapshot: p.Snapshot, SnapshotJSON: p.SnapshotJSON})
	if inlineErr != nil {
		return nil, rpcErrorFrom(inlineErr, s.env)
	}
	hasInput := strings.TrimSpace(p.SnapshotFile) != "" || len(inlineRaw) > 0 || p.Live
	if hasInput {
		airgap := p.AirgapMode || p.Airgap || isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE"))
		res, err := performScan(context.Background(), ScanRequest{
			SnapshotFile: p.SnapshotFile,
			Snapshot:     p.Snapshot,
			SnapshotJSON: p.SnapshotJSON,
			Live:         p.Live,
			ProjectID:    p.ProjectID,
			Location:     p.Location,
			Checks:       checks,
			AirgapMode:   airgap,
			Airgap:       airgap,
		}, s.env, s.Now)
		if err != nil {
			return nil, rpcErrorFrom(err, s.env)
		}
		ruleCounts := map[string]int{}
		for _, f := range res.Findings {
			ruleCounts[f.RuleID]++
		}
		summary["project_id"] = res.Summary.ProjectID
		summary["status"] = res.CollectorReport.Status
		summary["authoritative"] = res.CollectorReport.Authoritative
		summary["complete"] = res.Summary.Complete
		summary["truncated"] = res.CollectorReport.Truncated
		summary["finding_count"] = len(res.Findings)
		summary["by_severity"] = res.Summary.BySeverity
		summary["by_check"] = res.Summary.ByCheck
		summary["unknown_domains"] = res.Summary.UnknownDomains
		summary["rule_counts"] = ruleCounts
		summary["observation"] = res.CollectorReport.Observation
	} else {
		summary["note"] = "Provide snapshot or snapshot_file to evaluate GCP posture."
	}
	textJSON, err := json.Marshal(summary)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "internal error"}
	}
	return map[string]any{
		"uri":       PostureResourceURI,
		"name":      "GCP CSPM Posture",
		"mime_type": MCPResourceMimeType,
		"contents": []map[string]any{
			{
				"uri":      PostureResourceURI,
				"mimeType": MCPResourceMimeType,
				"text":     string(textJSON),
			},
		},
	}, nil
}

func rpcErrorFrom(err error, getenv func(string) string) *rpcError {
	code := -32000
	var invalid invalidParamsError
	if errors.As(err, &invalid) {
		code = -32602
	}
	if errors.Is(err, ErrAirgapBlocked) {
		return &rpcError{Code: -32000, Message: truncateText(scrubSecrets(err.Error()), 512)}
	}
	return &rpcError{Code: code, Message: redactSecrets(err.Error(), getenv)}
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
	if nowFn == nil {
		nowFn = time.Now
	}
	if _, err := parseChecks(req.Checks); err != nil {
		return nil, invalidParamsf("%s", err.Error())
	}
	location := strings.TrimSpace(req.Location)
	if location != "" && location != "-" && !validLocation(location) {
		return nil, invalidParamsf("invalid location")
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
	airgap := req.AirgapMode || req.Airgap
	if !airgap {
		airgap = isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE"))
	}
	var snapshot *ProjectSnapshot
	if req.Live {
		if airgap {
			return nil, fmt.Errorf("%w: live GCP scan refused before any credential or endpoint use", ErrAirgapBlocked)
		}
		projectID := strings.TrimSpace(req.ProjectID)
		if projectID == "" {
			projectID = strings.TrimSpace(req.Project)
		}
		if projectID != "" && !validProjectID(projectID) {
			return nil, invalidParamsf("invalid project_id")
		}
		client, err := NewGCPClient(ClientOptions{
			ProjectID: projectID,
			Location:  location,
			Airgap:    false,
			Now:       nowFn,
			Getenv:    getenv,
		})
		if err != nil {
			return nil, invalidParamsf("%s", clientSafeMsg(err))
		}
		liveSnap, err := CollectLiveSnapshotForChecks(ctx, client, req.Checks)
		if err != nil {
			if errors.Is(err, ErrAirgapBlocked) {
				return nil, err
			}
			msg := client.sanitize(err.Error())
			if strings.Contains(msg, "project_id is required") || strings.Contains(msg, "invalid GCP project_id") {
				return nil, invalidParamsf("%s", msg)
			}
			return nil, fmt.Errorf("%s", msg)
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
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Checks: req.Checks, Now: nowFn().UTC()})
	if err != nil {
		return nil, invalidParamsf("%s", err.Error())
	}
	return result, nil
}

func clientSafeMsg(err error) string {
	if err == nil {
		return ""
	}
	return scrubSecrets(err.Error())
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

func loadSnapshotFile(path string) (*ProjectSnapshot, error) {
	data, err := readRegularFileNoFollow(path, MaxSnapshotFileSize, "snapshot_file", false)
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	return decodeSnapshotBytes(data)
}

func decodeInlineSnapshot(raw []byte) (*ProjectSnapshot, error) {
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

func decodeSnapshotBytes(data []byte) (*ProjectSnapshot, error) {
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
	var snapshot ProjectSnapshot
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
	var extra []string
	if getenv != nil && !isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE")) {
		if tok := strings.TrimSpace(getenv("GCP_ACCESS_TOKEN")); tok != "" {
			extra = append(extra, tok)
		}
		if raw := strings.TrimSpace(getenv("GCP_SERVICE_ACCOUNT_JSON")); raw != "" {
			extra = append(extra, raw)
			var parsed struct {
				PrivateKey string `json:"private_key"`
			}
			if json.Unmarshal([]byte(raw), &parsed) == nil && parsed.PrivateKey != "" {
				extra = append(extra, parsed.PrivateKey)
			}
		}
	}
	return truncateText(scrubSecrets(message, extra...), 512)
}
