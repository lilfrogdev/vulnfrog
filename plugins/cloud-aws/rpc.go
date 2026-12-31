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
		if req.Region == "" && opts["region"] != "" {
			req.Region = opts["region"]
		}
		if req.EndpointURL == "" && opts["endpoint_url"] != "" {
			req.EndpointURL = opts["endpoint_url"]
		}
		if len(req.Checks) == 0 && strings.TrimSpace(opts["checks"]) != "" {
			for _, part := range strings.Split(opts["checks"], ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					req.Checks = append(req.Checks, trimmed)
				}
			}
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

type mcpCallParams struct {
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
	Region       string          `json:"region"`
	EndpointURL  string          `json:"endpoint_url"`
	Checks       []string        `json:"checks"`
}

type mcpToolArguments struct {
	SnapshotFile string          `json:"snapshot_file,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	Live         bool            `json:"live,omitempty"`
	Region       string          `json:"region,omitempty"`
	EndpointURL  string          `json:"endpoint_url,omitempty"`
	Checks       []string        `json:"checks,omitempty"`
	AirgapMode   bool            `json:"airgap_mode,omitempty"`
	Airgap       bool            `json:"airgap,omitempty"`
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
	if name != "aws_scan_account" {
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
			SnapshotFile: call.SnapshotFile,
			Snapshot:     call.Snapshot,
			Live:         call.Live,
			Region:       call.Region,
			EndpointURL:  call.EndpointURL,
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
	airgap := call.AirgapMode || args.AirgapMode || call.Airgap || args.Airgap
	if isAirgapEnv(s.env("VULNFROG_AIRGAP_MODE")) {
		airgap = true
	}
	req := ScanRequest{
		SnapshotFile: args.SnapshotFile,
		Snapshot:     args.Snapshot,
		Live:         args.Live,
		Region:       args.Region,
		EndpointURL:  args.EndpointURL,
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

func rpcErrorFrom(err error, getenv func(string) string) *rpcError {
	code := -32000
	var invalid invalidParamsError
	if errors.As(err, &invalid) {
		code = -32602
	}
	message := redactSecrets(err.Error(), getenv)
	if errors.Is(err, ErrAirgapBlocked) {
		code = -32000
	}
	return &rpcError{Code: code, Message: message}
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
	var snapshot *AccountSnapshot
	if req.Live {
		if airgap {
			return nil, fmt.Errorf("%w: live AWS scan refused before any credential or endpoint use", ErrAirgapBlocked)
		}
		region := strings.TrimSpace(req.Region)
		if region == "" {
			region = strings.TrimSpace(getenv("AWS_REGION"))
		}
		if region == "" {
			region = strings.TrimSpace(getenv("AWS_DEFAULT_REGION"))
		}
		if region == "" {
			region = "us-east-1"
		}
		endpoint := strings.TrimSpace(req.EndpointURL)
		if endpoint == "" {
			endpoint = strings.TrimSpace(getenv("AWS_ENDPOINT_URL"))
		}
		creds := Credentials{
			AccessKeyID:     strings.TrimSpace(getenv("AWS_ACCESS_KEY_ID")),
			SecretAccessKey: getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    getenv("AWS_SESSION_TOKEN"),
		}
		if !creds.Valid() {
			return nil, fmt.Errorf("live mode requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
		}
		client, err := NewAWSClient(ClientOptions{
			Region:      region,
			EndpointURL: endpoint,
			Airgap:      false,
			Credentials: creds,
			Now:         nowFn,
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

func loadSnapshotFile(path string) (*AccountSnapshot, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, invalidParamsf("snapshot_file must be a regular file")
	}
	if info.Size() > MaxSnapshotFileSize {
		return nil, invalidParamsf("snapshot_file exceeds %d bytes", MaxSnapshotFileSize)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalidParamsf("read snapshot_file: %v", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, invalidParamsf("stat snapshot_file: %v", err)
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Size() > MaxSnapshotFileSize {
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

func decodeInlineSnapshot(raw []byte) (*AccountSnapshot, error) {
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

func decodeSnapshotBytes(data []byte) (*AccountSnapshot, error) {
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
	var snapshot AccountSnapshot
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
	for _, key := range []string{"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		value := getenv(key)
		if value != "" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
	}
	return truncateText(message, 512)
}

func redactedEndpoint(value string) string {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Host == "" {
		return "[invalid endpoint]"
	}
	return u.Scheme + "://" + u.Host
}
