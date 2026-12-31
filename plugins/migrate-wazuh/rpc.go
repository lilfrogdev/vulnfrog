package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxRPCRequestBytes = 40 << 20
	rpcParseError      = -32700
	rpcInvalidRequest  = -32600
	rpcMethodNotFound  = -32601
	rpcInvalidParams   = -32602
	rpcInternalError   = -32603
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

func serveRPC(in io.Reader, out io.Writer, errOut io.Writer) int {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxRPCRequestBytes)
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		resp, respond := handleRPCLine(line)
		if !respond {
			continue
		}
		if err := encoder.Encode(resp); err != nil {
			fmt.Fprintf(errOut, "migrate-wazuh rpc: encode response: %v\n", err)
			return 1
		}
	}
	if err := scanner.Err(); err != nil {
		_ = encoder.Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &rpcError{Code: rpcParseError, Message: "invalid or oversized request"},
		})
		fmt.Fprintf(errOut, "migrate-wazuh rpc: read request: %v\n", err)
		return 1
	}
	return 0
}

func handleRPCLine(line []byte) (rpcResponse, bool) {
	var req rpcRequest
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&req); err != nil {
		return errorResponse(nil, rpcParseError, "parse error", nil), true
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return errorResponse(nil, rpcParseError, "parse error", nil), true
	}
	if strings.TrimSpace(req.JSONRPC) != "2.0" || strings.TrimSpace(req.Method) == "" {
		return errorResponse(req.ID, rpcInvalidRequest, "invalid request", nil), true
	}
	notification := len(bytes.TrimSpace(req.ID)) == 0
	respond := func(result any, err error) (rpcResponse, bool) {
		if err != nil {
			if notification {
				return rpcResponse{}, false
			}
			var re *rpcError
			if errors.As(err, &re) {
				return errorResponse(req.ID, re.Code, re.Message, re.Data), true
			}
			return errorResponse(req.ID, rpcInternalError, err.Error(), nil), true
		}
		if notification {
			return rpcResponse{}, false
		}
		return rpcResponse{JSONRPC: "2.0", ID: rawID(req.ID), Result: result}, true
	}
	switch req.Method {
	case "plugin/describe":
		res := pluginDescriptor()
		return respond(res, nil)
	case "scan/run":
		var params scanRunParams
		if err := decodeRPCParams(req.Params, &params); err != nil {
			return respond(nil, &rpcError{Code: rpcInvalidParams, Message: err.Error()})
		}
		if strings.TrimSpace(params.Scanner) == "" {
			params.Scanner = ScannerName
		}
		result, err := runScan(params)
		if err != nil {
			return respond(nil, &rpcError{Code: rpcInvalidParams, Message: err.Error()})
		}
		return respond(result, nil)
	case "mcp/call":
		tool, args, err := parseMCPCall(req.Params)
		if err != nil {
			return respond(nil, &rpcError{Code: rpcInvalidParams, Message: err.Error()})
		}
		if tool != MCPToolPlanName {
			return respond(nil, &rpcError{Code: rpcInvalidParams, Message: fmt.Sprintf("unknown tool %q", tool)})
		}
		result, err := runMCPPlan(args)
		if err != nil {
			return respond(nil, &rpcError{Code: rpcInvalidParams, Message: err.Error()})
		}
		return respond(result, nil)
	default:
		return respond(nil, &rpcError{Code: rpcMethodNotFound, Message: "method not found"})
	}
}

func rawID(raw json.RawMessage) any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil
	}
	return v
}

func errorResponse(id json.RawMessage, code int, message string, data any) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      rawID(id),
		Error:   &rpcError{Code: code, Message: message, Data: data},
	}
}

func decodeRPCParams(raw json.RawMessage, out any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return errors.New("params are required")
	}
	if len(trimmed) > maxRPCRequestBytes {
		return errors.New("params exceed size limit")
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return errors.New("invalid params")
	}
	return nil
}

func parseMCPCall(raw json.RawMessage) (string, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil, errors.New("params are required")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return "", nil, errors.New("params must be an object")
	}
	tool := rawStringField(fields, "tool")
	if tool == "" {
		tool = rawStringField(fields, "name")
	}
	if tool == "" {
		tool = rawStringField(fields, "tool_name")
	}
	var args json.RawMessage
	for _, key := range []string{"arguments", "args", "input"} {
		if raw, ok := fields[key]; ok {
			if len(bytes.TrimSpace(raw)) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				args = raw
				break
			}
		}
	}
	if tool == "" {
		for key := range fields {
			switch key {
			case "export_file", "agents":
				tool = MCPToolPlanName
			default:
				return "", nil, fmt.Errorf("unknown mcp/call field %q", key)
			}
		}
		if tool == "" {
			return "", nil, errors.New("mcp tool name is required")
		}
	}
	extra := make(map[string]json.RawMessage)
	for key, value := range fields {
		switch key {
		case "tool", "name", "tool_name", "arguments", "args", "input", "workspace_id", "airgap_mode":
		default:
			if len(args) != 0 {
				return "", nil, fmt.Errorf("unknown mcp/call field %q", key)
			}
			extra[key] = value
		}
	}
	if len(args) == 0 {
		if len(extra) == 0 {
			return tool, json.RawMessage("{}"), nil
		}
		encoded, err := json.Marshal(extra)
		if err != nil {
			return "", nil, errors.New("invalid arguments")
		}
		args = encoded
	}
	return tool, args, nil
}

func rawStringField(fields map[string]json.RawMessage, key string) string {
	raw, ok := fields[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}
