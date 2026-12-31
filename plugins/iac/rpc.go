package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const (
	toolName     = "iac_scan_path"
	resourceURI  = "vulnfrog://plugins/iac/findings"
	resourceName = "IaC Static Security Findings"
)

func descriptor() object {
	path := object{"type": "string", "minLength": 1, "maxLength": 4096}
	return object{
		"api_version": "vulnfrog.plugin/v1", "name": "iac", "version": version,
		"description": "Airgap-native static IaC security scanner plugin for Terraform and Kubernetes/Helm YAML",
		"cli_commands": []object{{
			"name": "iac", "summary": "Run static IaC security scan on Terraform and Kubernetes manifests",
			"usage": "vulnfrog plugin run iac -- --path <dir-or-file> [--format json|sarif] [--checks tf-aws,tf-gcp,tf-azure,k8s]",
		}},
		"scanners": []object{{
			"name": scannerName, "capabilities": capabilities,
			"description": "Airgap-native static IaC security scanner for Terraform HCL/JSON/Plan and Kubernetes/Helm YAML",
		}},
		"mcp_tools": []object{{
			"name": toolName, "read_only": true, "perm": "hosts:read",
			"description": "Scan a local directory or file for Terraform (HCL/JSON/Plan) and Kubernetes/Helm YAML security misconfigurations with strict path boundary enforcement",
			"input_schema": object{
				"type": "object", "required": []string{"path"}, "additionalProperties": false,
				"properties": object{
					"path": path, "root": path, "checks": object{"type": "array", "items": object{"type": "string"}},
					"format": object{"type": "string", "enum": []string{"json", "sarif"}},
				},
			},
		}},
		"mcp_resources": []object{{
			"uri": resourceURI, "name": resourceName, "mime_type": "application/json", "perm": "hosts:read",
			"description": "Offline IaC static security scanner findings and metadata",
		}},
	}
}

type rpcRequest struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func serve(in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 1<<20)
	enc := json.NewEncoder(out)
	for lines.Scan() {
		data := bytes.TrimSpace(lines.Bytes())
		if len(data) == 0 {
			continue
		}
		var req rpcRequest
		resp := rpcResponse{Version: "2.0"}
		switch {
		case !json.Valid(data):
			resp.Error = &rpcError{-32700, "parse error"}
		case json.Unmarshal(data, &req) != nil || req.Version != "2.0" || req.Method == "" ||
			(len(req.ID) != 0 && !strings.ContainsRune(`"0123456789-n`, rune(req.ID[0]))) || len(req.ID) > 4096:
			resp.Error = &rpcError{-32600, "invalid request"}
		case len(req.ID) == 0:
			continue
		default:
			resp.ID = req.ID
			resp.Result, resp.Error = dispatch(req.Method, req.Params)
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return lines.Err()
}

func dispatch(method string, params json.RawMessage) (any, *rpcError) {
	var result any
	var err error
	switch method {
	case "plugin/describe":
		return descriptor(), nil
	case "scan/run":
		result, err = scanRun(params)
	case "mcp/call":
		result, err = callTool(params)
	case "mcp/read_resource":
		result, err = readResource(params)
	default:
		return nil, &rpcError{-32601, "method not found"}
	}
	if err != nil {
		return nil, &rpcError{-32602, err.Error()}
	}
	return result, nil
}

func scanRun(params json.RawMessage) (any, error) {
	var p struct {
		request
		Scanner string            `json:"scanner"`
		Options map[string]string `json:"options"`
		Airgap  bool              `json:"airgap_mode"`
	}
	if json.Unmarshal(params, &p) != nil || p.Scanner != "" && p.Scanner != scannerName {
		return nil, errors.New("invalid scan parameters")
	}
	if p.Path == "" {
		p.Path = p.Options["path"]
	}
	if p.Path == "" && p.HostRoot != "" {
		p.Path = "."
	}
	if p.Format == "" {
		p.Format = p.Options["format"]
	}
	if len(p.Checks) == 0 && p.Options["checks"] != "" {
		p.Checks = strings.Split(p.Options["checks"], ",")
	}
	return execute(p.request, maxScanBytes)
}

func strict(data json.RawMessage, dest any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid MCP parameters")
	}
	return nil
}

func callTool(params json.RawMessage) (any, error) {
	var p struct {
		Name      string          `json:"name"`
		Workspace string          `json:"workspace_id"`
		Airgap    bool            `json:"airgap_mode"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if strict(params, &p) != nil || p.Name != toolName {
		return nil, errors.New("invalid MCP tool call")
	}
	var args scanArgs
	if err := strict(p.Arguments, &args); err != nil {
		return nil, err
	}
	fields, err := parseJSON(string(p.Arguments), 1)
	if err != nil || fields.get("path") == nil {
		return nil, errors.New("path is required")
	}
	for _, field := range fields.children {
		switch field.key {
		case "path", "root", "format", "checks":
			if field.kind == 'n' || field.kind != '[' && field.text == "" {
				return nil, errors.New("invalid MCP argument")
			}
		default:
			return nil, errors.New("unknown MCP argument")
		}
	}
	return execute(request{scanArgs: args}, maxMCPBytes)
}

func readResource(params json.RawMessage) (any, error) {
	var p struct {
		URI       string `json:"uri"`
		Path      string `json:"path"`
		Root      string `json:"root"`
		Workspace string `json:"workspace_id"`
		Airgap    bool   `json:"airgap_mode"`
	}
	if strict(params, &p) != nil || p.URI != resourceURI {
		return nil, errors.New("invalid MCP resource")
	}
	var contents any = object{
		"schema_version": schema, "scanner": scannerName, "capabilities": capabilities, "findings": []Finding{},
		"summary": object{"status": "skipped", "finding_count": 0, "authoritative": false},
	}
	if p.Path != "" {
		result, err := scan(request{scanArgs: scanArgs{Path: p.Path, Root: p.Root}}, maxMCPBytes/2)
		if err != nil {
			return nil, err
		}
		contents = result
	} else if p.Root != "" {
		root, _, _, err := openTarget(request{scanArgs: scanArgs{Root: p.Root, Path: "."}})
		if err != nil {
			return nil, err
		}
		root.Close()
	}
	text, err := json.Marshal(contents)
	if err != nil {
		return nil, err
	}
	return object{
		"uri": resourceURI, "name": resourceName, "mime_type": "application/json",
		"contents": []object{{"uri": resourceURI, "mimeType": "application/json", "text": string(text)}},
	}, nil
}
