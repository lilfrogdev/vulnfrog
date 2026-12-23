package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	modernProtocolVersion = "2026-07-28"
	eventsExtensionID     = "io.modelcontextprotocol/events"
	maxModernRPCIDBytes   = 256
)

const (
	errCodeHeaderMismatch     = -32020
	errCodeUnsupportedVersion = -32022
	errCodeUnknownEvent       = -32023
	errCodeForbidden          = -32024
	errCodeLimitExceeded      = -32025
	errCodeUnsupportedFeature = -32026
)

func isModernOnlyMethod(method string) bool {
	return method == "server/discover" || strings.HasPrefix(method, "events/")
}

func isNamedMethod(method string) bool {
	switch method {
	case "tools/call", "prompts/get", "events/poll", "events/stream", "events/subscribe", "events/unsubscribe", "resources/read":
		return true
	}
	return false
}

func isKnownUnnamedModernMethod(method string) bool {
	switch method {
	case "server/discover", "tools/list", "prompts/list", "events/list", "resources/list", "resources/templates/list":
		return true
	}
	return false
}

func isModernRequest(r *http.Request, req rpcRequest) bool {
	if values := r.Header.Values("MCP-Protocol-Version"); len(values) > 0 && strings.TrimSpace(values[0]) == modernProtocolVersion {
		return true
	}
	info := analyzeBodyMeta(req.Params)
	if info.metaIsObject && info.versionPresent && info.versionIsString && info.versionString == modernProtocolVersion {
		return true
	}
	return isModernOnlyMethod(req.Method)
}

func (s *Server) originAllowed(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) > 1 {
		return false
	}
	origin := origins[0]
	if origin == "" || strings.ContainsAny(origin, "?#") {
		return false
	}
	for i := 0; i < len(origin); i++ {
		if origin[i] <= 0x20 || origin[i] == 0x7f {
			return false
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.ForceQuery {
		return false
	}
	if u.Opaque != "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	base, err := url.Parse(s.baseURL)
	if err != nil {
		return false
	}
	baseScheme := strings.ToLower(base.Scheme)
	if baseScheme != "http" && baseScheme != "https" {
		return false
	}
	baseHost := strings.ToLower(base.Hostname())
	if baseHost == "" {
		return false
	}
	return scheme == baseScheme &&
		host == baseHost &&
		effectivePort(scheme, u.Port()) == effectivePort(baseScheme, base.Port())
}

func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func supportedProtocolVersions() []string {
	return []string{modernProtocolVersion, protocolVersion}
}

func headerMismatchError(header, expected, actual string) *rpcError {
	return &rpcError{
		Code:    errCodeHeaderMismatch,
		Message: "Header mismatch",
		Data: map[string]any{
			"header":   header,
			"expected": expected,
			"actual":   actual,
		},
	}
}

func unsupportedVersionError(requested string, supported []string) *rpcError {
	return &rpcError{
		Code:    errCodeUnsupportedVersion,
		Message: "Unsupported protocol version",
		Data: map[string]any{
			"requested": requested,
			"supported": supported,
		},
	}
}

func requestBodyProtocolVersion(params json.RawMessage) (string, *rpcError) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return "", nil
	}
	rawMeta, ok := obj["_meta"]
	if !ok {
		return "", nil
	}
	metaTrim := bytes.TrimSpace(rawMeta)
	if len(metaTrim) == 0 || metaTrim[0] != '{' {
		return "", &rpcError{Code: -32602, Message: "Invalid params"}
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(metaTrim, &meta); err != nil {
		return "", &rpcError{Code: -32602, Message: "Invalid params"}
	}
	rawVersion, ok := meta["io.modelcontextprotocol/protocolVersion"]
	if !ok {
		return "", nil
	}
	v := bytes.TrimSpace(rawVersion)
	var versionValue string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &versionValue) != nil {
		return "", unsupportedVersionError("", supportedProtocolVersions())
	}
	if versionValue == "" {
		return "", unsupportedVersionError(versionValue, supportedProtocolVersions())
	}
	return versionValue, nil
}

type bodyMetaInfo struct {
	paramsIsObject  bool
	metaPresent     bool
	metaIsObject    bool
	versionPresent  bool
	versionIsString bool
	versionString   string
	capsPresent     bool
	capsIsObject    bool
}

func analyzeBodyMeta(params json.RawMessage) bodyMetaInfo {
	var info bodyMetaInfo
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return info
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return info
	}
	info.paramsIsObject = true
	rawMeta, ok := obj["_meta"]
	if !ok {
		return info
	}
	info.metaPresent = true
	metaTrim := bytes.TrimSpace(rawMeta)
	if len(metaTrim) == 0 || metaTrim[0] != '{' {
		return info
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(metaTrim, &meta); err != nil || meta == nil {
		return info
	}
	info.metaIsObject = true
	if rawVersion, ok := meta["io.modelcontextprotocol/protocolVersion"]; ok {
		info.versionPresent = true
		versionTrim := bytes.TrimSpace(rawVersion)
		if len(versionTrim) > 0 && versionTrim[0] == '"' {
			var versionValue string
			if json.Unmarshal(versionTrim, &versionValue) == nil {
				info.versionIsString = true
				info.versionString = versionValue
			}
		}
	}
	if rawCaps, ok := meta["io.modelcontextprotocol/clientCapabilities"]; ok {
		info.capsPresent = true
		capsTrim := bytes.TrimSpace(rawCaps)
		if len(capsTrim) > 0 && capsTrim[0] == '{' {
			var caps map[string]json.RawMessage
			if json.Unmarshal(capsTrim, &caps) == nil && caps != nil {
				info.capsIsObject = true
			}
		}
	}
	return info
}

func decodeMCPHeaderValue(raw string) (string, bool) {
	if strings.HasPrefix(raw, "=?base64?") {
		if !strings.HasSuffix(raw, "?=") || len(raw) < len("=?base64??=") {
			return "", false
		}
		payload := raw[len("=?base64?") : len(raw)-2]
		if strings.ContainsAny(payload, " \t\r\n") {
			return "", false
		}
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(payload)
			if err != nil {
				return "", false
			}
		}
		if !utf8.Valid(decoded) {
			return "", false
		}
		return string(decoded), true
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return "", false
		}
	}
	return raw, true
}

func validateProtocolHeaders(r *http.Request, req rpcRequest) (string, *rpcError) {
	for _, header := range []string{"MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		if values := r.Header.Values(header); len(values) > 1 {
			return "", &rpcError{
				Code:    errCodeHeaderMismatch,
				Message: "Header mismatch",
				Data: map[string]any{
					"header":   header,
					"expected": "single",
					"actual":   len(values),
				},
			}
		}
	}

	method := req.Method
	hdrVersionValues := r.Header.Values("MCP-Protocol-Version")
	hdrVersionPresent := len(hdrVersionValues) > 0
	hdrVersion := ""
	if hdrVersionPresent {
		hdrVersion = strings.TrimSpace(hdrVersionValues[0])
	}
	info := analyzeBodyMeta(req.Params)
	isModern := isModernRequest(r, req)

	methodValues := r.Header.Values("Mcp-Method")
	methodPresent := len(methodValues) > 0
	hdrMethod := ""
	if methodPresent {
		hdrMethod = strings.TrimSpace(methodValues[0])
	}

	nameValues := r.Header.Values("Mcp-Name")
	namePresent := len(nameValues) > 0
	rawHdrName := ""
	if namePresent {
		rawHdrName = nameValues[0]
	}

	if !isModern {
		bodyVersion, rpcErr := requestBodyProtocolVersion(req.Params)
		if rpcErr != nil {
			return "", rpcErr
		}
		if hdrVersion != "" && hdrVersion != protocolVersion && hdrVersion != modernProtocolVersion {
			return "", unsupportedVersionError(hdrVersion, supportedProtocolVersions())
		}
		if bodyVersion != "" && bodyVersion != protocolVersion && bodyVersion != modernProtocolVersion {
			return "", unsupportedVersionError(bodyVersion, supportedProtocolVersions())
		}
		if hdrVersion != "" && bodyVersion != "" && hdrVersion != bodyVersion {
			return "", headerMismatchError("MCP-Protocol-Version", bodyVersion, hdrVersion)
		}
		if hdrMethod != "" && hdrMethod != method {
			return "", headerMismatchError("Mcp-Method", method, hdrMethod)
		}
		legacyName := strings.TrimSpace(rawHdrName)
		if legacyName != "" {
			expected := requestTargetName(method, req.Params)
			if legacyName != expected {
				return "", headerMismatchError("Mcp-Name", expected, legacyName)
			}
		}
		return protocolVersion, nil
	}

	if hdrVersion != "" && hdrVersion != protocolVersion && hdrVersion != modernProtocolVersion {
		return "", unsupportedVersionError(hdrVersion, supportedProtocolVersions())
	}
	if !info.paramsIsObject || !info.metaPresent || !info.metaIsObject {
		if isModernOnlyMethod(method) && hdrVersion == protocolVersion {
			return "", unsupportedVersionError(protocolVersion, []string{modernProtocolVersion})
		}
		return "", &rpcError{Code: -32602, Message: "Invalid params"}
	}
	if !info.versionPresent {
		if isModernOnlyMethod(method) && hdrVersion == protocolVersion {
			return "", unsupportedVersionError(protocolVersion, []string{modernProtocolVersion})
		}
		return "", &rpcError{Code: -32602, Message: "Invalid params: missing protocolVersion"}
	}
	if !info.versionIsString {
		return "", &rpcError{Code: -32602, Message: "Invalid params"}
	}
	versionString := info.versionString
	if versionString != modernProtocolVersion {
		if versionString != protocolVersion {
			return "", unsupportedVersionError(versionString, supportedProtocolVersions())
		}
		if isModernOnlyMethod(method) {
			return "", unsupportedVersionError(protocolVersion, []string{modernProtocolVersion})
		}
		return "", headerMismatchError("MCP-Protocol-Version", versionString, hdrVersion)
	}
	if !info.capsPresent || !info.capsIsObject {
		return "", &rpcError{Code: -32602, Message: "Invalid params: missing clientCapabilities"}
	}
	if !hdrVersionPresent || hdrVersion != versionString {
		return "", headerMismatchError("MCP-Protocol-Version", versionString, hdrVersion)
	}
	if !methodPresent || hdrMethod != method {
		return "", headerMismatchError("Mcp-Method", method, hdrMethod)
	}

	if isNamedMethod(method) {
		expected := requestTargetName(method, req.Params)
		if expected == "" {
			if namePresent {
				if _, ok := decodeMCPHeaderValue(rawHdrName); !ok {
					return "", headerMismatchError("Mcp-Name", expected, rawHdrName)
				}
			}
		} else {
			if !namePresent {
				return "", headerMismatchError("Mcp-Name", expected, "")
			}
			decoded, ok := decodeMCPHeaderValue(rawHdrName)
			if !ok || decoded != expected {
				return "", headerMismatchError("Mcp-Name", expected, rawHdrName)
			}
		}
	} else if isKnownUnnamedModernMethod(method) {
		if namePresent {
			return "", headerMismatchError("Mcp-Name", "", rawHdrName)
		}
	} else if namePresent {
		if _, ok := decodeMCPHeaderValue(rawHdrName); !ok {
			return "", headerMismatchError("Mcp-Name", "", rawHdrName)
		}
	}

	return modernProtocolVersion, nil
}

func isEncodedRPCIDWithinLimit(trimmed []byte) bool {
	if len(trimmed) == 0 || len(trimmed) > maxModernRPCIDBytes {
		return false
	}
	encoded, err := json.Marshal(json.RawMessage(trimmed))
	return err == nil && len(encoded) <= maxModernRPCIDBytes
}

func isValidModernRPCID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if !isEncodedRPCIDWithinLimit(trimmed) {
		return false
	}
	if trimmed[0] == '"' {
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	}
	i := 0
	if trimmed[0] == '-' {
		i = 1
	}
	if i >= len(trimmed) {
		return false
	}
	for ; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return false
		}
	}
	return true
}

func parseRawRPCRequest(r *http.Request, body []byte) (rpcRequest, bool, json.RawMessage, bool, bool, *rpcError) {
	if !json.Valid(body) {
		return rpcRequest{}, false, json.RawMessage("null"), false, true, &rpcError{Code: -32700, Message: "Parse error"}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		modern := hasModernProtocolHeader(r)
		return rpcRequest{}, modern, json.RawMessage("null"), false, modern, &rpcError{Code: -32600, Message: "Invalid Request"}
	}
	var req rpcRequest
	if rawID, ok := fields["id"]; ok {
		req.ID = rawID
	}
	if rawParams, ok := fields["params"]; ok {
		req.Params = rawParams
	}
	jsonrpcOK := false
	if rawVer, ok := fields["jsonrpc"]; ok {
		if t := bytes.TrimSpace(rawVer); len(t) > 0 && t[0] == '"' && json.Unmarshal(t, &req.JSONRPC) == nil {
			jsonrpcOK = true
		}
	}
	methodOK := false
	if rawMethod, ok := fields["method"]; ok {
		if t := bytes.TrimSpace(rawMethod); len(t) > 0 && t[0] == '"' && json.Unmarshal(t, &req.Method) == nil {
			methodOK = true
		}
	}
	modern := isModernRequest(r, req)
	trimID := bytes.TrimSpace(req.ID)
	isNotification := len(trimID) == 0
	if modern {
		if !isNotification && !isValidModernRPCID(trimID) {
			return req, true, json.RawMessage("null"), false, true, &rpcError{Code: -32600, Message: "Invalid Request"}
		}
		if !isNotification {
			req.ID = trimID
		}
		if !jsonrpcOK || req.JSONRPC != "2.0" || !methodOK || strings.TrimSpace(req.Method) == "" {
			if isNotification {
				return req, true, nil, true, true, &rpcError{Code: -32600, Message: "Invalid Request"}
			}
			return req, true, req.ID, false, true, &rpcError{Code: -32600, Message: "Invalid Request"}
		}
		return req, true, req.ID, isNotification, false, nil
	}
	if !isNotification && !isEncodedRPCIDWithinLimit(trimID) {
		return req, false, json.RawMessage("null"), false, true, &rpcError{Code: -32600, Message: "Invalid Request"}
	}
	if !isNotification {
		req.ID = trimID
	}
	if !methodOK || strings.TrimSpace(req.Method) == "" || (fields["jsonrpc"] != nil && !jsonrpcOK) {
		return req, false, req.ID, false, false, &rpcError{Code: -32600, Message: "Invalid Request"}
	}
	return req, false, req.ID, isNotification, false, nil
}

func hasModernProtocolHeader(r *http.Request) bool {
	values := r.Header.Values("MCP-Protocol-Version")
	return len(values) > 0 && strings.TrimSpace(values[0]) == modernProtocolVersion
}

func requestTargetName(method string, params json.RawMessage) string {
	switch method {
	case "tools/call", "prompts/get", "events/poll", "events/stream", "events/subscribe", "events/unsubscribe":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return ""
		}
		return p.Name
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return ""
		}
		return p.URI
	default:
		return ""
	}
}

func decodeStrict(raw json.RawMessage, target any) error {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (s *Server) discoverResultForPrincipal(p *auth.Principal) map[string]any {
	var capabilities map[string]any
	if p != nil && p.IsCaseToken() {
		capabilities = map[string]any{
			"resources": map[string]any{},
		}
	} else {
		capabilities = map[string]any{
			"tools":     map[string]any{},
			"prompts":   map[string]any{},
			"resources": map[string]any{},
			"extensions": map[string]any{
				eventsExtensionID: map[string]any{},
			},
		}
	}
	return map[string]any{
		"resultType":        "complete",
		"supportedVersions": []string{modernProtocolVersion, protocolVersion},
		"capabilities":      capabilities,
		"_meta": map[string]any{
			"io.modelcontextprotocol/serverInfo": map[string]any{
				"name":    "vulnfrog",
				"version": version.Version,
			},
		},
		"ttlMs":      0,
		"cacheScope": "private",
	}
}
