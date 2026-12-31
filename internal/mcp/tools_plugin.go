package mcp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	pluginResourceURIPrefix    = "vulnfrog://plugins/"
	pluginResourceCursorPrefix = "vfplg:"
	pluginResourceCursorVer    = 1
	maxPluginArgsBytes         = 64 << 10
	maxPluginSchemaDepth       = 16
)

type PluginMCPProvider interface {
	extension.MCPProvider
	PluginName() string
	ToolPolicy(toolName string) (perm string, anyPerms []string, allPerms []string, ok bool)
	ResourcePolicy(uri string) (perm string, anyPerms []string, allPerms []string, ok bool)
	Resources() []pluginhost.MCPResourceDecl
	CallToolWithWorkspace(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error)
}

var _ PluginMCPProvider = (*pluginhost.MCPProviderProxy)(nil)

type pluginResourceEntry struct {
	provider   PluginMCPProvider
	pluginName string
	decl       pluginhost.MCPResourceDecl
	perm       string
	anyPerms   []string
	allPerms   []string
}

func (s *Server) RegisterPluginProvider(provider PluginMCPProvider) error {
	if provider == nil {
		return errors.New("plugin MCP provider is required")
	}
	if rv := reflect.ValueOf(provider); rv.Kind() == reflect.Ptr && rv.IsNil() {
		return errors.New("plugin MCP provider is required")
	}
	pluginName := provider.PluginName()
	if err := pluginhost.ValidatePluginName(pluginName); err != nil {
		return fmt.Errorf("invalid plugin MCP provider name: %w", err)
	}

	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()

	if _, exists := s.pluginProviders[pluginName]; exists {
		return fmt.Errorf("plugin MCP provider %q is already registered", pluginName)
	}

	specs := provider.Tools()
	pendingTools := make([]*tool, 0, len(specs))
	seenTools := make(map[string]bool, len(specs))
	for _, spec := range specs {
		if !validPluginToolName(spec.Name) || !strings.HasPrefix(spec.Name, pluginName+"_") {
			return fmt.Errorf("plugin tool %q is missing required prefix %q", spec.Name, pluginName+"_")
		}
		if seenTools[spec.Name] {
			return fmt.Errorf("duplicate plugin tool %q", spec.Name)
		}
		seenTools[spec.Name] = true
		if _, builtin := s.builtinTools[spec.Name]; builtin {
			return fmt.Errorf("plugin tool %q shadows a built-in tool", spec.Name)
		}
		if _, exists := s.tools[spec.Name]; exists {
			return fmt.Errorf("plugin tool %q already exists", spec.Name)
		}
		perm, anyPerms, allPerms, ok := provider.ToolPolicy(spec.Name)
		if !ok {
			return fmt.Errorf("plugin tool %q has no RBAC policy", spec.Name)
		}
		if perm == "" && len(anyPerms) == 0 && len(allPerms) == 0 {
			return fmt.Errorf("plugin tool %q must declare an RBAC permission", spec.Name)
		}
		if err := validatePluginPolicy(perm, anyPerms, allPerms); err != nil {
			return fmt.Errorf("plugin tool %q policy: %w", spec.Name, err)
		}
		schema, err := parsePluginInputSchema(spec.InputSchema)
		if err != nil {
			return fmt.Errorf("plugin tool %q: %w", spec.Name, err)
		}
		toolName := spec.Name
		pendingTools = append(pendingTools, &tool{
			name:        toolName,
			description: secret.ScrubSecrets(spec.Description),
			inputSchema: schema,
			perm:        perm,
			anyPerms:    append([]string(nil), anyPerms...),
			allPerms:    append([]string(nil), allPerms...),
			pluginName:  pluginName,
			run:         s.pluginToolRunner(provider, pluginName, toolName, schema),
		})
	}

	decls := provider.Resources()
	pendingResources := make([]pluginResourceEntry, 0, len(decls))
	seenResources := make(map[string]bool, len(decls))
	resourcePrefix := pluginResourceURIPrefix + pluginName + "/"
	for _, decl := range decls {
		if err := validatePluginResourceDecl(decl, resourcePrefix); err != nil {
			return err
		}
		if seenResources[decl.URI] || s.pluginResourceURIExistsLocked(decl.URI) {
			return fmt.Errorf("plugin resource %q already exists", decl.URI)
		}
		seenResources[decl.URI] = true
		decl.Name = secret.ScrubSecrets(decl.Name)
		decl.Description = secret.ScrubSecrets(decl.Description)
		if decl.MimeType == "" {
			decl.MimeType = "application/json"
		}
		perm, anyPerms, allPerms, ok := provider.ResourcePolicy(decl.URI)
		if !ok {
			return fmt.Errorf("plugin resource %q has no RBAC policy", decl.URI)
		}
		if err := validatePluginResourcePolicy(decl.URI, perm, anyPerms, allPerms); err != nil {
			return err
		}
		pendingResources = append(pendingResources, pluginResourceEntry{
			provider:   provider,
			pluginName: pluginName,
			decl:       decl,
			perm:       perm,
			anyPerms:   append([]string(nil), anyPerms...),
			allPerms:   append([]string(nil), allPerms...),
		})
	}

	for _, t := range pendingTools {
		s.tools[t.name] = t
		s.order = append(s.order, t.name)
	}
	s.pluginResources = append(s.pluginResources, pendingResources...)
	s.pluginProviders[pluginName] = provider
	s.cachedTools = s.buildToolList()
	return nil
}

func validatePluginPolicy(perm string, anyPerms, allPerms []string) error {
	if perm != "" && !models.ValidPermission(perm) {
		return fmt.Errorf("invalid permission %q", perm)
	}
	for _, perms := range [][]string{anyPerms, allPerms} {
		for _, p := range perms {
			if !models.ValidPermission(p) {
				return fmt.Errorf("invalid permission %q", p)
			}
		}
	}
	return nil
}

func validatePluginResourceDecl(decl pluginhost.MCPResourceDecl, prefix string) error {
	if !strings.HasPrefix(decl.URI, prefix) || len(decl.URI) <= len(prefix) {
		return fmt.Errorf("plugin resource %q must stay under %q", decl.URI, prefix)
	}
	if len(decl.URI) > 256 || strings.Contains(decl.URI, "..") || strings.IndexFunc(decl.URI, unicode.IsControl) >= 0 ||
		strings.ContainsAny(decl.URI, " \t\r\n") {
		return fmt.Errorf("invalid plugin resource URI %q", decl.URI)
	}
	if strings.IndexFunc(decl.MimeType, unicode.IsControl) >= 0 {
		return fmt.Errorf("invalid plugin resource mime type for %q", decl.URI)
	}
	return nil
}

func validatePluginResourcePolicy(uri, perm string, anyPerms, allPerms []string) error {
	if perm == "" && len(anyPerms) == 0 && len(allPerms) == 0 {
		return fmt.Errorf("plugin resource %q must declare a valid RBAC permission", uri)
	}
	if perm != "" && !models.ValidPermission(perm) {
		return fmt.Errorf("plugin resource %q has an invalid RBAC permission %q", uri, perm)
	}
	for _, perms := range [][]string{anyPerms, allPerms} {
		for _, p := range perms {
			if !models.ValidPermission(p) {
				return fmt.Errorf("plugin resource %q has an invalid RBAC permission %q", uri, p)
			}
		}
	}
	return nil
}

func validPluginToolName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				continue
			}
			return false
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) pluginResourceURIExistsLocked(uri string) bool {
	for _, entry := range s.pluginResources {
		if entry.decl.URI == uri {
			return true
		}
	}
	return false
}

func parsePluginInputSchema(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{"type": "object"}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var schema map[string]any
	if err := dec.Decode(&schema); err != nil || schema == nil {
		return nil, errors.New("invalid plugin tool input schema")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid plugin tool input schema")
	}
	if typ, ok := schema["type"]; ok && !pluginSchemaTypeAccepts(typ, "object") {
		return nil, errors.New("plugin tool input schema must describe an object")
	}
	if props, ok := schema["properties"]; ok {
		if _, ok := props.(map[string]any); !ok {
			return nil, errors.New("invalid plugin tool input schema properties")
		}
	}
	if req, ok := schema["required"]; ok {
		if _, ok := pluginStringSlice(req); !ok {
			return nil, errors.New("invalid plugin tool input schema required")
		}
	}
	if ap, ok := schema["additionalProperties"]; ok {
		switch ap.(type) {
		case bool, map[string]any:
		default:
			return nil, errors.New("invalid plugin tool input schema additionalProperties")
		}
	}
	return schema, nil
}

func pluginStringSlice(raw any) ([]string, bool) {
	switch values := raw.(type) {
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case []string:
		if len(values) == 0 {
			return values, true
		}
		for _, s := range values {
			if s == "" {
				return nil, false
			}
		}
		return values, true
	default:
		return nil, false
	}
}

func pluginSchemaTypes(raw any) ([]string, bool) {
	switch value := raw.(type) {
	case string:
		return []string{value}, true
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, len(out) > 0
	case []string:
		return value, len(value) > 0
	default:
		return nil, false
	}
}

func pluginSchemaTypeAccepts(raw any, want string) bool {
	types, ok := pluginSchemaTypes(raw)
	if !ok {
		return false
	}
	for _, t := range types {
		if t == want {
			return true
		}
	}
	return false
}

func (s *Server) pluginToolRunner(provider PluginMCPProvider, pluginName, toolName string, schema map[string]any) func(context.Context, *auth.Principal, json.RawMessage) (any, error) {
	return func(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
		if p == nil {
			return nil, auth.ErrForbidden
		}
		if p.IsDelegatedGrant() {
			s.recordDelegatedDenial(ctx, p, toolName, "tool not allowed")
			return nil, auth.ErrForbidden
		}
		if p.IsCaseToken() || strings.TrimSpace(p.WorkspaceID) == "" {
			s.recordPluginToolFailure(ctx, pluginName, toolName, p, "forbidden: invalid plugin principal")
			return nil, auth.ErrForbidden
		}
		fail := func(err error) (any, error) {
			clean := secret.ScrubSecrets(err.Error())
			s.recordPluginToolFailure(ctx, pluginName, toolName, p, clean)
			if errors.Is(err, auth.ErrForbidden) {
				return nil, auth.ErrForbidden
			}
			return nil, errors.New(clean)
		}
		args, err := normalizePluginToolArgs(raw, schema)
		if err != nil {
			return fail(err)
		}
		callCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(s.shutdownCtx, cancel)
		defer stop()
		if s.isShuttingDown() {
			return fail(context.Canceled)
		}
		result, err := provider.CallToolWithWorkspace(callCtx, p.WorkspaceID, toolName, args)
		if err != nil {
			return fail(err)
		}
		rawResult, err := json.Marshal(result)
		if err != nil {
			return fail(errors.New("invalid plugin tool result"))
		}
		decoder := json.NewDecoder(bytes.NewReader(rawResult))
		decoder.UseNumber()
		var normalized any
		if err := decoder.Decode(&normalized); err != nil {
			return fail(errors.New("invalid plugin tool result"))
		}
		scrubbed := pluginhost.ScrubJSONValue(normalized)
		data, err := json.Marshal(scrubbed)
		if err != nil {
			return fail(errors.New("invalid plugin tool result"))
		}
		if len(data) > pluginhost.MaxMCPResponseBytes {
			return fail(errors.New("plugin tool response exceeds 512 KiB limit"))
		}
		if err := s.recordPluginAudit(ctx, p, pluginName, toolName, "success", "plugin tool call succeeded"); err != nil {
			return nil, errors.New("plugin tool audit recording failed")
		}
		return scrubbed, nil
	}
}

func normalizePluginToolArgs(raw json.RawMessage, schema map[string]any) (json.RawMessage, error) {
	if len(raw) > maxPluginArgsBytes {
		return nil, errors.New("plugin tool arguments exceed 64 KiB limit")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if !utf8.Valid(trimmed) {
		return nil, errors.New("invalid plugin tool arguments")
	}
	if err := validatePluginJSONShape(trimmed); err != nil {
		return nil, errors.New("invalid plugin tool arguments")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, errors.New("invalid plugin tool arguments")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("invalid plugin tool arguments")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("plugin tool arguments must be an object")
	}
	delete(object, "workspace")
	if err := validatePluginValue(object, schema, ""); err != nil {
		return nil, fmt.Errorf("invalid plugin tool arguments: %w", err)
	}
	data, err := json.Marshal(object)
	if err != nil {
		return nil, errors.New("invalid plugin tool arguments")
	}
	return data, nil
}

func validatePluginJSONShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanPluginJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func scanPluginJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return errors.New("duplicate or invalid object key")
			}
			seen[key] = true
			if err := scanPluginJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid object")
		}
	case '[':
		for decoder.More() {
			if err := scanPluginJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid array")
		}
	default:
		return errors.New("invalid delimiter")
	}
	return nil
}

var errSchemaDepthExceeded = errors.New("exceeds maximum schema depth")

func validatePluginValue(value any, schema map[string]any, path string) error {
	return validatePluginSchemaValue(value, schema, path, 0)
}

func validatePluginSchemaValue(value any, schema map[string]any, path string, depth int) error {
	if depth > maxPluginSchemaDepth {
		return fmt.Errorf("property %q %w", path, errSchemaDepthExceeded)
	}
	if typ, ok := schema["type"]; ok {
		types, ok := pluginSchemaTypes(typ)
		if !ok {
			return fmt.Errorf("property %q has an invalid schema type", path)
		}
		matched := false
		for _, want := range types {
			if pluginTypeMatches(value, want) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("property %q must be %s", path, strings.Join(types, " or "))
		}
	}
	if enum, ok := schema["enum"]; ok {
		values, ok := enum.([]any)
		if !ok {
			return fmt.Errorf("property %q has an invalid enum schema", path)
		}
		matched := false
		for _, candidate := range values {
			if pluginJSONEqual(value, candidate) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("property %q is not an allowed enum value", path)
		}
	}
	if err := validatePluginComposition(value, schema, path, depth); err != nil {
		return err
	}
	if value == nil {
		return nil
	}
	switch typed := value.(type) {
	case string:
		if err := validatePluginStringBounds(typed, schema, path); err != nil {
			return err
		}
	case json.Number, float64, float32, int, int64, int32:
		number, ok := pluginRat(value)
		if !ok {
			return fmt.Errorf("property %q must be a finite number", path)
		}
		if rawMin, ok := schema["minimum"]; ok {
			minimum, ok := pluginRat(rawMin)
			if !ok {
				return fmt.Errorf("property %q has an invalid minimum schema", path)
			}
			if number.Cmp(minimum) < 0 {
				return fmt.Errorf("property %q must be >= %v", path, rawMin)
			}
		}
		if rawMax, ok := schema["maximum"]; ok {
			maximum, ok := pluginRat(rawMax)
			if !ok {
				return fmt.Errorf("property %q has an invalid maximum schema", path)
			}
			if number.Cmp(maximum) > 0 {
				return fmt.Errorf("property %q must be <= %v", path, rawMax)
			}
		}
	case []any:
		if rawMax, ok := schema["maxItems"]; ok {
			maximum, ok := pluginInt64(rawMax)
			if !ok {
				return fmt.Errorf("property %q has an invalid maxItems schema", path)
			}
			if int64(len(typed)) > maximum {
				return fmt.Errorf("property %q must have at most %d items", path, maximum)
			}
		}
		if rawMin, ok := schema["minItems"]; ok {
			minimum, ok := pluginInt64(rawMin)
			if !ok {
				return fmt.Errorf("property %q has an invalid minItems schema", path)
			}
			if int64(len(typed)) < minimum {
				return fmt.Errorf("property %q must have at least %d items", path, minimum)
			}
		}
		if items, ok := schema["items"]; ok {
			itemSchema, ok := items.(map[string]any)
			if !ok {
				return fmt.Errorf("property %q has an invalid items schema", path)
			}
			for i, item := range typed {
				if err := validatePluginSchemaValue(item, itemSchema, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		if err := validatePluginObject(typed, schema, path, depth); err != nil {
			return err
		}
	}
	return nil
}

func validatePluginComposition(value any, schema map[string]any, path string, depth int) error {
	if raw, ok := schema["oneOf"]; ok {
		subs, err := pluginSubSchemas(raw, path, "oneOf")
		if err != nil {
			return err
		}
		matches := 0
		for _, sub := range subs {
			err := validatePluginSchemaValue(value, sub, path, depth+1)
			if errors.Is(err, errSchemaDepthExceeded) {
				return err
			}
			if err == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("property %q must match exactly one schema in oneOf", path)
		}
	}
	if raw, ok := schema["anyOf"]; ok {
		subs, err := pluginSubSchemas(raw, path, "anyOf")
		if err != nil {
			return err
		}
		matched := false
		for _, sub := range subs {
			err := validatePluginSchemaValue(value, sub, path, depth+1)
			if errors.Is(err, errSchemaDepthExceeded) {
				return err
			}
			if err == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("property %q must match at least one schema in anyOf", path)
		}
	}
	if raw, ok := schema["allOf"]; ok {
		subs, err := pluginSubSchemas(raw, path, "allOf")
		if err != nil {
			return err
		}
		for _, sub := range subs {
			if err := validatePluginSchemaValue(value, sub, path, depth+1); err != nil {
				if errors.Is(err, errSchemaDepthExceeded) {
					return err
				}
				return fmt.Errorf("property %q must match all schemas in allOf: %w", path, err)
			}
		}
	}
	if raw, ok := schema["not"]; ok {
		sub, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("property %q has an invalid not schema", path)
		}
		err := validatePluginSchemaValue(value, sub, path, depth+1)
		if errors.Is(err, errSchemaDepthExceeded) {
			return err
		}
		if err == nil {
			return fmt.Errorf("property %q must not match schema in not", path)
		}
	}
	return nil
}

func pluginSubSchemas(raw any, path, keyword string) ([]map[string]any, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("property %q has an invalid %s schema", path, keyword)
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		sub, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("property %q has an invalid %s schema", path, keyword)
		}
		out = append(out, sub)
	}
	return out, nil
}

func validatePluginObject(object map[string]any, schema map[string]any, path string, depth int) error {
	props, _ := schema["properties"].(map[string]any)
	if rawRequired, ok := schema["required"]; ok {
		required, ok := pluginStringSlice(rawRequired)
		if !ok {
			return fmt.Errorf("property %q has an invalid required schema", path)
		}
		for _, name := range required {
			if _, exists := object[name]; !exists {
				return fmt.Errorf("missing required property %q", pluginJoinPath(path, name))
			}
		}
	}
	if rawProps, ok := schema["properties"]; ok {
		props, ok = rawProps.(map[string]any)
		if !ok {
			return fmt.Errorf("property %q has an invalid properties schema", path)
		}
	}
	if rawAdditional, ok := schema["additionalProperties"]; ok {
		switch additional := rawAdditional.(type) {
		case bool:
			if !additional {
				for key := range object {
					if _, declared := props[key]; !declared {
						return fmt.Errorf("unknown property %q", pluginJoinPath(path, key))
					}
				}
			}
		case map[string]any:
			for key, value := range object {
				if _, declared := props[key]; declared {
					continue
				}
				if err := validatePluginSchemaValue(value, additional, pluginJoinPath(path, key), depth+1); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("property %q has an invalid additionalProperties schema", path)
		}
	}
	for name, propSchema := range props {
		childSchema, ok := propSchema.(map[string]any)
		if !ok {
			return fmt.Errorf("property %q has an invalid schema", pluginJoinPath(path, name))
		}
		value, present := object[name]
		if !present {
			continue
		}
		if err := validatePluginSchemaValue(value, childSchema, pluginJoinPath(path, name), depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validatePluginStringBounds(value string, schema map[string]any, path string) error {
	length := int64(utf8.RuneCountInString(value))
	if rawMin, ok := schema["minLength"]; ok {
		minimum, ok := pluginInt64(rawMin)
		if !ok {
			return fmt.Errorf("property %q has an invalid minLength schema", path)
		}
		if length < minimum {
			return fmt.Errorf("property %q must have at least %d characters", path, minimum)
		}
	}
	if rawMax, ok := schema["maxLength"]; ok {
		maximum, ok := pluginInt64(rawMax)
		if !ok {
			return fmt.Errorf("property %q has an invalid maxLength schema", path)
		}
		if length > maximum {
			return fmt.Errorf("property %q must have at most %d characters", path, maximum)
		}
	}
	return nil
}

func pluginJoinPath(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}

func pluginTypeMatches(value any, want string) bool {
	switch want {
	case "null":
		return value == nil
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "number":
		_, ok := pluginRat(value)
		return ok
	case "integer":
		r, ok := pluginRat(value)
		return ok && r.IsInt()
	default:
		return false
	}
}

func pluginRat(value any) (*big.Rat, bool) {
	switch v := value.(type) {
	case json.Number:
		s := strings.TrimSpace(string(v))
		if s == "" {
			return nil, false
		}
		r, ok := new(big.Rat).SetString(s)
		return r, ok
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, false
		}
		return new(big.Rat).SetFloat64(v), true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return new(big.Rat).SetFloat64(f), true
	case int:
		return new(big.Rat).SetInt64(int64(v)), true
	case int64:
		return new(big.Rat).SetInt64(v), true
	case int32:
		return new(big.Rat).SetInt64(int64(v)), true
	default:
		return nil, false
	}
}

func pluginInt64(value any) (int64, bool) {
	r, ok := pluginRat(value)
	if !ok || !r.IsInt() || !r.Num().IsInt64() {
		return 0, false
	}
	return r.Num().Int64(), true
}

func pluginJSONEqual(a, b any) bool {
	if ar, ok := pluginRat(a); ok {
		br, ok := pluginRat(b)
		return ok && ar.Cmp(br) == 0
	}
	switch av := a.(type) {
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !pluginJSONEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, val := range av {
			bval, exists := bv[k]
			if !exists || !pluginJSONEqual(val, bval) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

func (s *Server) recordPluginToolFailure(ctx context.Context, pluginName, toolName string, p *auth.Principal, message string) {
	if p == nil || strings.TrimSpace(p.WorkspaceID) == "" {
		return
	}
	if err := s.recordPluginAudit(ctx, p, pluginName, toolName, "failure", message); err != nil {
		log.Printf("mcp: record plugin tool audit failed: %s", secret.ScrubSecrets(err.Error()))
	}
}

func (s *Server) recordPluginAudit(ctx context.Context, p *auth.Principal, pluginName, toolName, outcome, message string) error {
	return s.recordPluginAuditEntry(ctx, p, "plugin.tool.call", "plugin_tool", pluginName+"/"+toolName, "plugin", pluginName, "tool", toolName, outcome, message)
}

func (s *Server) recordPluginAuditEntry(ctx context.Context, p *auth.Principal, action, resourceType, resourceID, keyA, valueA, keyB, valueB, outcome, message string) error {
	if p == nil {
		return errors.New("plugin audit principal unavailable")
	}
	if strings.TrimSpace(p.WorkspaceID) == "" {
		return errors.New("plugin audit workspace unavailable")
	}
	message = secret.ScrubSecrets(message)
	now := time.Now().UTC()
	fields := map[string]string{
		"actor_type":    string(p.Kind),
		"actor_id":      firstNonEmpty(p.UserID, p.ID),
		"client_id":     p.ClientID,
		"transport":     "mcp",
		"resource_type": resourceType,
		"resource_id":   resourceID,
		"outcome":       outcome,
		keyA:            valueA,
		keyB:            valueB,
	}
	event := models.SecurityLogEvent{
		WorkspaceID: p.WorkspaceID,
		Hostname:    "server",
		Timestamp:   now,
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       firstNonEmpty(p.Email, p.Name, p.ClientID, p.ID, "system"),
		Process:     "mcp",
		Message:     message,
		Fields:      fields,
	}
	var params store.GovernanceAuditAppendParams
	var err error
	if s.services != nil && s.services.Audit != nil {
		event, params, err = s.services.Audit.PrepareGovernanceAudit(event)
	} else {
		event, params, err = audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	}
	if err != nil {
		return err
	}
	if s.store != nil {
		params.Now = now
		recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		result, err := s.store.AppendGovernanceAudit(recordCtx, params)
		if err != nil {
			return err
		}
		s.deliverToolAudit(recordCtx, event, result)
		return nil
	}
	return errors.New("governance audit store unavailable")
}

func newServerCursorKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("mcp: initialize cursor key: " + err.Error())
	}
	return key
}

func (s *Server) hasPluginResources() bool {
	s.toolsMu.RLock()
	defer s.toolsMu.RUnlock()
	return len(s.pluginResources) > 0
}

type pluginResourceCursor struct {
	Version     int    `json:"v"`
	WorkspaceID string `json:"w"`
	Subject     string `json:"s"`
	URIDigest   string `json:"u"`
	Offset      int    `json:"o"`
}

func (s *Server) sealPluginResourceCursor(p *auth.Principal, digest string, offset int) (string, error) {
	if p == nil || len(s.cursorKey) != 32 {
		return "", errInvalidCursor
	}
	payload, err := json.Marshal(pluginResourceCursor{
		Version:     pluginResourceCursorVer,
		WorkspaceID: p.WorkspaceID,
		Subject:     canonicalCursorSubject(p),
		URIDigest:   digest,
		Offset:      offset,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.cursorKey)
	mac.Write([]byte(pluginResourceCursorPrefix))
	mac.Write(payload)
	return pluginResourceCursorPrefix +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) openPluginResourceCursor(raw string, p *auth.Principal, digest string) (int, error) {
	if p == nil || len(s.cursorKey) != 32 || !strings.HasPrefix(raw, pluginResourceCursorPrefix) {
		return 0, errInvalidCursor
	}
	body, sig, ok := strings.Cut(strings.TrimPrefix(raw, pluginResourceCursorPrefix), ".")
	if !ok || body == "" || sig == "" || strings.Contains(sig, ".") {
		return 0, errInvalidCursor
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || base64.RawURLEncoding.EncodeToString(payload) != body {
		return 0, errInvalidCursor
	}
	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || len(sigBytes) != sha256.Size {
		return 0, errInvalidCursor
	}
	mac := hmac.New(sha256.New, s.cursorKey)
	mac.Write([]byte(pluginResourceCursorPrefix))
	mac.Write(payload)
	if subtle.ConstantTimeCompare(sigBytes, mac.Sum(nil)) != 1 {
		return 0, errInvalidCursor
	}
	var cur pluginResourceCursor
	if err := json.Unmarshal(payload, &cur); err != nil {
		return 0, errInvalidCursor
	}
	if cur.Version != pluginResourceCursorVer || cur.Offset < 0 {
		return 0, errInvalidCursor
	}
	if !constantTimeEqual(cur.WorkspaceID, p.WorkspaceID) ||
		!constantTimeEqual(cur.Subject, canonicalCursorSubject(p)) ||
		!constantTimeEqual(cur.URIDigest, digest) {
		return 0, errInvalidCursor
	}
	return cur.Offset, nil
}

func pluginResourceURIDigest(entries []pluginResourceEntry) string {
	h := sha256.New()
	for _, entry := range entries {
		writeLenPrefixed(h, entry.decl.URI)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func pluginResourceDescriptor(entry pluginResourceEntry) resourceDescriptor {
	return resourceDescriptor{
		URI:         entry.decl.URI,
		Name:        entry.decl.Name,
		Description: entry.decl.Description,
		MimeType:    entry.decl.MimeType,
	}
}

func pluginResourceMissingPermission(p *auth.Principal, entry pluginResourceEntry) string {
	if p == nil || p.IsCaseToken() || p.IsDelegatedGrant() {
		return "forbidden"
	}
	if entry.perm != "" && !p.HasPermission(entry.perm) {
		return entry.perm
	}
	if len(entry.anyPerms) > 0 {
		allowed := false
		for _, perm := range entry.anyPerms {
			if p.HasPermission(perm) {
				allowed = true
				break
			}
		}
		if !allowed {
			return strings.Join(entry.anyPerms, " or ")
		}
	}
	for _, perm := range entry.allPerms {
		if !p.HasPermission(perm) {
			return perm
		}
	}
	return ""
}

func (s *Server) authorizedPluginResources(p *auth.Principal) []pluginResourceEntry {
	if p == nil || p.IsCaseToken() || p.IsDelegatedGrant() {
		return nil
	}
	s.toolsMu.RLock()
	entries := append([]pluginResourceEntry(nil), s.pluginResources...)
	s.toolsMu.RUnlock()
	out := make([]pluginResourceEntry, 0, len(entries))
	for _, entry := range entries {
		if pluginResourceMissingPermission(p, entry) == "" {
			out = append(out, entry)
		}
	}
	return out
}

func parsePluginResourceListParams(raw json.RawMessage) (string, int, *rpcError) {
	var params struct {
		Meta   json.RawMessage `json:"_meta"`
		Cursor *string         `json:"cursor"`
		Limit  *int            `json:"limit"`
	}
	if err := decodeStrict(raw, &params); err != nil {
		return "", 0, invalidParamsError()
	}
	limit := defaultResourcePageSize
	if params.Limit != nil {
		if *params.Limit <= 0 {
			return "", 0, invalidParamsError()
		}
		limit = *params.Limit
		if limit > maxResourcePageSize {
			limit = maxResourcePageSize
		}
	}
	cursor := ""
	if params.Cursor != nil {
		cursor = *params.Cursor
	}
	return cursor, limit, nil
}

func pluginResourceListCursor(raw json.RawMessage) (string, bool) {
	cursor, _, rpcErr := parsePluginResourceListParams(raw)
	if rpcErr != nil {
		return "", false
	}
	return cursor, strings.HasPrefix(cursor, pluginResourceCursorPrefix)
}

func (s *Server) listPluginResources(p *auth.Principal, raw json.RawMessage, protocolVer string) (any, *rpcError) {
	cursor, limit, rpcErr := parsePluginResourceListParams(raw)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if p == nil {
		return nil, &rpcError{Code: errCodeForbidden, Message: "Forbidden"}
	}
	if p.IsDelegatedGrant() {
		return nil, &rpcError{Code: errCodeForbidden, Message: delegatedError("method not allowed")}
	}
	if p.IsCaseToken() {
		return nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage}
	}
	entries := s.authorizedPluginResources(p)
	digest := pluginResourceURIDigest(entries)
	offset, err := s.openPluginResourceCursor(cursor, p, digest)
	if err != nil || offset >= len(entries) {
		return nil, &rpcError{Code: -32602, Message: "Invalid params: invalid cursor"}
	}
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	page := make([]resourceDescriptor, 0, end-offset)
	for _, entry := range entries[offset:end] {
		page = append(page, pluginResourceDescriptor(entry))
	}
	result := map[string]any{"resources": page}
	if end < len(entries) {
		nextCursor, err := s.sealPluginResourceCursor(p, digest, end)
		if err != nil {
			return nil, &rpcError{Code: -32603, Message: "Internal error"}
		}
		result["nextCursor"] = nextCursor
	}
	if protocolVer == modernProtocolVersion {
		result["resultType"] = "complete"
		result["ttlMs"] = 0
		result["cacheScope"] = "private"
	}
	return result, nil
}

func (s *Server) appendPluginResources(result any, p *auth.Principal, raw json.RawMessage, protocolVer string) (any, *rpcError) {
	resultMap, ok := result.(map[string]any)
	if !ok {
		return result, nil
	}
	if _, hasNext := resultMap["nextCursor"]; hasNext {
		return result, nil
	}
	_, limit, rpcErr := parsePluginResourceListParams(raw)
	if rpcErr != nil {
		return nil, rpcErr
	}
	resources, _ := resultMap["resources"].([]resourceDescriptor)
	remaining := limit - len(resources)
	if remaining < 0 {
		remaining = 0
	}
	entries := s.authorizedPluginResources(p)
	if len(entries) == 0 {
		return result, nil
	}
	appendCount := remaining
	if appendCount > len(entries) {
		appendCount = len(entries)
	}
	page := append(resources, make([]resourceDescriptor, 0, appendCount)...)
	for _, entry := range entries[:appendCount] {
		page = append(page, pluginResourceDescriptor(entry))
	}
	resultMap["resources"] = page
	if len(entries) > remaining {
		digest := pluginResourceURIDigest(entries)
		nextCursor, err := s.sealPluginResourceCursor(p, digest, remaining)
		if err != nil {
			return nil, &rpcError{Code: -32603, Message: "Internal error"}
		}
		resultMap["nextCursor"] = nextCursor
	}
	if protocolVer == modernProtocolVersion {
		resultMap["resultType"] = "complete"
		resultMap["ttlMs"] = 0
		resultMap["cacheScope"] = "private"
	}
	return resultMap, nil
}

func isPluginResourceRead(raw json.RawMessage) bool {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return false
	}
	return strings.HasPrefix(params.URI, pluginResourceURIPrefix)
}

func (s *Server) lookupPluginResource(uri string) (pluginResourceEntry, bool) {
	s.toolsMu.RLock()
	defer s.toolsMu.RUnlock()
	for _, entry := range s.pluginResources {
		if entry.decl.URI == uri {
			return entry, true
		}
	}
	return pluginResourceEntry{}, false
}

func (s *Server) recordPluginResourceFailure(ctx context.Context, entry pluginResourceEntry, p *auth.Principal, message string) {
	if p == nil || strings.TrimSpace(p.WorkspaceID) == "" {
		return
	}
	if err := s.recordPluginAuditEntry(ctx, p, "plugin.resource.read", "plugin_resource", entry.decl.URI, "plugin", entry.pluginName, "resource", entry.decl.URI, "failure", message); err != nil {
		log.Printf("mcp: record plugin resource audit failed: %s", secret.ScrubSecrets(err.Error()))
	}
}

func (s *Server) readPluginResource(ctx context.Context, p *auth.Principal, raw json.RawMessage, protocolVer string, reqID json.RawMessage) (any, *rpcError) {
	if p.IsDelegatedGrant() {
		return nil, s.denyDelegatedRPC(ctx, p, "resources/read", "plugin resource not allowed")
	}
	var params struct {
		Meta    json.RawMessage `json:"_meta"`
		URI     string          `json:"uri"`
		Detail  string          `json:"detail"`
		Compact *bool           `json:"compact"`
	}
	if err := decodeStrict(raw, &params); err != nil {
		return nil, invalidParamsError()
	}
	if p == nil {
		return nil, &rpcError{Code: errCodeForbidden, Message: "Forbidden"}
	}
	if p.IsCaseToken() {
		return nil, &rpcError{Code: errCodeForbidden, Message: caseTokenForbiddenMessage}
	}
	entry, ok := s.lookupPluginResource(params.URI)
	if !ok {
		return nil, invalidResourceURIError()
	}
	if missing := pluginResourceMissingPermission(p, entry); missing != "" {
		s.recordPluginResourceFailure(ctx, entry, p, "forbidden: missing permission "+missing)
		return nil, forbiddenPermissionError(missing)
	}
	payload := map[string]any{
		"resource_uri": entry.decl.URI,
		"plugin":       entry.pluginName,
		"name":         entry.decl.Name,
		"description":  entry.decl.Description,
		"mime_type":    entry.decl.MimeType,
	}
	scrubbed := pluginhost.ScrubJSONValue(payload)
	data, err := json.Marshal(scrubbed)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	if len(data) > pluginhost.MaxMCPResponseBytes {
		s.recordPluginResourceFailure(ctx, entry, p, "plugin resource response exceeds 512 KiB limit")
		return nil, &rpcError{Code: errCodeLimitExceeded, Message: "plugin resource response exceeds 512 KiB limit"}
	}
	if err := s.recordPluginAuditEntry(ctx, p, "plugin.resource.read", "plugin_resource", entry.decl.URI, "plugin", entry.pluginName, "resource", entry.decl.URI, "success", "plugin resource read succeeded"); err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	result := map[string]any{
		"contents": []map[string]any{{
			"uri":      entry.decl.URI,
			"mimeType": entry.decl.MimeType,
			"text":     string(data),
		}},
	}
	if protocolVer == modernProtocolVersion {
		result["resultType"] = "complete"
	}
	return result, nil
}
