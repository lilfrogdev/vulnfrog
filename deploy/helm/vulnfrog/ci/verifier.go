package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var requiredChartFiles = []string{
	"Chart.yaml",
	".helmignore",
	"README.md",
	"values.yaml",
	"values.schema.json",
	"values-ebpf.yaml",
	"ci/posture-values.yaml",
	"ci/ebpf-values.yaml",
	"ci/verify_manifests.py",
	"templates/_helpers.tpl",
	"templates/NOTES.txt",
	"templates/server-statefulset.yaml",
	"templates/server-service.yaml",
	"templates/server-headless-service.yaml",
	"templates/server-configmap.yaml",
	"templates/agent-daemonset.yaml",
	"templates/agent-configmap.yaml",
	"templates/k8s-collector-rbac.yaml",
	"templates/networkpolicy-server.yaml",
	"templates/networkpolicy-agent.yaml",
	"templates/tests/readiness.yaml",
}

var forbiddenSocketStrings = []string{
	"docker.sock",
	"/var/run/docker.sock",
	"/run/containerd",
	"containerd.sock",
	"/run/crio",
	"crio.sock",
	"/var/run/podman",
	"/run/podman",
	"podman.sock",
}

var forbiddenAgentEnv = map[string]bool{
	"VULNFROG_ENROLL_TOKEN":     true,
	"VULNFROG_ENROLLMENT_TOKEN": true,
	"VULNFROG_AGENT_TOKEN":      true,
}

type hostMountExpectation struct {
	paths []string
	kind  string
}

var expectedHostMounts = map[string]hostMountExpectation{
	"/host/etc/os-release":       {paths: []string{"/etc/os-release", "/usr/lib/os-release"}, kind: "File"},
	"/host/var/lib/dpkg/status":  {paths: []string{"/var/lib/dpkg/status"}, kind: "File"},
	"/host/lib/apk/db/installed": {paths: []string{"/lib/apk/db/installed"}, kind: "File"},
	"/sys/kernel/btf/vmlinux":    {paths: []string{"/sys/kernel/btf/vmlinux"}, kind: "File"},
	"/sys/kernel/tracing":        {paths: []string{"/sys/kernel/tracing"}, kind: "Directory"},
}

const (
	userID              = 65532
	serverContainerPort = 8080
)

var serverArgs = []string{"--config", "/etc/vulnfrog/server.yaml"}

var nodeTokenPathRe = regexp.MustCompile(`^/(var/lib/vulnfrog|var/lib/vulnfrog-agent|etc/vulnfrog|run/vulnfrog)/[A-Za-z0-9._-]+$`)
var agentServerURLRe = regexp.MustCompile(`^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^\s?#]*)?$`)
var serverBaseURLRe = regexp.MustCompile(`^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)
var dataDirRe = regexp.MustCompile(`^/data(/[A-Za-z0-9._-]+)*$`)
var clickhouseURLRe = regexp.MustCompile(`^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^\s?#]*)?$`)
var goDurationPartRe = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)`)
var checksumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

var goDurationUnitsSec = map[string]float64{
	"ns": 1e-9,
	"us": 1e-6,
	"µs": 1e-6,
	"ms": 1e-3,
	"s":  1.0,
	"m":  60.0,
	"h":  3600.0,
}

var logStoreDrivers = []string{"parquet", "s3_parquet", "clickhouse"}

var npRequiredMatchLabels = map[string]bool{
	"app.kubernetes.io/name":      true,
	"app.kubernetes.io/instance":  true,
	"app.kubernetes.io/component": true,
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true
	}
	return 0, false
}

func asNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

func isIntValue(v any) bool {
	switch v.(type) {
	case int, int64, uint64:
		return true
	}
	return false
}

func normalizeYAML(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			key := fmt.Sprint(k)
			if s, ok := k.(string); ok {
				key = s
			}
			out[key] = normalizeYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeYAML(val)
		}
		return out
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return x
	case time.Time:
		return x.Format(time.RFC3339)
	default:
		return v
	}
}

func normalizeJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeJSON(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeJSON(val)
		}
		return out
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i, err := strconv.Atoi(s); err == nil {
				return i
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return s
	default:
		return v
	}
}

func loadYamlAll(text string) ([]any, error) {
	dec := yaml.NewDecoder(strings.NewReader(text))
	var docs []any
	for {
		var raw any
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("YAML parse failed: %v", err)
		}
		if raw == nil {
			continue
		}
		norm := normalizeYAML(raw)
		if norm == nil {
			continue
		}
		docs = append(docs, norm)
	}
	return docs, nil
}

func loadYamlOne(text, source string) (map[string]any, error) {
	docs, err := loadYamlAll(text)
	if err != nil {
		return nil, err
	}
	if len(docs) != 1 {
		return nil, fmt.Errorf("%s: expected exactly one YAML document, got %d", source, len(docs))
	}
	m, ok := docs[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: expected a YAML mapping at the top level", source)
	}
	return m, nil
}

func loadJSONMap(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	m, ok := normalizeJSON(raw).(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return m, nil
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCopy(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCopy(val)
		}
		return out
	default:
		return v
	}
}

func deepCopyMap(v map[string]any) map[string]any {
	return deepCopy(v).(map[string]any)
}

func deepMerge(base, override any) any {
	bm, bok := base.(map[string]any)
	om, ook := override.(map[string]any)
	if bok && ook {
		out := deepCopyMap(bm)
		for k, v := range om {
			if existing, ok := out[k]; ok {
				out[k] = deepMerge(existing, v)
			} else {
				out[k] = deepCopy(v)
			}
		}
		return out
	}
	return deepCopy(override)
}

func coalesceHelmNulls(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if val == nil {
				continue
			}
			out[k] = coalesceHelmNulls(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = coalesceHelmNulls(val)
		}
		return out
	default:
		return v
	}
}

func jsonTypeOK(v any, expected string) bool {
	switch expected {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		return isIntValue(v)
	case "number":
		_, ok := asNumber(v)
		return ok
	case "null":
		return v == nil
	}
	return true
}

func sameJSONValue(a, b any) bool {
	ab, aok := a.(bool)
	bb, bok := b.(bool)
	if aok || bok {
		return aok && bok && ab == bb
	}
	an, aok := asNumber(a)
	bn, bok := asNumber(b)
	if aok && bok {
		return an == bn
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			other, ok := bv[k]
			if !ok || !sameJSONValue(v, other) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !sameJSONValue(av[i], bv[i]) {
				return false
			}
		}
		return true
	}
	return a == b
}

func validateSchema(instance any, schema any, root any, path string) []string {
	var errs []string
	sm, ok := schema.(map[string]any)
	if !ok {
		return nil
	}
	if ref, ok := sm["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "#/") {
			return []string{fmt.Sprintf("%s: unsupported $ref %q", path, ref)}
		}
		target := root
		for _, part := range strings.Split(ref[2:], "/") {
			tm, ok := target.(map[string]any)
			if !ok {
				return []string{fmt.Sprintf("%s: unresolved $ref %q", path, ref)}
			}
			target = tm[part]
		}
		return validateSchema(instance, target, root, path)
	}
	if anyOf, ok := sm["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if len(validateSchema(instance, sub, root, path)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, fmt.Sprintf("%s: does not satisfy anyOf", path))
		}
	}
	if expected, ok := sm["type"]; ok {
		list := []any{expected}
		if l, ok := expected.([]any); ok {
			list = l
		}
		valid := false
		for _, item := range list {
			if s, ok := item.(string); ok && jsonTypeOK(instance, s) {
				valid = true
				break
			}
		}
		if !valid {
			errs = append(errs, fmt.Sprintf("%s: expected type %v, got %s", path, expected, typeName(instance)))
			return errs
		}
	}
	if c, ok := sm["const"]; ok {
		if !sameJSONValue(instance, c) {
			errs = append(errs, fmt.Sprintf("%s: must equal %v, got %v", path, c, instance))
		}
	}
	if enum, ok := sm["enum"].([]any); ok {
		matched := false
		for _, item := range enum {
			if sameJSONValue(instance, item) {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, fmt.Sprintf("%s: must be one of %v, got %v", path, enum, instance))
		}
	}
	if notSchema, ok := sm["not"]; ok {
		if len(validateSchema(instance, notSchema, root, path)) == 0 {
			errs = append(errs, fmt.Sprintf("%s: must not match forbidden schema", path))
		}
	}
	if s, ok := instance.(string); ok {
		if minLen, ok := asNumber(sm["minLength"]); ok && float64(utf8.RuneCountInString(s)) < minLen {
			errs = append(errs, fmt.Sprintf("%s: length %d < minLength %v", path, utf8.RuneCountInString(s), minLen))
		}
		if pattern, ok := sm["pattern"].(string); ok {
			re, err := regexp.Compile(pattern)
			if err == nil && !re.MatchString(s) {
				errs = append(errs, fmt.Sprintf("%s: %q does not match pattern %q", path, s, pattern))
			}
		}
	}
	if n, ok := asNumber(instance); ok {
		if _, isBool := instance.(bool); !isBool {
			if minimum, ok := asNumber(sm["minimum"]); ok && n < minimum {
				errs = append(errs, fmt.Sprintf("%s: %v < minimum %v", path, n, minimum))
			}
			if maximum, ok := asNumber(sm["maximum"]); ok && n > maximum {
				errs = append(errs, fmt.Sprintf("%s: %v > maximum %v", path, n, maximum))
			}
		}
	}
	if m, ok := instance.(map[string]any); ok {
		if req, ok := sm["required"].([]any); ok {
			for _, r := range req {
				key, _ := r.(string)
				if _, ok := m[key]; !ok {
					errs = append(errs, fmt.Sprintf("%s: missing required property %q", path, key))
				}
			}
		}
		props, _ := sm["properties"].(map[string]any)
		for key, val := range m {
			if prop, ok := props[key]; ok {
				errs = append(errs, validateSchema(val, prop, root, path+"."+key)...)
			} else {
				addl, present := sm["additionalProperties"]
				if !present {
					continue
				}
				if b, ok := addl.(bool); ok && !b {
					errs = append(errs, fmt.Sprintf("%s: additional property %q is not allowed", path, key))
				} else if _, ok := addl.(map[string]any); ok {
					errs = append(errs, validateSchema(val, addl, root, path+"."+key)...)
				}
			}
		}
	}
	if l, ok := instance.([]any); ok {
		if items, ok := sm["items"].(map[string]any); ok {
			for i, item := range l {
				errs = append(errs, validateSchema(item, items, root, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	if allOf, ok := sm["allOf"].([]any); ok {
		for _, sub := range allOf {
			errs = append(errs, validateSchema(instance, sub, root, path)...)
		}
	}
	if ifSchema, ok := sm["if"]; ok {
		if len(validateSchema(instance, ifSchema, root, path)) == 0 {
			if thenSchema, ok := sm["then"]; ok {
				errs = append(errs, validateSchema(instance, thenSchema, root, path)...)
			}
		} else if elseSchema, ok := sm["else"]; ok {
			errs = append(errs, validateSchema(instance, elseSchema, root, path)...)
		}
	}
	return errs
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case int, int64:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case []any:
		return "list"
	case map[string]any:
		return "dict"
	}
	return fmt.Sprintf("%T", v)
}

func parseGoDurationSeconds(raw any) (float64, bool) {
	s, ok := raw.(string)
	if !ok || s == "" {
		return 0, false
	}
	pos := 0
	total := 0.0
	for pos < len(s) {
		loc := goDurationPartRe.FindStringSubmatchIndex(s[pos:])
		if loc == nil || loc[0] != 0 {
			return 0, false
		}
		num, err := strconv.ParseFloat(s[pos+loc[2]:pos+loc[3]], 64)
		if err != nil {
			return 0, false
		}
		unit := s[pos+loc[4] : pos+loc[5]]
		total += num * goDurationUnitsSec[unit]
		pos += loc[1]
	}
	return total, true
}

func validHTTPEndpointURL(raw any) bool {
	s, ok := raw.(string)
	if !ok || s == "" {
		return false
	}
	if !clickhouseURLRe.MatchString(s) {
		return false
	}
	if strings.ContainsAny(s, "@?#") || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	hostport := strings.SplitN(strings.SplitN(s, "://", 2)[1], "/", 2)[0]
	if strings.Contains(hostport, ":") {
		parts := strings.Split(hostport, ":")
		port, err := strconv.Atoi(parts[len(parts)-1])
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func validNodeTokenPath(path any) bool {
	s, ok := path.(string)
	if !ok || !nodeTokenPathRe.MatchString(s) {
		return false
	}
	if strings.Contains(s, "..") || strings.HasSuffix(s, "/.") {
		return false
	}
	return true
}

func validDataDir(path any) bool {
	s, ok := path.(string)
	if !ok || !dataDirRe.MatchString(s) {
		return false
	}
	return !strings.Contains(s, "..")
}

func validAgentServerURL(raw any) bool {
	s, ok := raw.(string)
	if !ok || !agentServerURLRe.MatchString(s) {
		return false
	}
	if strings.ContainsAny(s, "@?#") || strings.ContainsAny(s, " \t\r\n") || strings.Contains(s, "..") {
		return false
	}
	authority := strings.SplitN(strings.TrimPrefix(s, "https://"), "/", 2)[0]
	if strings.Contains(authority, ":") {
		parts := strings.Split(authority, ":")
		portText := parts[len(parts)-1]
		if portText == "" {
			return false
		}
		for _, ch := range portText {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func validServerBaseURL(raw any) bool {
	s, ok := raw.(string)
	if !ok || !serverBaseURLRe.MatchString(s) {
		return false
	}
	if strings.ContainsAny(s, "@?#") || strings.ContainsAny(s, " \t\r\n") || strings.Contains(s, "..") {
		return false
	}
	authority := strings.SplitN(strings.SplitN(s, "://", 2)[1], "/", 2)[0]
	if strings.Contains(authority, ":") {
		parts := strings.Split(authority, ":")
		portText := parts[len(parts)-1]
		if portText == "" {
			return false
		}
		for _, ch := range portText {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func npMatchLabels(selector any, where string, errors *[]string, exact bool, requiredKeys []string) map[string]any {
	sm, ok := selector.(map[string]any)
	if !ok {
		*errors = append(*errors, fmt.Sprintf("%s: selector must be a mapping", where))
		return nil
	}
	if _, ok := sm["matchExpressions"]; ok {
		*errors = append(*errors, fmt.Sprintf("%s: matchExpressions is forbidden", where))
	}
	_, hasML := sm["matchLabels"]
	extra := false
	for k := range sm {
		if k != "matchLabels" && k != "matchExpressions" {
			extra = true
		}
	}
	if !hasML || extra {
		*errors = append(*errors, fmt.Sprintf("%s: selector must contain only matchLabels", where))
	}
	ml, ok := sm["matchLabels"].(map[string]any)
	if !ok || len(ml) == 0 {
		*errors = append(*errors, fmt.Sprintf("%s: matchLabels must be a non-empty mapping", where))
		return nil
	}
	for k, v := range ml {
		sv, ok := v.(string)
		if k == "" || !ok || sv == "" {
			*errors = append(*errors, fmt.Sprintf("%s: matchLabels keys and values must be non-empty strings", where))
			return nil
		}
	}
	if exact {
		if len(ml) != len(npRequiredMatchLabels) {
			*errors = append(*errors, fmt.Sprintf("%s: matchLabels must be exactly %v", where, sortedKeys(npRequiredMatchLabels)))
		} else {
			for k := range ml {
				if !npRequiredMatchLabels[k] {
					*errors = append(*errors, fmt.Sprintf("%s: matchLabels must be exactly %v", where, sortedKeys(npRequiredMatchLabels)))
					break
				}
			}
		}
	} else if requiredKeys != nil {
		var missing []string
		for _, k := range requiredKeys {
			if _, ok := ml[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			*errors = append(*errors, fmt.Sprintf("%s: matchLabels missing required keys %v", where, missing))
		}
	}
	return ml
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func setPath(root map[string]any, value any, keys ...string) {
	m := root
	for _, k := range keys[:len(keys)-1] {
		m = m[k].(map[string]any)
	}
	m[keys[len(keys)-1]] = value
}

func delPath(root map[string]any, keys ...string) {
	m := root
	for _, k := range keys[:len(keys)-1] {
		m = m[k].(map[string]any)
	}
	delete(m, keys[len(keys)-1])
}

func checkChartDir(chartDir string) []string {
	var errors []string
	for _, rel := range requiredChartFiles {
		path := filepath.Join(chartDir, rel)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			errors = append(errors, fmt.Sprintf("missing required chart file: %s", rel))
		} else if info.Size() == 0 {
			errors = append(errors, fmt.Sprintf("chart file is empty: %s", rel))
		}
	}
	if len(errors) > 0 {
		return errors
	}
	chartText, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		return append(errors, err.Error())
	}
	chart, err := loadYamlOne(string(chartText), "Chart.yaml")
	if err != nil {
		return append(errors, err.Error())
	}
	if chart["apiVersion"] != "v2" {
		errors = append(errors, "Chart.yaml: apiVersion must be v2")
	}
	if chart["name"] != "vulnfrog" {
		errors = append(errors, "Chart.yaml: name must be vulnfrog")
	}
	if chart["type"] != "application" {
		errors = append(errors, "Chart.yaml: type must be application")
	}
	if chart["version"] != "0.7.0" {
		errors = append(errors, "Chart.yaml: version must be 0.7.0")
	}
	if fmt.Sprintf("%v", chart["appVersion"]) != "0.22.0" {
		errors = append(errors, "Chart.yaml: appVersion must be 0.22.0")
	}
	valuesText, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		return append(errors, err.Error())
	}
	values, err := loadYamlOne(string(valuesText), "values.yaml")
	if err != nil {
		return append(errors, err.Error())
	}
	valuesEbpfText, err := os.ReadFile(filepath.Join(chartDir, "values-ebpf.yaml"))
	if err != nil {
		return append(errors, err.Error())
	}
	valuesEbpf, err := loadYamlOne(string(valuesEbpfText), "values-ebpf.yaml")
	if err != nil {
		return append(errors, err.Error())
	}
	postureText, err := os.ReadFile(filepath.Join(chartDir, "ci/posture-values.yaml"))
	if err != nil {
		return append(errors, err.Error())
	}
	posture, err := loadYamlOne(string(postureText), "ci/posture-values.yaml")
	if err != nil {
		return append(errors, err.Error())
	}
	ebpfText, err := os.ReadFile(filepath.Join(chartDir, "ci/ebpf-values.yaml"))
	if err != nil {
		return append(errors, err.Error())
	}
	ebpf, err := loadYamlOne(string(ebpfText), "ci/ebpf-values.yaml")
	if err != nil {
		return append(errors, err.Error())
	}
	schemaText, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	if err != nil {
		return append(errors, err.Error())
	}
	schema, err := loadJSONMap(schemaText)
	if err != nil {
		return append(errors, err.Error())
	}
	if schema["additionalProperties"] != false {
		errors = append(errors, "values.schema.json: top-level additionalProperties must be false")
	}
	server := asMap(posture["server"])
	defaults := deepMerge(values, map[string]any{"server": map[string]any{
		"existingSecret": server["existingSecret"],
		"tls":            map[string]any{"existingSecret": asMap(server["tls"])["existingSecret"]},
	}}).(map[string]any)
	defaultEbpf := asMap(asMap(defaults["agent"])["ebpf"])
	if defaultEbpf["enabled"] != true {
		errors = append(errors, "values.yaml: agent.ebpf.enabled must default to true")
	}
	if asMap(defaultEbpf["seccompProfile"])["type"] != "RuntimeDefault" {
		errors = append(errors, "values.yaml: agent.ebpf.seccompProfile.type must default to RuntimeDefault")
	}
	mergedPosture := deepMerge(values, posture).(map[string]any)
	if asMap(asMap(mergedPosture["agent"])["ebpf"])["enabled"] != false {
		errors = append(errors, "ci/posture-values.yaml must disable agent.ebpf.enabled")
	}
	mergedEbpf := deepMerge(deepMerge(values, ebpf), valuesEbpf).(map[string]any)
	mergedEbpf["server"] = deepMerge(mergedEbpf["server"], posture["server"])
	for _, cand := range []struct {
		label string
		value map[string]any
	}{
		{"values+required server secrets", defaults},
		{"values+posture", mergedPosture},
		{"values+ebpf-values+ci/ebpf-values", mergedEbpf},
	} {
		errs := validateSchema(cand.value, schema, schema, "$")
		if len(errs) > 0 {
			errors = append(errors, fmt.Sprintf("schema rejected valid %s: %s", cand.label, errs[0]))
		}
	}
	type mutation struct {
		label string
		fn    func(map[string]any)
	}
	negativeCases := []mutation{
		{"server.replicas != 1", func(v map[string]any) { setPath(v, 2, "server", "replicas") }},
		{"credential-bearing server.baseURL", func(v map[string]any) {
			setPath(v, "https://user:pass@example.com", "server", "baseURL")
		}},
		{"query-bearing server.baseURL", func(v map[string]any) {
			setPath(v, "https://example.com?token=1", "server", "baseURL")
		}},
		{"fragment-bearing server.baseURL", func(v map[string]any) {
			setPath(v, "https://example.com#frag", "server", "baseURL")
		}},
		{"path-bearing server.baseURL", func(v map[string]any) {
			setPath(v, "https://example.com/path", "server", "baseURL")
		}},
		{"plaintext server.baseURL with manual TLS", func(v map[string]any) {
			setPath(v, "http://example.com", "server", "baseURL")
		}},
		{"server.enabled with empty existingSecret", func(v map[string]any) {
			setPath(v, "", "server", "existingSecret")
		}},
		{"tls manual with empty existingSecret", func(v map[string]any) {
			setPath(v, "", "server", "tls", "existingSecret")
		}},
		{"unknown tls mode", func(v map[string]any) { setPath(v, "acme", "server", "tls", "mode") }},
		{"public service type", func(v map[string]any) {
			setPath(v, "LoadBalancer", "server", "service", "type")
		}},
		{"unknown agent mode", func(v map[string]any) { setPath(v, "full", "agent", "mode") }},
		{"empty nodeTokenPath", func(v map[string]any) {
			setPath(v, "", "agent", "credentials", "nodeTokenPath")
		}},
		{"relative nodeTokenPath", func(v map[string]any) {
			setPath(v, "agent.token", "agent", "credentials", "nodeTokenPath")
		}},
		{"root nodeTokenPath", func(v map[string]any) {
			setPath(v, "/", "agent", "credentials", "nodeTokenPath")
		}},
		{"root-level nodeTokenPath file", func(v map[string]any) {
			setPath(v, "/agent.token", "agent", "credentials", "nodeTokenPath")
		}},
		{"trailing slash nodeTokenPath", func(v map[string]any) {
			setPath(v, "/var/lib/vulnfrog/", "agent", "credentials", "nodeTokenPath")
		}},
		{"extra credential field", func(v map[string]any) {
			setPath(v, "shared", "agent", "credentials", "enrollmentToken")
		}},
		{"agent logs enabled", func(v map[string]any) { setPath(v, true, "agent", "logs", "enabled") }},
		{"arbitrary osReleasePath", func(v map[string]any) {
			setPath(v, "/etc/shadow", "agent", "hostMounts", "osReleasePath")
		}},
		{"arbitrary dpkgStatusPath", func(v map[string]any) {
			setPath(v, "/etc/passwd", "agent", "hostMounts", "dpkgStatusPath")
		}},
		{"arbitrary apkInstalledPath", func(v map[string]any) {
			setPath(v, "/var/lib/dpkg/status", "agent", "hostMounts", "apkInstalledPath")
		}},
		{"non-linux nodeSelector", func(v map[string]any) {
			setPath(v, "windows", "agent", "nodeSelector", "kubernetes.io/os")
		}},
		{"missing linux nodeSelector", func(v map[string]any) {
			setPath(v, map[string]any{}, "agent", "nodeSelector")
		}},
		{"http agent serverURL", func(v map[string]any) {
			setPath(v, "http://vulnfrog.internal", "agent", "serverURL")
		}},
		{"credential-bearing agent serverURL", func(v map[string]any) {
			setPath(v, "https://user:pass@vulnfrog.internal", "agent", "serverURL")
		}},
		{"query-bearing agent serverURL", func(v map[string]any) {
			setPath(v, "https://vulnfrog.internal?token=x", "agent", "serverURL")
		}},
		{"fragment-bearing agent serverURL", func(v map[string]any) {
			setPath(v, "https://vulnfrog.internal#frag", "agent", "serverURL")
		}},
		{"whitespace agent serverURL", func(v map[string]any) {
			setPath(v, "https://vulnfrog.internal/a b", "agent", "serverURL")
		}},
		{"empty agent serverURL with server disabled", func(v map[string]any) {
			setPath(v, false, "server", "enabled")
		}},
		{"empty agent serverURL with tls off", func(v map[string]any) {
			setPath(v, "off", "server", "tls", "mode")
		}},
		{"nodeTokenPath /etc/shadow", func(v map[string]any) {
			setPath(v, "/etc/shadow", "agent", "credentials", "nodeTokenPath")
		}},
		{"nodeTokenPath /root/.ssh/id_rsa", func(v map[string]any) {
			setPath(v, "/root/.ssh/id_rsa", "agent", "credentials", "nodeTokenPath")
		}},
		{"nodeTokenPath traversal", func(v map[string]any) {
			setPath(v, "/var/lib/vulnfrog/../etc/shadow", "agent", "credentials", "nodeTokenPath")
		}},
		{"nodeTokenPath parent segment", func(v map[string]any) {
			setPath(v, "/var/lib/vulnfrog/..", "agent", "credentials", "nodeTokenPath")
		}},
		{"Unconfined seccomp", func(v map[string]any) {
			setPath(v, true, "agent", "ebpf", "enabled")
			setPath(v, "Unconfined", "agent", "ebpf", "seccompProfile", "type")
		}},
		{"Localhost seccomp without profile", func(v map[string]any) {
			setPath(v, true, "agent", "ebpf", "enabled")
			setPath(v, "Localhost", "agent", "ebpf", "seccompProfile", "type")
			setPath(v, "", "agent", "ebpf", "seccompProfile", "localhostProfile")
		}},
		{"server.logStore.dir /tmp/logs", func(v map[string]any) {
			setPath(v, "/tmp/logs", "server", "logStore", "dir")
		}},
		{"server.logStore.dir traversal", func(v map[string]any) {
			setPath(v, "/data/../etc", "server", "logStore", "dir")
		}},
		{"s3_parquet missing bucket", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-s3", "server", "logStore", "s3", "existingSecret")
		}},
		{"s3_parquet missing existingSecret", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
		}},
		{"s3_parquet inline plaintext accessKey", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "vulnfrog-s3", "server", "logStore", "s3", "existingSecret")
			setPath(v, "plaintext-access-key", "server", "logStore", "s3", "accessKey")
		}},
		{"s3_parquet inline plaintext secretKey", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "vulnfrog-s3", "server", "logStore", "s3", "existingSecret")
			setPath(v, "plaintext-secret-key", "server", "logStore", "s3", "secretKey")
		}},
		{"s3.timeout below 5s", func(v map[string]any) {
			setPath(v, "4s", "server", "logStore", "s3", "timeout")
		}},
		{"s3.timeout above 120s", func(v map[string]any) {
			setPath(v, "121s", "server", "logStore", "s3", "timeout")
		}},
		{"s3.reconcileInterval below 5s", func(v map[string]any) {
			setPath(v, "4s", "server", "logStore", "s3", "reconcileInterval")
		}},
		{"s3.reconcileInterval above 300s", func(v map[string]any) {
			setPath(v, "301s", "server", "logStore", "s3", "reconcileInterval")
		}},
		{"s3.passBudget below 1s", func(v map[string]any) {
			setPath(v, "0s", "server", "logStore", "s3", "passBudget")
		}},
		{"s3.passBudget above 60s", func(v map[string]any) {
			setPath(v, "61s", "server", "logStore", "s3", "passBudget")
		}},
		{"clickhouse missing url", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
		}},
		{"clickhouse credential-bearing url", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://user:pass@clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
		}},
		{"clickhouse timeout 1s", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
			setPath(v, "1s", "server", "logStore", "clickhouse", "timeout")
		}},
		{"clickhouse timeout above 120s", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
			setPath(v, "121s", "server", "logStore", "clickhouse", "timeout")
		}},
		{"clickhouse inline plaintext user", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
			setPath(v, "plaintext-user", "server", "logStore", "clickhouse", "user")
		}},
		{"clickhouse inline plaintext password", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
			setPath(v, "plaintext-password", "server", "logStore", "clickhouse", "password")
		}},
		{"s3 endpoint malformed port", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "s3-creds", "server", "logStore", "s3", "existingSecret")
			setPath(v, "https://s3.example.com:bad", "server", "logStore", "s3", "endpoint")
		}},
		{"s3 endpoint port 0", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "s3-creds", "server", "logStore", "s3", "existingSecret")
			setPath(v, "https://s3.example.com:0", "server", "logStore", "s3", "endpoint")
		}},
		{"s3 endpoint port 65536", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "s3-creds", "server", "logStore", "s3", "existingSecret")
			setPath(v, "https://s3.example.com:65536", "server", "logStore", "s3", "endpoint")
		}},
		{"s3 whitespace-only bucket", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "   ", "server", "logStore", "s3", "bucket")
			setPath(v, "s3-creds", "server", "logStore", "s3", "existingSecret")
		}},
		{"s3 whitespace-only existingSecret", func(v map[string]any) {
			setPath(v, "s3_parquet", "server", "logStore", "driver")
			setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
			setPath(v, "   ", "server", "logStore", "s3", "existingSecret")
		}},
		{"clickhouse url malformed port", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:bad", "server", "logStore", "clickhouse", "url")
		}},
		{"clickhouse url port 0", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:0", "server", "logStore", "clickhouse", "url")
		}},
		{"clickhouse url port 65536", func(v map[string]any) {
			setPath(v, "clickhouse", "server", "logStore", "driver")
			setPath(v, "https://clickhouse.example.com:65536", "server", "logStore", "clickhouse", "url")
		}},
		{"k8sCollector default serviceAccount name", func(v map[string]any) {
			setPath(v, "default", "k8sCollector", "serviceAccount", "name")
		}},
		{"k8sCollector invalid serviceAccount name", func(v map[string]any) {
			setPath(v, "Bad_Name", "k8sCollector", "serviceAccount", "name")
		}},
		{"k8sCollector whitespace serviceAccount name", func(v map[string]any) {
			setPath(v, "   ", "k8sCollector", "serviceAccount", "name")
		}},
		{"k8sCollector extra property", func(v map[string]any) {
			setPath(v, "kube-system", "k8sCollector", "namespace")
		}},
		{"k8sCollector enabled existing SA with empty name", func(v map[string]any) {
			setPath(v, true, "k8sCollector", "enabled")
			setPath(v, false, "k8sCollector", "serviceAccount", "create")
			setPath(v, "", "k8sCollector", "serviceAccount", "name")
		}},
		{"k8sCollector enabled existing SA named default", func(v map[string]any) {
			setPath(v, true, "k8sCollector", "enabled")
			setPath(v, false, "k8sCollector", "serviceAccount", "create")
			setPath(v, "default", "k8sCollector", "serviceAccount", "name")
		}},
		{"agent podEnrichment non-boolean enabled", func(v map[string]any) {
			setPath(v, "true", "agent", "podEnrichment", "enabled")
		}},
		{"agent podEnrichment extra property", func(v map[string]any) {
			setPath(v, []any{"metadata.name"}, "agent", "podEnrichment", "fields")
		}},
	}
	tlsBadValues := []struct {
		label string
		value any
	}{
		{"1.1", "1.1"},
		{"1.0", "1.0"},
		{"empty string", ""},
		{"numeric float 1.3", 1.3},
		{"boolean True", true},
		{"boolean False", false},
	}
	for _, section := range []string{"server", "agent"} {
		keys := []string{"minVersion"}
		if section == "server" {
			keys = append(keys, "outboundMinVersion")
		}
		for _, key := range keys {
			for _, bad := range tlsBadValues {
				sec := section
				tlsKey := key
				value := bad.value
				negativeCases = append(negativeCases, mutation{
					fmt.Sprintf("%s.tls.%s = %s", section, key, bad.label),
					func(v map[string]any) { setPath(v, value, sec, "tls", tlsKey) },
				})
			}
		}
	}
	mutateValid := func(fn func(map[string]any)) map[string]any {
		candidate := deepCopyMap(mergedPosture)
		fn(candidate)
		return candidate
	}
	for _, nc := range negativeCases {
		errs := validateSchema(mutateValid(nc.fn), schema, schema, "$")
		if len(errs) == 0 {
			errors = append(errors, fmt.Sprintf("values.schema.json failed to reject: %s", nc.label))
		}
	}
	omittedTLSCases := []struct {
		label string
		fn    func(map[string]any)
	}{
		{"server.tls.minVersion", func(v map[string]any) { delPath(v, "server", "tls", "minVersion") }},
		{"server.tls.outboundMinVersion", func(v map[string]any) { delPath(v, "server", "tls", "outboundMinVersion") }},
		{"agent.tls.minVersion", func(v map[string]any) { delPath(v, "agent", "tls", "minVersion") }},
		{"agent.tls", func(v map[string]any) { delPath(v, "agent", "tls") }},
	}
	for _, oc := range omittedTLSCases {
		if len(validateSchema(mutateValid(oc.fn), schema, schema, "$")) > 0 {
			errors = append(errors, fmt.Sprintf("values.schema.json rejected omitted %s", oc.label))
		}
	}
	coalescedTLSCases := []struct {
		label     string
		clear     func(map[string]any)
		isOmitted func(map[string]any) bool
	}{
		{"server.tls.minVersion", func(v map[string]any) { setPath(v, nil, "server", "tls", "minVersion") }, func(v map[string]any) bool {
			_, ok := v["server"].(map[string]any)["tls"].(map[string]any)["minVersion"]
			return !ok
		}},
		{"server.tls.outboundMinVersion", func(v map[string]any) { setPath(v, nil, "server", "tls", "outboundMinVersion") }, func(v map[string]any) bool {
			_, ok := v["server"].(map[string]any)["tls"].(map[string]any)["outboundMinVersion"]
			return !ok
		}},
		{"agent.tls.minVersion", func(v map[string]any) { setPath(v, nil, "agent", "tls", "minVersion") }, func(v map[string]any) bool {
			_, ok := v["agent"].(map[string]any)["tls"].(map[string]any)["minVersion"]
			return !ok
		}},
		{"agent.tls", func(v map[string]any) { setPath(v, nil, "agent", "tls") }, func(v map[string]any) bool {
			_, ok := v["agent"].(map[string]any)["tls"]
			return !ok
		}},
	}
	for _, cc := range coalescedTLSCases {
		coalesced := coalesceHelmNulls(mutateValid(cc.clear)).(map[string]any)
		if !cc.isOmitted(coalesced) {
			errors = append(errors, fmt.Sprintf("coalesce_helm_nulls did not remove %s", cc.label))
		}
		if len(validateSchema(coalesced, schema, schema, "$")) > 0 {
			errors = append(errors, fmt.Sprintf("values.schema.json rejected coalesced null %s", cc.label))
		}
	}
	for _, section := range []string{"server", "agent"} {
		keys := []string{"minVersion"}
		if section == "server" {
			keys = append(keys, "outboundMinVersion")
		}
		for _, key := range keys {
			for _, good := range []string{"1.2", "1.3"} {
				sec := section
				tlsKey := key
				val := good
				if len(validateSchema(mutateValid(func(v map[string]any) {
					setPath(v, val, sec, "tls", tlsKey)
				}), schema, schema, "$")) > 0 {
					errors = append(errors, fmt.Sprintf("values.schema.json rejected valid %s.tls.%s = %s", section, key, good))
				}
			}
		}
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, "https://vulnfrog.example.internal", "agent", "serverURL")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid https agent.serverURL")
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, "https://vulnfrog.example.internal", "server", "baseURL")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid https server.baseURL")
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, "http://vulnfrog.example.internal", "server", "baseURL")
		setPath(v, "off", "server", "tls", "mode")
		setPath(v, "https://vulnfrog.example.internal", "agent", "serverURL")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid http server.baseURL with tls off")
	}
	validS3 := mutateValid(func(v map[string]any) {
		setPath(v, "s3_parquet", "server", "logStore", "driver")
		setPath(v, "https://s3.example.com", "server", "logStore", "s3", "endpoint")
		setPath(v, "vulnfrog-logs", "server", "logStore", "s3", "bucket")
		setPath(v, "vulnfrog-s3", "server", "logStore", "s3", "existingSecret")
		setPath(v, "2m", "server", "logStore", "s3", "timeout")
		setPath(v, "5m", "server", "logStore", "s3", "reconcileInterval")
		setPath(v, "1m", "server", "logStore", "s3", "passBudget")
	})
	if errs := validateSchema(validS3, schema, schema, "$"); len(errs) > 0 {
		errors = append(errors, fmt.Sprintf("values.schema.json rejected valid s3_parquet values: %s", errs[0]))
	}
	validClickhouse := mutateValid(func(v map[string]any) {
		setPath(v, "clickhouse", "server", "logStore", "driver")
		setPath(v, "https://clickhouse.example.com:8443", "server", "logStore", "clickhouse", "url")
		setPath(v, "vulnfrog-clickhouse", "server", "logStore", "clickhouse", "existingSecret")
		setPath(v, "vulnfrog", "server", "logStore", "clickhouse", "database")
		setPath(v, "1m", "server", "logStore", "clickhouse", "timeout")
	})
	if errs := validateSchema(validClickhouse, schema, schema, "$"); len(errs) > 0 {
		errors = append(errors, fmt.Sprintf("values.schema.json rejected valid clickhouse values: %s", errs[0]))
	}
	for _, tokenDir := range []string{
		"/var/lib/vulnfrog/token",
		"/var/lib/vulnfrog-agent/token",
		"/etc/vulnfrog/token",
		"/run/vulnfrog/token",
	} {
		dir := tokenDir
		if len(validateSchema(mutateValid(func(v map[string]any) {
			setPath(v, dir, "agent", "credentials", "nodeTokenPath")
		}), schema, schema, "$")) > 0 {
			errors = append(errors, fmt.Sprintf("values.schema.json rejected approved nodeTokenPath %s", tokenDir))
		}
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, true, "k8sCollector", "enabled")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid k8sCollector default values")
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, true, "k8sCollector", "enabled")
		setPath(v, false, "k8sCollector", "serviceAccount", "create")
		setPath(v, "existing-collector", "k8sCollector", "serviceAccount", "name")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid k8sCollector existing ServiceAccount")
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		setPath(v, true, "agent", "podEnrichment", "enabled")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected valid agent.podEnrichment values")
	}
	if len(validateSchema(mutateValid(func(v map[string]any) {
		delete(v, "k8sCollector")
		delPath(v, "agent", "podEnrichment")
	}), schema, schema, "$")) > 0 {
		errors = append(errors, "values.schema.json rejected values without k8sCollector or podEnrichment")
	}
	if strings.TrimSpace(string(schemaText)) == "" {
		errors = append(errors, "values.schema.json is empty")
	}
	templateExpectations := map[string][]struct {
		needle   string
		minCount int
	}{
		"templates/server-configmap.yaml": {
			{`{{- $serverTLS := .Values.server.tls | default dict }}`, 1},
			{`min_version: {{ $serverTLS.minVersion | default "1.2" | quote }}`, 2},
			{`outbound_min_version: {{ $serverTLS.outboundMinVersion | default "1.2" | quote }}`, 2},
		},
		"templates/agent-configmap.yaml": {
			{`{{- $agentTLS := .Values.agent.tls | default dict }}`, 1},
			{`tls_min_version: {{ $agentTLS.minVersion | default "1.2" | quote }}`, 1},
		},
		"templates/agent-daemonset.yaml": {
			{`{{- $agentTLS := .Values.agent.tls | default dict }}`, 1},
		},
	}
	for rel, needles := range templateExpectations {
		data, err := os.ReadFile(filepath.Join(chartDir, rel))
		if err != nil {
			errors = append(errors, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		text := string(data)
		for _, n := range needles {
			if strings.Count(text, n.needle) < n.minCount {
				errors = append(errors, fmt.Sprintf("%s: missing TLS default expression %q", rel, n.needle))
			}
		}
		if strings.Contains(text, ".Values.agent.tls.") {
			errors = append(errors, fmt.Sprintf("%s: unguarded .Values.agent.tls access", rel))
		}
		if strings.Contains(text, ".Values.server.tls.") {
			errors = append(errors, fmt.Sprintf("%s: unguarded .Values.server.tls access", rel))
		}
	}
	if len(errors) > 0 {
		return errors
	}
	fmt.Printf("chart-dir OK: %d required files present, %d schema rejection checks passed\n", len(requiredChartFiles), len(negativeCases))
	return nil
}

type podDoc struct {
	doc  map[string]any
	spec map[string]any
}

func podSpecs(docs []any) []podDoc {
	var out []podDoc
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil {
			continue
		}
		kind, _ := doc["kind"].(string)
		var spec map[string]any
		switch kind {
		case "StatefulSet", "DaemonSet", "Deployment", "ReplicaSet", "Job":
			spec = asMap(asMap(asMap(doc["spec"])["template"])["spec"])
		case "Pod":
			spec = asMap(doc["spec"])
		default:
			continue
		}
		if spec != nil {
			out = append(out, podDoc{doc: doc, spec: spec})
		}
	}
	return out
}

func specContainers(spec map[string]any, includeEphemeral bool) []map[string]any {
	keys := []string{"containers", "initContainers"}
	if includeEphemeral {
		keys = append(keys, "ephemeralContainers")
	}
	var out []map[string]any
	for _, key := range keys {
		for _, item := range asList(spec[key]) {
			if m := asMap(item); m != nil {
				out = append(out, m)
			}
		}
	}
	return out
}

func checkSeccomp(sc map[string]any, errors *[]string, where string) string {
	profile := asMap(sc["seccompProfile"])
	if profile == nil {
		*errors = append(*errors, fmt.Sprintf("%s: seccompProfile is required", where))
		return ""
	}
	ptype, _ := profile["type"].(string)
	if ptype != "RuntimeDefault" && ptype != "Localhost" {
		*errors = append(*errors, fmt.Sprintf("%s: seccompProfile.type must be RuntimeDefault or Localhost, got %v", where, profile["type"]))
	}
	if ptype == "Localhost" {
		lp, ok := profile["localhostProfile"].(string)
		if !ok || strings.TrimSpace(lp) == "" {
			*errors = append(*errors, fmt.Sprintf("%s: seccompProfile.localhostProfile must be non-empty for Localhost", where))
		}
	}
	return ptype
}

func requireFalse(mapping map[string]any, key, where string, errors *[]string) {
	v, ok := mapping[key].(bool)
	if !ok || v {
		*errors = append(*errors, fmt.Sprintf("%s: %s must be false, got %v", where, key, mapping[key]))
	}
}

func podLabels(doc map[string]any) map[string]any {
	kind, _ := doc["kind"].(string)
	if kind == "Pod" {
		return asMap(asMap(doc["metadata"])["labels"])
	}
	return asMap(asMap(asMap(asMap(doc["spec"])["template"])["metadata"])["labels"])
}

func podAnnotations(doc map[string]any) map[string]any {
	kind, _ := doc["kind"].(string)
	if kind == "Pod" {
		return asMap(asMap(doc["metadata"])["annotations"])
	}
	return asMap(asMap(asMap(asMap(doc["spec"])["template"])["metadata"])["annotations"])
}

func selectorMatches(sel any, labels map[string]any) bool {
	sm := asMap(sel)
	if len(sm) == 0 || labels == nil {
		return false
	}
	for k, v := range sm {
		lv, ok := labels[k]
		if !ok || !sameJSONValue(lv, v) {
			return false
		}
	}
	return true
}

func volumeSources(vol map[string]any) map[string]any {
	out := make(map[string]any, len(vol))
	for k, v := range vol {
		if k != "name" {
			out[k] = v
		}
	}
	return out
}

func checkConfigMapRefs(volumes map[string]map[string]any, volumeMounts []any, where string, errors *[]string, renderedConfigMaps map[string]bool) {
	mountsByVol := map[string][]map[string]any{}
	for _, raw := range volumeMounts {
		m := asMap(raw)
		if m == nil {
			continue
		}
		name, _ := m["name"].(string)
		mountsByVol[name] = append(mountsByVol[name], m)
	}
	for volName, vol := range volumes {
		cm := asMap(vol["configMap"])
		if cm == nil {
			continue
		}
		name, _ := cm["name"].(string)
		if renderedConfigMaps[name] {
			continue
		}
		allowed := false
		for _, m := range mountsByVol[volName] {
			if p, _ := m["mountPath"].(string); p == "/etc/ssl/certs/vulnfrog-ca.crt" {
				allowed = true
			}
		}
		if allowed {
			continue
		}
		*errors = append(*errors, fmt.Sprintf("%s: volume %q references missing ConfigMap %q", where, volName, name))
	}
}

func validatePeerList(peersVal any, where string, errors *[]string) bool {
	peers, ok := peersVal.([]any)
	if !ok || len(peers) == 0 {
		*errors = append(*errors, fmt.Sprintf("%s: must not be unrestricted; peer selector list is required", where))
		return false
	}
	ok = true
	for _, rawPeer := range peers {
		peer := asMap(rawPeer)
		if peer == nil || len(peer) == 0 {
			*errors = append(*errors, fmt.Sprintf("%s: unrestricted or empty peer selector", where))
			ok = false
			continue
		}
		if ipRaw, hasIP := peer["ipBlock"]; hasIP {
			ip := asMap(ipRaw)
			cidr, _ := ip["cidr"].(string)
			if ip == nil || strings.TrimSpace(cidr) == "" {
				*errors = append(*errors, fmt.Sprintf("%s: ipBlock peer requires a cidr", where))
				ok = false
			}
			if len(peer) != 1 {
				*errors = append(*errors, fmt.Sprintf("%s: ipBlock peer must not combine other selectors", where))
				ok = false
			}
			_ = ip
			continue
		}
		hasPod := false
		hasNS := false
		if _, exists := peer["podSelector"]; exists {
			hasPod = true
		}
		if _, exists := peer["namespaceSelector"]; exists {
			hasNS = true
		}
		if !hasPod && !hasNS {
			*errors = append(*errors, fmt.Sprintf("%s: peer must include podSelector, namespaceSelector, or ipBlock", where))
			ok = false
			continue
		}
		checkSelector := func(key, label string) {
			rawSel, exists := peer[key]
			if !exists {
				return
			}
			sel := asMap(rawSel)
			if sel == nil {
				*errors = append(*errors, fmt.Sprintf("%s: %s must be a mapping", where, label))
				ok = false
				return
			}
			if _, has := sel["matchExpressions"]; has {
				*errors = append(*errors, fmt.Sprintf("%s: %s.matchExpressions is forbidden", where, label))
				ok = false
			}
			if len(sel) != 1 {
				*errors = append(*errors, fmt.Sprintf("%s: %s must contain only matchLabels", where, label))
				ok = false
			}
			if _, has := sel["matchLabels"]; !has {
				*errors = append(*errors, fmt.Sprintf("%s: %s must contain only matchLabels", where, label))
				ok = false
			}
			ml := asMap(sel["matchLabels"])
			valid := len(ml) > 0
			for k, v := range ml {
				sv, okv := v.(string)
				if k == "" || !okv || sv == "" {
					valid = false
				}
			}
			if !valid {
				*errors = append(*errors, fmt.Sprintf("%s: %s must include non-empty string matchLabels", where, label))
				ok = false
			}
		}
		checkSelector("podSelector", "podSelector")
		checkSelector("namespaceSelector", "namespaceSelector")
		if len(peer) > 2 || (len(peer) == 2 && !(hasPod && hasNS)) {
			*errors = append(*errors, fmt.Sprintf("%s: unexpected peer fields %v", where, sortedMapKeys(peer)))
			ok = false
		}
	}
	return ok
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type npPort struct {
	proto  string
	number any
}

func validatePorts(portsVal any, where string, errors *[]string) []npPort {
	ports, ok := portsVal.([]any)
	if !ok || len(ports) == 0 {
		*errors = append(*errors, fmt.Sprintf("%s: ports must be explicitly restricted", where))
		return nil
	}
	var parsed []npPort
	for _, raw := range ports {
		port := asMap(raw)
		if port == nil {
			*errors = append(*errors, fmt.Sprintf("%s: port entry must be a mapping", where))
			continue
		}
		if _, has := port["endPort"]; has {
			*errors = append(*errors, fmt.Sprintf("%s: NetworkPolicy port endPort range expansion is forbidden", where))
		}
		proto, _ := port["protocol"].(string)
		if proto != "TCP" && proto != "UDP" && proto != "SCTP" {
			*errors = append(*errors, fmt.Sprintf("%s: port protocol must be TCP, UDP, or SCTP", where))
		}
		number := port["port"]
		_, isInt := asInt(number)
		_, isStr := number.(string)
		if !isInt && !isStr {
			*errors = append(*errors, fmt.Sprintf("%s: port must be an integer or named port", where))
			continue
		}
		parsed = append(parsed, npPort{proto: proto, number: number})
	}
	return parsed
}

func portSetEquals(ports []npPort, expected []npPort) bool {
	if len(ports) != len(expected) {
		return false
	}
	seen := make([]bool, len(expected))
	for _, p := range ports {
		found := false
		for i, e := range expected {
			if !seen[i] && p.proto == e.proto && sameJSONValue(p.number, e.number) {
				seen[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func validateEgressRule(ruleVal any, where string, errors *[]string, serverPort int, serverLabels map[string]any, expectedDNSNS string) map[string]bool {
	rule := asMap(ruleVal)
	if rule == nil {
		*errors = append(*errors, fmt.Sprintf("%s: egress rule must be a mapping", where))
		return nil
	}
	to, ok := rule["to"].([]any)
	if !ok || len(to) == 0 {
		*errors = append(*errors, fmt.Sprintf("%s: egress rule must restrict destinations with 'to'", where))
		return nil
	}
	validatePeerList(to, where, errors)
	ports := validatePorts(rule["ports"], where, errors)
	kinds := map[string]bool{}
	for _, rawPeer := range to {
		peer := asMap(rawPeer)
		if peer == nil {
			continue
		}
		_, hasPod := peer["podSelector"]
		_, hasNS := peer["namespaceSelector"]
		_, hasIP := peer["ipBlock"]
		if hasPod && !hasNS && !hasIP {
			ps := asMap(peer["podSelector"])
			var ml map[string]any
			if ps != nil {
				ml = asMap(ps["matchLabels"])
			}
			valid := len(peer) == 1 && ps != nil && len(ps) == 1
			if _, hasME := ps["matchExpressions"]; ps == nil || hasME {
				valid = false
			}
			if ml == nil || len(ml) != len(npRequiredMatchLabels) {
				valid = false
			} else {
				for k := range ml {
					if !npRequiredMatchLabels[k] {
						valid = false
					}
				}
			}
			comp, _ := ml["app.kubernetes.io/component"].(string)
			if comp != "server" || !selectorMatches(ml, serverLabels) {
				valid = false
			}
			if !valid {
				*errors = append(*errors, fmt.Sprintf("%s: server egress peer podSelector must include name, instance, and component=server with no matchExpressions/namespaceSelector/ipBlock", where))
			} else {
				if !portSetEquals(ports, []npPort{{"TCP", serverPort}}) {
					*errors = append(*errors, fmt.Sprintf("%s: server egress must use only container TCP port %d", where, serverPort))
				}
				kinds["server"] = true
			}
		} else if hasNS && !hasPod && !hasIP {
			ns := asMap(peer["namespaceSelector"])
			var nml map[string]any
			if ns != nil {
				nml = asMap(ns["matchLabels"])
			}
			valid := len(peer) == 1 && ns != nil && len(ns) == 1
			if _, hasME := ns["matchExpressions"]; ns == nil || hasME {
				valid = false
			}
			if nml == nil {
				valid = false
			}
			if !valid {
				*errors = append(*errors, fmt.Sprintf("%s: DNS egress peer must use namespaceSelector.matchLabels only", where))
			} else if len(nml) != 1 || !sameJSONValue(nml["kubernetes.io/metadata.name"], expectedDNSNS) {
				*errors = append(*errors, fmt.Sprintf("%s: DNS egress must target exactly {\"kubernetes.io/metadata.name\": %q}", where, expectedDNSNS))
			} else {
				if !portSetEquals(ports, []npPort{{"UDP", 53}, {"TCP", 53}}) {
					*errors = append(*errors, fmt.Sprintf("%s: DNS egress must allow only port 53 UDP/TCP", where))
				}
				kinds["dns"] = true
			}
		} else {
			*errors = append(*errors, fmt.Sprintf("%s: egress peer is too broad or unexpected", where))
		}
	}
	return kinds
}

func checkChecksum(doc map[string]any, where string, errors *[]string) {
	annotations := podAnnotations(doc)
	checksum, ok := annotations["checksum/config"].(string)
	if !ok || !checksumRe.MatchString(checksum) {
		*errors = append(*errors, fmt.Sprintf("%s: pod template must have checksum/config sha256 annotation", where))
	}
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	if n, ok := asNumber(v); ok {
		return n != 0
	}
	return true
}

func isTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func commandOverridden(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	}
	return truthy(v)
}

func stringSlice(v any) []string {
	var out []string
	for _, item := range asList(v) {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

func intEquals(v any, want int) bool {
	n, ok := asInt(v)
	return ok && n == want
}

func validateCollectorRBAC(docs []any, errors *[]string) {
	allowedResources := map[string]map[string]bool{
		"":     {"pods": true, "namespaces": true, "nodes": true, "services": true, "serviceaccounts": true},
		"apps": {"daemonsets": true},
		"rbac.authorization.k8s.io": {
			"roles": true, "rolebindings": true, "clusterroles": true, "clusterrolebindings": true,
		},
	}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "ServiceAccount" {
			continue
		}
		saName, _ := asMap(doc["metadata"])["name"].(string)
		where := fmt.Sprintf("ServiceAccount/%s", saName)
		if saName == "" {
			where = "ServiceAccount/<unnamed>"
			*errors = append(*errors, fmt.Sprintf("%s: metadata.name must be non-empty", where))
		}
		if strings.EqualFold(saName, "default") {
			*errors = append(*errors, fmt.Sprintf("%s: must not render the default ServiceAccount", where))
		}
		if v, ok := doc["automountServiceAccountToken"].(bool); !ok || v {
			*errors = append(*errors, fmt.Sprintf("%s: automountServiceAccountToken must be false", where))
		}
	}
	renderedRoleNames := map[string]bool{}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "ClusterRole" {
			continue
		}
		crName, _ := asMap(doc["metadata"])["name"].(string)
		if crName != "" {
			renderedRoleNames[crName] = true
		}
		where := fmt.Sprintf("ClusterRole/%s", crName)
		if crName == "" {
			where = "ClusterRole/<unnamed>"
		}
		if _, ok := doc["aggregationRule"]; ok {
			*errors = append(*errors, fmt.Sprintf("%s: aggregationRule is forbidden", where))
		}
		rules, ok := doc["rules"].([]any)
		if !ok || len(rules) == 0 {
			*errors = append(*errors, fmt.Sprintf("%s: rules must be a non-empty list", where))
			continue
		}
		for idx, rawRule := range rules {
			rwhere := fmt.Sprintf("%s rule %d", where, idx)
			rule := asMap(rawRule)
			if rule == nil {
				*errors = append(*errors, fmt.Sprintf("%s: rule must be a mapping", rwhere))
				continue
			}
			if _, ok := rule["nonResourceURLs"]; ok {
				*errors = append(*errors, fmt.Sprintf("%s: nonResourceURLs are forbidden", rwhere))
			}
			verbs, ok := rule["verbs"].([]any)
			if !ok || len(verbs) == 0 {
				*errors = append(*errors, fmt.Sprintf("%s: verbs must be a non-empty list", rwhere))
			} else {
				for _, verb := range verbs {
					vs, ok := verb.(string)
					if !ok || (vs != "get" && vs != "list") {
						*errors = append(*errors, fmt.Sprintf("%s: verb %v is forbidden (only get, list allowed)", rwhere, verb))
					}
				}
			}
			for _, field := range []string{"apiGroups", "resources", "resourceNames"} {
				itemsVal, exists := rule[field]
				if !exists || itemsVal == nil {
					continue
				}
				items, ok := itemsVal.([]any)
				if !ok {
					*errors = append(*errors, fmt.Sprintf("%s: %s must be a list", rwhere, field))
					continue
				}
				for _, item := range items {
					if field != "resourceNames" {
						s, ok := item.(string)
						if !ok || strings.Contains(s, "*") {
							*errors = append(*errors, fmt.Sprintf("%s: invalid %s entry %v", rwhere, field, item))
						}
					} else if strings.Contains(fmt.Sprint(item), "*") {
						*errors = append(*errors, fmt.Sprintf("%s: wildcard in %s %v is forbidden", rwhere, field, item))
					}
				}
			}
			apiGroups, aok := rule["apiGroups"].([]any)
			resources, rok := rule["resources"].([]any)
			if !aok || len(apiGroups) == 0 {
				*errors = append(*errors, fmt.Sprintf("%s: apiGroups must be a non-empty list", rwhere))
			}
			if !rok || len(resources) == 0 {
				*errors = append(*errors, fmt.Sprintf("%s: resources must be a non-empty list", rwhere))
			}
			if aok && rok {
				for _, groupVal := range apiGroups {
					group, ok := groupVal.(string)
					if !ok {
						*errors = append(*errors, fmt.Sprintf("%s: unexpected apiGroup %v", rwhere, groupVal))
						continue
					}
					if _, ok := allowedResources[group]; !ok {
						*errors = append(*errors, fmt.Sprintf("%s: unexpected apiGroup %v", rwhere, groupVal))
					}
				}
				for _, resVal := range resources {
					resource, ok := resVal.(string)
					if !ok {
						*errors = append(*errors, fmt.Sprintf("%s: invalid resource %v", rwhere, resVal))
						continue
					}
					if resource == "secrets" || strings.HasPrefix(resource, "secrets/") {
						*errors = append(*errors, fmt.Sprintf("%s: secrets resource is forbidden", rwhere))
					}
					for _, groupVal := range apiGroups {
						group, ok := groupVal.(string)
						if !ok {
							continue
						}
						if !allowedResources[group][resource] {
							*errors = append(*errors, fmt.Sprintf("%s: resource %q is not allowed for apiGroup %q", rwhere, resource, group))
						}
					}
				}
			}
		}
	}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "ClusterRoleBinding" {
			continue
		}
		crbName, _ := asMap(doc["metadata"])["name"].(string)
		where := fmt.Sprintf("ClusterRoleBinding/%s", crbName)
		if crbName == "" {
			where = "ClusterRoleBinding/<unnamed>"
		}
		roleRef := asMap(doc["roleRef"])
		if roleRef == nil {
			*errors = append(*errors, fmt.Sprintf("%s: roleRef must be a mapping", where))
		} else {
			if roleRef["apiGroup"] != "rbac.authorization.k8s.io" {
				*errors = append(*errors, fmt.Sprintf("%s: roleRef.apiGroup must be rbac.authorization.k8s.io", where))
			}
			if roleRef["kind"] != "ClusterRole" {
				*errors = append(*errors, fmt.Sprintf("%s: roleRef.kind must be ClusterRole", where))
			}
			roleName, ok := roleRef["name"].(string)
			if !ok || roleName == "" {
				*errors = append(*errors, fmt.Sprintf("%s: roleRef.name must be set", where))
			} else if !renderedRoleNames[roleName] {
				*errors = append(*errors, fmt.Sprintf("%s: roleRef.name must reference a rendered ClusterRole", where))
			}
		}
		subjects, ok := doc["subjects"].([]any)
		if !ok || len(subjects) == 0 {
			*errors = append(*errors, fmt.Sprintf("%s: subjects must be a non-empty list", where))
			continue
		}
		for _, rawSubject := range subjects {
			subject := asMap(rawSubject)
			if subject == nil {
				*errors = append(*errors, fmt.Sprintf("%s: subject must be a mapping", where))
				continue
			}
			kind, _ := subject["kind"].(string)
			name, _ := subject["name"].(string)
			if kind != "ServiceAccount" {
				*errors = append(*errors, fmt.Sprintf("%s: subject kind must be ServiceAccount, got %v", where, subject["kind"]))
			}
			if name == "" {
				*errors = append(*errors, fmt.Sprintf("%s: subject name must be non-empty", where))
			} else {
				if strings.Contains(name, "*") {
					*errors = append(*errors, fmt.Sprintf("%s: wildcard subject name %q is forbidden", where, name))
				}
				if strings.EqualFold(name, "default") {
					*errors = append(*errors, fmt.Sprintf("%s: subject must not reference the default ServiceAccount", where))
				}
			}
			ns, _ := subject["namespace"].(string)
			if ns == "" {
				*errors = append(*errors, fmt.Sprintf("%s: ServiceAccount subject namespace must be non-empty", where))
			}
		}
	}
}

func validateServerConfig(serverCfg map[string]any, serverEnv map[string]any, mounts map[string]map[string]any, volumes map[string]map[string]any, probes map[string]map[string]any, errors *[]string) {
	if !sameJSONValue(serverCfg["listen_addr"], ":8080") {
		*errors = append(*errors, "server.yaml: listen_addr must be :8080")
	}
	if !sameJSONValue(serverCfg["db_path"], "/data/vulnfrog.db") {
		*errors = append(*errors, "server.yaml: db_path must be /data/vulnfrog.db")
	}
	if v, ok := serverCfg["allow_http_bootstrap"].(bool); !ok || v {
		*errors = append(*errors, "server.yaml: allow_http_bootstrap must be false")
	}
	if _, ok := serverCfg["airgap_mode"].(bool); !ok {
		*errors = append(*errors, "server.yaml: airgap_mode must be a boolean")
	}
	baseURL := fmt.Sprint(serverCfg["base_url"])
	if baseURL == "<nil>" {
		baseURL = ""
	}
	if !validServerBaseURL(baseURL) {
		*errors = append(*errors, "server.yaml: base_url must be a set, canonical, credential-free http(s):// URL without @, ?, #, or '..'")
	}
	ls := asMap(serverCfg["log_store"])
	if ls == nil {
		if serverCfg["log_store"] != nil {
			*errors = append(*errors, "server.yaml: log_store must be a mapping")
		}
		ls = map[string]any{}
	}
	driver, _ := ls["driver"].(string)
	driverValid := false
	for _, d := range logStoreDrivers {
		if d == driver {
			driverValid = true
		}
	}
	if !driverValid {
		*errors = append(*errors, fmt.Sprintf("server.yaml: log_store.driver must be one of %v, got %v", logStoreDrivers, ls["driver"]))
	}
	retention, okRet := asInt(ls["retention_days"])
	if !okRet || retention < 0 {
		*errors = append(*errors, "server.yaml: log_store.retention_days must be a non-negative integer")
	}
	for _, forbiddenKey := range []string{"s3_access_key", "s3_secret_key", "clickhouse_user", "clickhouse_password"} {
		if _, ok := ls[forbiddenKey]; ok {
			*errors = append(*errors, fmt.Sprintf("server.yaml: log_store.%s must not appear in the ConfigMap; use secretKeyRef env", forbiddenKey))
		}
	}
	switch driver {
	case "parquet":
		logDir := ls["dir"]
		if logDir == nil || logDir == "" {
			logDir = "/data/logs"
		}
		if !validDataDir(logDir) {
			*errors = append(*errors, "server.yaml: log_store.dir must be under /data without '..' traversal for parquet")
		}
		parquetCfg := asMap(ls["parquet"])
		if ls["parquet"] == nil {
			parquetCfg = map[string]any{}
		} else if ls["parquet"] != nil && parquetCfg == nil {
			*errors = append(*errors, "server.yaml: log_store.parquet must be a mapping")
		}
		if parquetCfg != nil {
			compactMinVal := any(16)
			if v, ok := parquetCfg["compact_min_files"]; ok {
				compactMinVal = v
			}
			autoCompactVal := any(32)
			if v, ok := parquetCfg["auto_compact_min_files"]; ok {
				autoCompactVal = v
			}
			batchVal := any(16)
			if v, ok := parquetCfg["compact_batch_mib"]; ok {
				batchVal = v
			}
			compactMin, ok1 := asInt(compactMinVal)
			if !ok1 || compactMin < 4 || compactMin > 4096 {
				*errors = append(*errors, "server.yaml: log_store.parquet.compact_min_files must be an integer in 4..4096")
			}
			autoCompact, ok2 := asInt(autoCompactVal)
			if !ok2 || autoCompact < 4 || autoCompact > 4096 {
				*errors = append(*errors, "server.yaml: log_store.parquet.auto_compact_min_files must be an integer in 4..4096")
			}
			batch, ok3 := asInt(batchVal)
			if !ok3 || batch < 1 || batch > 128 {
				*errors = append(*errors, "server.yaml: log_store.parquet.compact_batch_mib must be an integer in 1..128")
			}
			if ok1 && ok2 && autoCompact < compactMin {
				*errors = append(*errors, "server.yaml: log_store.parquet.auto_compact_min_files must be >= compact_min_files")
			}
		}
	case "s3_parquet":
		logDir := ls["dir"]
		if logDir == nil || logDir == "" {
			logDir = "/data/logs"
		}
		if !validDataDir(logDir) {
			*errors = append(*errors, "server.yaml: log_store.dir must be under /data without '..' traversal for s3_parquet")
		}
		bucket, ok := ls["s3_bucket"].(string)
		if !ok || strings.TrimSpace(bucket) == "" {
			*errors = append(*errors, "server.yaml: log_store.s3_bucket must be non-empty for s3_parquet")
		}
		for _, envName := range []string{"VULNFROG_S3_ACCESS_KEY", "VULNFROG_S3_SECRET_KEY"} {
			if _, ok := serverEnv[envName]; !ok {
				*errors = append(*errors, fmt.Sprintf("server container missing %s env for s3_parquet", envName))
			} else {
				checkRequiredSecretEnv(serverEnv, envName, errors)
			}
		}
		if s3Endpoint := ls["s3_endpoint"]; s3Endpoint != nil && s3Endpoint != "" && !validHTTPEndpointURL(s3Endpoint) {
			*errors = append(*errors, "server.yaml: log_store.s3_endpoint must be a credential-free http(s) URL with valid port")
		}
		if ls["s3"] != nil {
			s3Cfg := asMap(ls["s3"])
			if s3Cfg == nil {
				*errors = append(*errors, "server.yaml: log_store.s3 must be a mapping")
			} else {
				for _, forbiddenKey := range []string{"access_key", "secret_key", "accessKey", "secretKey"} {
					if _, ok := s3Cfg[forbiddenKey]; ok {
						*errors = append(*errors, fmt.Sprintf("server.yaml: log_store.s3.%s must not contain credentials", forbiddenKey))
					}
				}
				if v, ok := s3Cfg["upload_concurrency"]; ok {
					n, okn := asInt(v)
					if !okn || n < 1 || n > 16 {
						*errors = append(*errors, "server.yaml: log_store.s3.upload_concurrency must be in 1..16")
					}
				}
				if v, ok := s3Cfg["uploads_per_pass"]; ok {
					n, okn := asInt(v)
					if !okn || n < 1 || n > 256 {
						*errors = append(*errors, "server.yaml: log_store.s3.uploads_per_pass must be in 1..256")
					}
				}
				for _, spec := range []struct {
					key    string
					lo, hi float64
					label  string
				}{
					{"timeout", 5, 120, "timeout"},
					{"reconcile_interval", 5, 300, "reconcile_interval"},
					{"pass_budget", 1, 60, "pass_budget"},
				} {
					if v, ok := s3Cfg[spec.key]; ok {
						secs, okp := parseGoDurationSeconds(v)
						if !okp || secs < spec.lo || secs > spec.hi {
							*errors = append(*errors, fmt.Sprintf("server.yaml: log_store.s3.%s must be within %ds..%ds", spec.key, int(spec.lo), int(spec.hi)))
						}
					}
				}
			}
		}
	case "clickhouse":
		chURL, okURL := ls["clickhouse_url"].(string)
		if !okURL || strings.TrimSpace(chURL) == "" {
			*errors = append(*errors, "server.yaml: log_store.clickhouse_url must be non-empty for clickhouse")
		} else if !validHTTPEndpointURL(chURL) {
			*errors = append(*errors, "server.yaml: log_store.clickhouse_url must be a credential-free http(s) URL with valid port")
		}
		if ls["clickhouse"] != nil {
			chCfg := asMap(ls["clickhouse"])
			if chCfg == nil {
				*errors = append(*errors, "server.yaml: log_store.clickhouse must be a mapping")
			} else {
				for _, forbiddenKey := range []string{"user", "password"} {
					if _, ok := chCfg[forbiddenKey]; ok {
						*errors = append(*errors, fmt.Sprintf("server.yaml: log_store.clickhouse.%s must not contain credentials", forbiddenKey))
					}
				}
				if v, ok := chCfg["max_insert_rows"]; ok {
					n, okn := asInt(v)
					if !okn || n < 0 || n > 10000 {
						*errors = append(*errors, "server.yaml: log_store.clickhouse.max_insert_rows must be in 0..10000")
					}
				}
				if v, ok := chCfg["timeout"]; ok {
					secs, okp := parseGoDurationSeconds(v)
					if !okp || secs < 5 || secs > 120 {
						*errors = append(*errors, "server.yaml: log_store.clickhouse.timeout must be within 5s..120s")
					}
				}
			}
		}
		var presentCHEnv []string
		for _, envName := range []string{"VULNFROG_CLICKHOUSE_USER", "VULNFROG_CLICKHOUSE_PASSWORD"} {
			if _, ok := serverEnv[envName]; ok {
				presentCHEnv = append(presentCHEnv, envName)
			}
		}
		if len(presentCHEnv) == 1 {
			*errors = append(*errors, "server container must set both VULNFROG_CLICKHOUSE_USER and VULNFROG_CLICKHOUSE_PASSWORD when using credentials")
		}
		for _, envName := range presentCHEnv {
			checkRequiredSecretEnv(serverEnv, envName, errors)
		}
	}
	tls := asMap(serverCfg["tls"])
	if tls == nil {
		tls = map[string]any{}
	}
	serverTLSMode := any("off")
	if v, ok := tls["mode"]; ok {
		serverTLSMode = v
	}
	serverTLSModeStr, _ := serverTLSMode.(string)
	if serverTLSModeStr != "manual" && serverTLSModeStr != "off" {
		*errors = append(*errors, fmt.Sprintf("server.yaml: tls.mode must be manual or off, got %v", serverTLSMode))
	}
	for _, tlsKey := range []string{"min_version", "outbound_min_version"} {
		tv, ok := tls[tlsKey].(string)
		if !ok || (tv != "1.2" && tv != "1.3") {
			*errors = append(*errors, fmt.Sprintf("server.yaml: tls.%s must be a quoted string in ('1.2', '1.3'), got %v", tlsKey, tls[tlsKey]))
		}
	}
	if serverTLSModeStr == "manual" && !strings.HasPrefix(baseURL, "https://") {
		*errors = append(*errors, "server.yaml: base_url must use https:// when tls.mode=manual")
	}
	if serverTLSModeStr == "manual" || strings.HasPrefix(baseURL, "https://") {
		if !isTrue(serverCfg["cookie_secure"]) {
			*errors = append(*errors, "server.yaml: cookie_secure must be true when tls.mode=manual or base_url uses https://")
		}
	}
	if serverTLSModeStr == "manual" {
		if !sameJSONValue(tls["cert_file"], "/etc/vulnfrog/tls/tls.crt") || !sameJSONValue(tls["key_file"], "/etc/vulnfrog/tls/tls.key") {
			*errors = append(*errors, "server.yaml: manual TLS cert/key paths are invalid")
		}
		tlsMount := mounts["/etc/vulnfrog/tls"]
		if tlsMount == nil || !isTrue(tlsMount["readOnly"]) {
			*errors = append(*errors, "server must mount TLS Secret read-only at /etc/vulnfrog/tls")
		} else {
			tlsVol := volumes[fmt.Sprint(tlsMount["name"])]
			secret := asMap(tlsVol["secret"])
			secretName, _ := secret["secretName"].(string)
			if secret == nil || strings.TrimSpace(secretName) == "" {
				*errors = append(*errors, "server TLS mount must reference an existing secret volume")
			}
		}
	}
	expectedScheme := "HTTP"
	if serverTLSModeStr == "manual" {
		expectedScheme = "HTTPS"
	}
	for _, probeName := range []string{"readiness", "liveness"} {
		probe := probes[probeName]
		scheme := fmt.Sprint(asMap(probe["httpGet"])["scheme"])
		if scheme != expectedScheme {
			*errors = append(*errors, fmt.Sprintf("server %sProbe scheme must be %s", probeName, expectedScheme))
		}
	}
}

func checkRequiredSecretEnv(env map[string]any, envName string, errors *[]string) {
	entry := asMap(env[envName])
	if entry == nil {
		*errors = append(*errors, fmt.Sprintf("server container %s env must be a mapping", envName))
		return
	}
	if _, ok := entry["value"]; ok {
		*errors = append(*errors, fmt.Sprintf("server container %s must not set inline value; use secretKeyRef", envName))
	}
	valueFrom := asMap(entry["valueFrom"])
	ref := asMap(valueFrom["secretKeyRef"])
	if valueFrom == nil || ref == nil {
		*errors = append(*errors, fmt.Sprintf("server container %s must use secretKeyRef", envName))
		return
	}
	if opt, ok := ref["optional"].(bool); !ok || opt {
		*errors = append(*errors, fmt.Sprintf("server container %s secretKeyRef must be required (optional: false)", envName))
	}
	if name, ok := ref["name"].(string); !ok || strings.TrimSpace(name) == "" {
		*errors = append(*errors, fmt.Sprintf("server container %s secretKeyRef must set a non-empty name", envName))
	}
	if key, ok := ref["key"].(string); !ok || strings.TrimSpace(key) == "" {
		*errors = append(*errors, fmt.Sprintf("server container %s secretKeyRef must set a non-empty key", envName))
	}
}

func verifyManifests(docs []any, mode string) []string {
	var errors []string
	if len(docs) == 0 {
		return []string{"no rendered Kubernetes manifests found"}
	}
	seenResources := map[string]bool{}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil {
			continue
		}
		kind, _ := doc["kind"].(string)
		name, _ := asMap(doc["metadata"])["name"].(string)
		if kind != "" && name != "" {
			key := kind + "/" + name
			if seenResources[key] {
				errors = append(errors, fmt.Sprintf("duplicate rendered resource %s", key))
			}
			seenResources[key] = true
		}
	}
	configmapData := map[string]map[string]any{}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "ConfigMap" {
			continue
		}
		cmName, _ := asMap(doc["metadata"])["name"].(string)
		if cmName != "" {
			data := asMap(doc["data"])
			if data == nil {
				data = map[string]any{}
			}
			configmapData[cmName] = data
		}
	}
	renderedConfigMaps := map[string]bool{}
	for name := range configmapData {
		renderedConfigMaps[name] = true
	}
	rawJSON, _ := json.Marshal(docs)
	rawText := string(rawJSON)
	for _, needle := range forbiddenSocketStrings {
		if strings.Contains(rawText, needle) {
			errors = append(errors, fmt.Sprintf("rendered manifests reference forbidden daemon socket %q", needle))
		}
	}
	if strings.Contains(rawText, "Unconfined") {
		errors = append(errors, "rendered manifests use Unconfined seccomp profile")
	}
	if strings.Contains(rawText, "SYS_ADMIN") {
		errors = append(errors, "rendered manifests request SYS_ADMIN capability")
	}
	for _, raw := range docs {
		doc := asMap(raw)
		if doc != nil && doc["kind"] == "Secret" {
			errors = append(errors, "chart must not render Secret objects (supply secrets out of band)")
		}
	}
	workloadCount := 0
	for _, pd := range podSpecs(docs) {
		workloadCount++
		doc := pd.doc
		spec := pd.spec
		kind, _ := doc["kind"].(string)
		name, _ := asMap(doc["metadata"])["name"].(string)
		if name == "" {
			name = "<unnamed>"
		}
		where := fmt.Sprintf("%s/%s", kind, name)
		if kind == "StatefulSet" || kind == "DaemonSet" {
			checkChecksum(doc, where, &errors)
		}
		for _, extraField := range []string{"initContainers", "ephemeralContainers"} {
			if truthy(spec[extraField]) {
				errors = append(errors, fmt.Sprintf("%s: %s are not permitted", where, extraField))
			}
		}
		requireFalse(spec, "automountServiceAccountToken", where, &errors)
		requireFalse(spec, "hostPID", where, &errors)
		requireFalse(spec, "hostNetwork", where, &errors)
		requireFalse(spec, "hostIPC", where, &errors)
		podSC := asMap(spec["securityContext"])
		if !isTrue(podSC["runAsNonRoot"]) {
			errors = append(errors, fmt.Sprintf("%s: pod securityContext.runAsNonRoot must be true", where))
		}
		if !intEquals(podSC["runAsUser"], userID) {
			errors = append(errors, fmt.Sprintf("%s: pod securityContext.runAsUser must be %d", where, userID))
		}
		if !intEquals(podSC["runAsGroup"], userID) {
			errors = append(errors, fmt.Sprintf("%s: pod securityContext.runAsGroup must be %d", where, userID))
		}
		if kind == "StatefulSet" && !intEquals(podSC["fsGroup"], userID) {
			errors = append(errors, fmt.Sprintf("%s: pod securityContext.fsGroup must be %d", where, userID))
		}
		checkSeccomp(podSC, &errors, where+" pod")
		containers := specContainers(spec, true)
		if len(containers) == 0 {
			errors = append(errors, fmt.Sprintf("%s: no containers found", where))
		}
		expectedAdd := map[string]bool{}
		if kind == "DaemonSet" && mode == "ebpf" {
			expectedAdd["BPF"] = true
			expectedAdd["PERFMON"] = true
		}
		for _, container := range containers {
			cname := "<unnamed>"
			if s, ok := container["name"].(string); ok && s != "" {
				cname = s
			}
			cwhere := fmt.Sprintf("%s container %s", where, cname)
			sc := asMap(container["securityContext"])
			if !isTrue(sc["runAsNonRoot"]) {
				errors = append(errors, fmt.Sprintf("%s: runAsNonRoot must be true", cwhere))
			}
			if !intEquals(sc["runAsUser"], userID) {
				errors = append(errors, fmt.Sprintf("%s: runAsUser must be %d", cwhere, userID))
			}
			if !intEquals(sc["runAsGroup"], userID) {
				errors = append(errors, fmt.Sprintf("%s: runAsGroup must be %d", cwhere, userID))
			}
			requireFalse(sc, "allowPrivilegeEscalation", cwhere, &errors)
			requireFalse(sc, "privileged", cwhere, &errors)
			if !isTrue(sc["readOnlyRootFilesystem"]) {
				errors = append(errors, fmt.Sprintf("%s: readOnlyRootFilesystem must be true", cwhere))
			}
			caps := asMap(sc["capabilities"])
			var drop []string
			for _, c := range asList(caps["drop"]) {
				drop = append(drop, strings.ToUpper(fmt.Sprint(c)))
			}
			hasAll := false
			for _, d := range drop {
				if d == "ALL" {
					hasAll = true
				}
			}
			if !hasAll {
				errors = append(errors, fmt.Sprintf("%s: capabilities.drop must include ALL", cwhere))
			}
			var add []string
			for _, c := range asList(caps["add"]) {
				add = append(add, strings.ToUpper(fmt.Sprint(c)))
			}
			addSet := map[string]bool{}
			for _, a := range add {
				addSet[a] = true
			}
			matchAdd := len(addSet) == len(expectedAdd) && len(add) == len(expectedAdd)
			if matchAdd {
				for a := range expectedAdd {
					if !addSet[a] {
						matchAdd = false
					}
				}
			}
			if !matchAdd {
				expected := make([]string, 0, len(expectedAdd))
				for a := range expectedAdd {
					expected = append(expected, a)
				}
				sort.Strings(expected)
				errors = append(errors, fmt.Sprintf("%s: capabilities.add must be exactly %v, got %v", cwhere, expected, add))
			}
			checkSeccomp(sc, &errors, cwhere)
			for _, portRaw := range asList(container["ports"]) {
				port := asMap(portRaw)
				if port == nil {
					continue
				}
				if hp, ok := port["hostPort"]; ok && hp != nil && !sameJSONValue(hp, 0) {
					errors = append(errors, fmt.Sprintf("%s: hostPort is forbidden", cwhere))
				}
			}
		}
	}
	if workloadCount == 0 {
		errors = append(errors, "no workload pod templates found in rendered manifests")
	}
	validateCollectorRBAC(docs, &errors)

	var statefulsets []map[string]any
	for _, raw := range docs {
		if doc := asMap(raw); doc != nil && doc["kind"] == "StatefulSet" {
			statefulsets = append(statefulsets, doc)
		}
	}
	if len(statefulsets) != 1 {
		errors = append(errors, fmt.Sprintf("expected exactly one StatefulSet, found %d", len(statefulsets)))
	}
	serverPodLabels := map[string]any{}
	serverSelectorLabels := map[string]any{}
	var serverContainerPortPtr *int
	serverEnv := map[string]any{}
	mounts := map[string]map[string]any{}
	volumes := map[string]map[string]any{}
	probes := map[string]map[string]any{}
	if len(statefulsets) > 0 {
		sts := statefulsets[0]
		stsName, _ := asMap(sts["metadata"])["name"].(string)
		if !sameJSONValue(asMap(sts["spec"])["replicas"], 1) {
			errors = append(errors, fmt.Sprintf("StatefulSet/%s: replicas must be 1", stsName))
		}
		serverPodLabels = podLabels(sts)
		serverSelectorLabels = asMap(asMap(asMap(sts["spec"])["selector"])["matchLabels"])
		if !selectorMatches(serverSelectorLabels, serverPodLabels) {
			errors = append(errors, "StatefulSet selector.matchLabels must match server pod template labels")
		}
		if serverPodLabels["app.kubernetes.io/component"] != "server" {
			errors = append(errors, "server pod template labels must set app.kubernetes.io/component=server")
		}
		podSpec := asMap(asMap(asMap(sts["spec"])["template"])["spec"])
		serverContainers := specContainers(podSpec, false)
		serverCfgCMName := ""
		if len(serverContainers) == 0 {
			errors = append(errors, "server StatefulSet has no container")
		} else {
			serverC := serverContainers[0]
			if commandOverridden(serverC["command"]) {
				errors = append(errors, "server container must not override image ENTRYPOINT with command")
			}
			args := stringSlice(serverC["args"])
			for _, a := range args {
				if a == "serve" {
					errors = append(errors, "server container args must not duplicate ENTRYPOINT 'serve'")
					break
				}
			}
			if !reflect.DeepEqual(args, serverArgs) {
				errors = append(errors, fmt.Sprintf("server container args must be exactly %v, got %v", serverArgs, args))
			}
			ports := asList(serverC["ports"])
			if len(ports) != 1 || asMap(ports[0]) == nil {
				errors = append(errors, "server container must expose exactly one containerPort")
			} else {
				port := asMap(ports[0])["containerPort"]
				if !sameJSONValue(port, serverContainerPort) {
					errors = append(errors, fmt.Sprintf("server containerPort must be %d, got %v", serverContainerPort, port))
				} else if p, ok := asInt(port); ok && p != 0 {
					serverContainerPortPtr = &p
				}
			}
			env := map[string]any{}
			for _, envRaw := range asList(serverC["env"]) {
				envEntry := asMap(envRaw)
				if envEntry == nil {
					continue
				}
				if envName, ok := envEntry["name"].(string); ok {
					env[envName] = envEntry
				}
			}
			serverEnv = env
			sessionEnv := asMap(env["VULNFROG_SESSION_SECRET"])
			if sessionEnv == nil || len(sessionEnv) == 0 {
				errors = append(errors, "server container missing VULNFROG_SESSION_SECRET env")
			} else {
				ref := asMap(asMap(sessionEnv["valueFrom"])["secretKeyRef"])
				if opt, ok := ref["optional"].(bool); !ok || opt {
					errors = append(errors, "VULNFROG_SESSION_SECRET secretKeyRef must be required (optional: false)")
				}
				nameVal, _ := ref["name"].(string)
				keyVal, _ := ref["key"].(string)
				if nameVal == "" || keyVal == "" {
					errors = append(errors, "VULNFROG_SESSION_SECRET must use secretKeyRef")
				}
			}
			for _, envName := range []string{"VULNFROG_ADMIN_EMAIL", "VULNFROG_ADMIN_PASSWORD"} {
				if entryRaw, ok := env[envName]; ok {
					entry := asMap(entryRaw)
					ref := asMap(asMap(entry["valueFrom"])["secretKeyRef"])
					if opt, ok := ref["optional"].(bool); !ok || !opt {
						errors = append(errors, fmt.Sprintf("%s secretKeyRef must be optional: true", envName))
					}
				}
			}
			mounts = map[string]map[string]any{}
			for _, mRaw := range asList(serverC["volumeMounts"]) {
				if m := asMap(mRaw); m != nil {
					if mp, ok := m["mountPath"].(string); ok {
						mounts[mp] = m
					}
				}
			}
			cfgMount := mounts["/etc/vulnfrog/server.yaml"]
			if cfgMount == nil || !isTrue(cfgMount["readOnly"]) || !sameJSONValue(cfgMount["subPath"], "server.yaml") {
				errors = append(errors, "server must mount config read-only at /etc/vulnfrog/server.yaml with subPath server.yaml")
			}
			if _, ok := mounts["/data"]; !ok {
				errors = append(errors, "server must mount /data")
			}
			tmpMount := mounts["/tmp"]
			if tmpMount == nil {
				errors = append(errors, "server must mount bounded emptyDir at /tmp")
			}
			volumes = map[string]map[string]any{}
			for _, vRaw := range asList(podSpec["volumes"]) {
				if v := asMap(vRaw); v != nil {
					if nameVal, ok := v["name"].(string); ok {
						volumes[nameVal] = v
					}
				}
			}
			if cfgMount != nil {
				cfgVol := volumes[fmt.Sprint(cfgMount["name"])]
				cmRef := asMap(cfgVol["configMap"])
				if cmRef != nil {
					if cmName, ok := cmRef["name"].(string); ok {
						serverCfgCMName = cmName
					}
				}
				hasItem := false
				for _, itemRaw := range asList(cmRef["items"]) {
					item := asMap(itemRaw)
					if item != nil && item["key"] == "server.yaml" && item["path"] == "server.yaml" {
						hasItem = true
					}
				}
				cmData := configmapData[serverCfgCMName]
				_, hasYaml := cmData["server.yaml"]
				cmName, _ := cmRef["name"].(string)
				if cmRef == nil || cmName == "" || !hasYaml || !hasItem {
					errors = append(errors, "server /etc/vulnfrog/server.yaml mount must reference a ConfigMap whose data and projection contain server.yaml")
				}
			}
			for volName, vol := range volumes {
				sources := volumeSources(vol)
				if _, ok := sources["hostPath"]; ok {
					errors = append(errors, fmt.Sprintf("server StatefulSet must not use hostPath volume %q", volName))
				}
				if len(sources) != 1 {
					errors = append(errors, fmt.Sprintf("server StatefulSet volume %q has unsupported source %v", volName, sortedMapKeys(sources)))
				} else {
					for key := range sources {
						if key != "configMap" && key != "secret" && key != "emptyDir" {
							errors = append(errors, fmt.Sprintf("server StatefulSet volume %q has unsupported source %v", volName, sortedMapKeys(sources)))
							break
						}
					}
				}
			}
			checkConfigMapRefs(volumes, asList(serverC["volumeMounts"]), "server StatefulSet", &errors, renderedConfigMaps)
			for _, c := range specContainers(podSpec, true) {
				cname := "<unnamed>"
				if s, ok := c["name"].(string); ok && s != "" {
					cname = s
				}
				if truthy(c["envFrom"]) {
					errors = append(errors, fmt.Sprintf("server container %q must not use envFrom", cname))
				}
				for _, arg := range asList(c["args"]) {
					argText := strings.ToLower(fmt.Sprint(arg))
					if strings.HasPrefix(argText, "--enroll") || strings.Contains(argText, "enroll") {
						errors = append(errors, fmt.Sprintf("server container %q must not receive enrollment arguments", cname))
					}
				}
				for _, envRaw := range asList(c["env"]) {
					envEntry := asMap(envRaw)
					if envEntry == nil {
						continue
					}
					envName, _ := envEntry["name"].(string)
					upper := strings.ToUpper(envName)
					if forbiddenAgentEnv[envName] || strings.Contains(upper, "ENROLL") || strings.Contains(upper, "AGENT_TOKEN") {
						errors = append(errors, fmt.Sprintf("server container %q must not receive enrollment/agent token env %s", cname, envName))
					}
					if _, ok := envEntry["secretRef"]; ok {
						errors = append(errors, fmt.Sprintf("server container %q must not use env secretRef %s", cname, envName))
					}
				}
				for _, mountRaw := range asList(c["volumeMounts"]) {
					mount := asMap(mountRaw)
					if mount == nil {
						continue
					}
					mountPath, _ := mount["mountPath"].(string)
					vol := volumes[fmt.Sprint(mount["name"])]
					if vol != nil {
						if _, isSecret := volumeSources(vol)["secret"]; isSecret {
							if mountPath != "/etc/vulnfrog/tls" || !isTrue(mount["readOnly"]) {
								errors = append(errors, fmt.Sprintf("server container %q may mount a Secret only read-only at /etc/vulnfrog/tls", cname))
							}
						}
					}
					if mountPath == "/var/lib/vulnfrog-agent/agent.token" && !isTrue(mount["readOnly"]) {
						errors = append(errors, fmt.Sprintf("server container %q agent.token mount must be readOnly", cname))
					}
				}
			}
			for volName, vol := range volumes {
				if _, isSecret := volumeSources(vol)["secret"]; isSecret && volName != "tls" {
					errors = append(errors, fmt.Sprintf("server StatefulSet secret volume %q is only allowed for TLS", volName))
				}
			}
			if tmpMount != nil {
				tmpVol := volumes[fmt.Sprint(tmpMount["name"])]
				if _, ok := tmpVol["emptyDir"]; !ok {
					errors = append(errors, "server /tmp volume must be emptyDir")
				}
				emptyDir := asMap(tmpVol["emptyDir"])
				if !sameJSONValue(emptyDir["sizeLimit"], "64Mi") {
					errors = append(errors, "server /tmp emptyDir must have sizeLimit 64Mi")
				}
			}
			dataMount := mounts["/data"]
			if dataMount != nil && !sameJSONValue(dataMount["name"], "data") {
				errors = append(errors, "server /data mount must reference the data PVC")
			}
			dataVolume := volumes["data"]
			if dataVolume != nil {
				if _, ok := dataVolume["emptyDir"]; ok {
					errors = append(errors, "server /data must not use an emptyDir volume")
				}
			}
			var dataPVC map[string]any
			for _, vctRaw := range asList(asMap(sts["spec"])["volumeClaimTemplates"]) {
				vct := asMap(vctRaw)
				if vct != nil && asMap(vct["metadata"])["name"] == "data" {
					dataPVC = vct
				}
			}
			if dataPVC == nil {
				errors = append(errors, "server StatefulSet must define a 'data' volumeClaimTemplate")
			} else if !sameJSONValue(asMap(dataPVC["spec"])["accessModes"], []any{"ReadWriteOnce"}) {
				errors = append(errors, "server StatefulSet data volumeClaimTemplate spec.accessModes must be exactly ['ReadWriteOnce']")
			}
			if dataMount != nil && dataVolume != nil {
				errors = append(errors, "server /data must be backed by volumeClaimTemplates, not a pod volume")
			}
			probes = map[string]map[string]any{
				"readiness": asMap(serverC["readinessProbe"]),
				"liveness":  asMap(serverC["livenessProbe"]),
			}
			for _, probeSpec := range []struct {
				name string
				path string
			}{{"readiness", "/api/v1/ready"}, {"liveness", "/api/v1/health"}} {
				http := asMap(asMap(probes[probeSpec.name])["httpGet"])
				if http["path"] != probeSpec.path {
					errors = append(errors, fmt.Sprintf("server %sProbe must GET %s", probeSpec.name, probeSpec.path))
				}
			}
		}
		var serverCfg map[string]any
		if serverCfgCMName != "" {
			if yamlText, ok := configmapData[serverCfgCMName]["server.yaml"].(string); ok {
				parsed, err := loadYamlOne(yamlText, "server.yaml")
				if err != nil {
					errors = append(errors, err.Error())
				} else if s := asMap(parsed["server"]); s != nil {
					serverCfg = s
				} else {
					serverCfg = map[string]any{}
				}
			}
		}
		if serverCfg == nil {
			errors = append(errors, "missing server ConfigMap with server.yaml")
		} else {
			validateServerConfig(serverCfg, serverEnv, mounts, volumes, probes, &errors)
		}
	}
	services := []map[string]any{}
	for _, raw := range docs {
		if doc := asMap(raw); doc != nil && doc["kind"] == "Service" {
			services = append(services, doc)
		}
	}
	var regularService map[string]any
	var headlessServices []map[string]any
	for _, svc := range services {
		svcSpec := asMap(svc["spec"])
		if svcSpec["clusterIP"] == "None" {
			headlessServices = append(headlessServices, svc)
		} else {
			regularService = svc
		}
		svcName, _ := asMap(svc["metadata"])["name"].(string)
		if svcSpec["type"] != "ClusterIP" {
			errors = append(errors, fmt.Sprintf("Service/%s: type must be ClusterIP", svcName))
		}
		if !selectorMatches(svcSpec["selector"], serverPodLabels) {
			errors = append(errors, fmt.Sprintf("Service/%s: selector must match server pod labels", svcName))
		}
	}
	if regularService == nil {
		errors = append(errors, "missing ClusterIP server Service")
	}
	if len(headlessServices) == 0 {
		errors = append(errors, "missing headless Service")
	}
	if regularService != nil {
		ports := asList(asMap(regularService["spec"])["ports"])
		if len(ports) != 1 || asMap(ports[0]) == nil || !isIntValue(asMap(ports[0])["port"]) {
			errors = append(errors, "server Service must expose exactly one integer port")
		} else {
			target := asMap(ports[0])["targetPort"]
			if serverContainerPortPtr != nil && !sameJSONValue(target, *serverContainerPortPtr) {
				errors = append(errors, fmt.Sprintf("server Service targetPort must be %d, got %v", *serverContainerPortPtr, target))
			}
		}
	}
	for _, svc := range headlessServices {
		ports := asList(asMap(svc["spec"])["ports"])
		if len(ports) != 1 || asMap(ports[0]) == nil || !isIntValue(asMap(ports[0])["port"]) {
			errors = append(errors, "headless Service must expose exactly one integer port")
		}
	}
	if len(statefulsets) > 0 && len(headlessServices) > 0 {
		headlessNames := map[string]bool{}
		for _, svc := range headlessServices {
			name, _ := asMap(svc["metadata"])["name"].(string)
			headlessNames[name] = true
		}
		svcName := fmt.Sprint(asMap(statefulsets[0]["spec"])["serviceName"])
		if !headlessNames[svcName] {
			errors = append(errors, "StatefulSet serviceName must reference the headless Service")
		}
	}

	var daemonsets []map[string]any
	for _, raw := range docs {
		if doc := asMap(raw); doc != nil && doc["kind"] == "DaemonSet" {
			daemonsets = append(daemonsets, doc)
		}
	}
	if len(daemonsets) != 1 {
		errors = append(errors, fmt.Sprintf("expected exactly one DaemonSet, found %d", len(daemonsets)))
	}
	agentPodLabels := map[string]any{}
	var agentCfg map[string]any
	agentCfgMapName := ""
	var agentCfgCandidates []string
	for _, raw := range docs {
		if doc := asMap(raw); doc != nil && doc["kind"] == "ConfigMap" {
			if _, ok := asMap(doc["data"])["agent.yaml"]; ok {
				name, _ := asMap(doc["metadata"])["name"].(string)
				agentCfgCandidates = append(agentCfgCandidates, name)
			}
		}
	}
	if len(agentCfgCandidates) == 1 {
		agentCfgMapName = agentCfgCandidates[0]
		if yamlText, ok := configmapData[agentCfgMapName]["agent.yaml"].(string); ok {
			parsed, err := loadYamlOne(yamlText, "agent.yaml")
			if err != nil {
				errors = append(errors, err.Error())
			} else if a := asMap(parsed["agent"]); a != nil {
				agentCfg = a
			} else {
				agentCfg = map[string]any{}
			}
		}
	} else if len(agentCfgCandidates) > 1 {
		sorted := append([]string(nil), agentCfgCandidates...)
		sort.Strings(sorted)
		errors = append(errors, fmt.Sprintf("expected exactly one agent ConfigMap with agent.yaml, found %v", sorted))
	}
	if len(daemonsets) > 0 {
		ds := daemonsets[0]
		agentPodLabels = podLabels(ds)
		dsSelector := asMap(asMap(asMap(ds["spec"])["selector"])["matchLabels"])
		if !selectorMatches(dsSelector, agentPodLabels) {
			errors = append(errors, "DaemonSet selector.matchLabels must match agent pod template labels")
		}
		if agentPodLabels["app.kubernetes.io/component"] != "agent" {
			errors = append(errors, "agent pod template labels must set app.kubernetes.io/component=agent")
		}
		podSpec := asMap(asMap(asMap(ds["spec"])["template"])["spec"])
		saName, _ := podSpec["serviceAccountName"].(string)
		saLegacy, _ := podSpec["serviceAccount"].(string)
		if saName != "" || saLegacy != "" {
			errors = append(errors, "agent DaemonSet must not set serviceAccountName or serviceAccount")
		}
		agentNodeSelector := asMap(podSpec["nodeSelector"])
		if agentNodeSelector == nil || agentNodeSelector["kubernetes.io/os"] != "linux" {
			errors = append(errors, "agent DaemonSet spec.template.spec.nodeSelector must set kubernetes.io/os=linux")
		}
		agentContainers := specContainers(podSpec, false)
		allAgentContainers := specContainers(podSpec, true)
		for _, extraC := range allAgentContainers {
			cname := "<unnamed>"
			if s, ok := extraC["name"].(string); ok && s != "" {
				cname = s
			}
			if commandOverridden(extraC["command"]) {
				errors = append(errors, fmt.Sprintf("agent container %q must not override command (image entrypoint only)", cname))
			}
			if truthy(extraC["envFrom"]) {
				errors = append(errors, fmt.Sprintf("agent container %q must not use envFrom", cname))
			}
			for _, arg := range asList(extraC["args"]) {
				if strings.Contains(strings.ToLower(fmt.Sprint(arg)), "enroll") {
					errors = append(errors, fmt.Sprintf("agent container %q must not receive enrollment arguments %v", cname, arg))
				}
			}
			for _, envRaw := range asList(extraC["env"]) {
				envEntry := asMap(envRaw)
				if envEntry == nil {
					continue
				}
				envName, _ := envEntry["name"].(string)
				upper := strings.ToUpper(envName)
				if forbiddenAgentEnv[envName] || strings.Contains(upper, "ENROLL") || strings.Contains(upper, "AGENT_TOKEN") {
					errors = append(errors, fmt.Sprintf("agent container %q must not receive enrollment/agent token env %s", cname, envName))
				}
				valueFrom := asMap(envEntry["valueFrom"])
				if valueFrom != nil {
					if _, ok := valueFrom["secretKeyRef"]; ok {
						errors = append(errors, fmt.Sprintf("agent container %q must not consume Secret env %s", cname, envName))
					}
				}
				if _, ok := envEntry["secretRef"]; ok {
					errors = append(errors, fmt.Sprintf("agent container %q must not consume Secret env %s", cname, envName))
				}
			}
		}
		if len(agentContainers) == 0 {
			errors = append(errors, "agent DaemonSet has no container")
		} else {
			agentC := agentContainers[0]
			args := stringSlice(agentC["args"])
			expectedArgs := []string{
				"run",
				"--config=/etc/vulnfrog/agent.yaml",
				"--state-file=/var/lib/vulnfrog-agent/agent.token",
				"--node-posture",
				"--node-name=$(VULNFROG_NODE_NAME)",
			}
			if mode == "ebpf" {
				expectedArgs = append(expectedArgs, "--enable-ebpf")
			}
			for _, a := range args {
				if strings.Contains(strings.ToLower(a), "enroll") {
					errors = append(errors, "agent must not receive enrollment arguments")
					break
				}
			}
			if !reflect.DeepEqual(args, expectedArgs) {
				errors = append(errors, fmt.Sprintf("agent args must be exactly %v, got %v", expectedArgs, args))
			}
			env := map[string]any{}
			for _, envRaw := range asList(agentC["env"]) {
				if envEntry := asMap(envRaw); envEntry != nil {
					if envName, ok := envEntry["name"].(string); ok {
						env[envName] = envEntry
					}
				}
			}
			nodeEnv := asMap(env["VULNFROG_NODE_NAME"])
			if nodeEnv == nil {
				errors = append(errors, "agent container missing VULNFROG_NODE_NAME downward API env")
			} else {
				if _, ok := nodeEnv["value"]; ok {
					errors = append(errors, "VULNFROG_NODE_NAME must not set inline value; use fieldRef spec.nodeName")
				}
				fieldRef := asMap(asMap(nodeEnv["valueFrom"])["fieldRef"])
				if fieldRef["fieldPath"] != "spec.nodeName" {
					errors = append(errors, "VULNFROG_NODE_NAME must use fieldRef spec.nodeName")
				}
			}
			for _, podEnvSpec := range []struct {
				name string
				path string
			}{{"VULNFROG_POD_NAME", "metadata.name"}, {"VULNFROG_POD_NAMESPACE", "metadata.namespace"}} {
				podEnv := asMap(env[podEnvSpec.name])
				if podEnv == nil {
					continue
				}
				if _, ok := podEnv["value"]; ok {
					errors = append(errors, fmt.Sprintf("%s must not set inline value; use fieldRef %s", podEnvSpec.name, podEnvSpec.path))
				}
				fieldRef := asMap(asMap(podEnv["valueFrom"])["fieldRef"])
				if fieldRef["fieldPath"] != podEnvSpec.path {
					errors = append(errors, fmt.Sprintf("%s must use fieldRef %s", podEnvSpec.name, podEnvSpec.path))
				}
			}
			for envName, envObjRaw := range env {
				envObj := asMap(envObjRaw)
				upper := strings.ToUpper(envName)
				if forbiddenAgentEnv[envName] || strings.Contains(upper, "ENROLL") || strings.Contains(upper, "AGENT_TOKEN") {
					errors = append(errors, fmt.Sprintf("agent container must not receive enrollment/agent token env %s", envName))
				}
				if envName != "VULNFROG_NODE_NAME" && envName != "VULNFROG_POD_NAME" && envName != "VULNFROG_POD_NAMESPACE" && envName != "SSL_CERT_FILE" {
					errors = append(errors, fmt.Sprintf("agent container has unexpected env %q", envName))
				}
				valueFrom := asMap(envObj["valueFrom"])
				if valueFrom != nil {
					if _, ok := valueFrom["secretKeyRef"]; ok {
						errors = append(errors, fmt.Sprintf("agent container must not consume Secret env %s", envName))
					}
				}
				if _, ok := envObj["secretRef"]; ok {
					errors = append(errors, fmt.Sprintf("agent container must not consume Secret env %s", envName))
				}
			}
			volumes = map[string]map[string]any{}
			for _, vRaw := range asList(podSpec["volumes"]) {
				if v := asMap(vRaw); v != nil {
					if name, ok := v["name"].(string); ok {
						volumes[name] = v
					}
				}
			}
			mountsList := asList(agentC["volumeMounts"])
			mounts = map[string]map[string]any{}
			mountByName := map[string]map[string]any{}
			for _, mRaw := range mountsList {
				if m := asMap(mRaw); m != nil {
					if mp, ok := m["mountPath"].(string); ok {
						mounts[mp] = m
					}
					if name, ok := m["name"].(string); ok {
						mountByName[name] = m
					}
				}
			}
			checkConfigMapRefs(volumes, mountsList, "agent DaemonSet", &errors, renderedConfigMaps)
			agentConfigVol := volumes["agent-config"]
			agentConfigMount := mounts["/etc/vulnfrog/agent.yaml"]
			if agentConfigVol == nil {
				errors = append(errors, "agent DaemonSet must define the agent-config volume")
			} else {
				cm := asMap(agentConfigVol["configMap"])
				cmName, _ := cm["name"].(string)
				if cm == nil || cmName != agentCfgMapName {
					errors = append(errors, "agent-config volume must reference the rendered agent ConfigMap")
				}
				hasItem := false
				for _, itemRaw := range asList(cm["items"]) {
					item := asMap(itemRaw)
					if item != nil && item["key"] == "agent.yaml" && item["path"] == "agent.yaml" {
						hasItem = true
					}
				}
				_, hasYaml := configmapData[cmName]["agent.yaml"]
				if cmName == "" || !hasYaml || !hasItem {
					errors = append(errors, "agent-config volume must reference a ConfigMap whose data and projection contain agent.yaml")
				}
			}
			if agentConfigMount == nil {
				errors = append(errors, "agent DaemonSet must mount agent-config read-only at /etc/vulnfrog/agent.yaml")
			} else {
				if agentConfigMount["name"] != "agent-config" {
					errors = append(errors, "agent /etc/vulnfrog/agent.yaml mount must reference the agent-config volume")
				}
				if !isTrue(agentConfigMount["readOnly"]) {
					errors = append(errors, "agent agent-config mount must be readOnly")
				}
				if agentConfigMount["subPath"] != "agent.yaml" {
					errors = append(errors, "agent agent-config mount must use subPath agent.yaml")
				}
			}
			for _, c := range allAgentContainers {
				cname := "<unnamed>"
				if s, ok := c["name"].(string); ok && s != "" {
					cname = s
				}
				for _, mountRaw := range asList(c["volumeMounts"]) {
					mount := asMap(mountRaw)
					if mount == nil {
						continue
					}
					mountPath, _ := mount["mountPath"].(string)
					mountName, _ := mount["name"].(string)
					if mountPath == "/var/lib/vulnfrog-agent/agent.token" || mountName == "node-token" {
						if !isTrue(mount["readOnly"]) {
							errors = append(errors, fmt.Sprintf("agent container %q token mount must be readOnly", cname))
						}
						if mountName != "node-token" || mountPath != "/var/lib/vulnfrog-agent/agent.token" {
							errors = append(errors, fmt.Sprintf("agent container %q node-token volume must mount only at /var/lib/vulnfrog-agent/agent.token", cname))
						}
					}
					vol := volumes[mountName]
					if vol != nil {
						sources := volumeSources(vol)
						if _, ok := sources["secret"]; ok {
							errors = append(errors, fmt.Sprintf("agent container %q must not mount secret/projected volume %q", cname, mountName))
						} else if _, ok := sources["projected"]; ok {
							errors = append(errors, fmt.Sprintf("agent container %q must not mount secret/projected volume %q", cname, mountName))
						}
					}
				}
			}
			for volName, vol := range volumes {
				sources := volumeSources(vol)
				if len(sources) != 1 {
					errors = append(errors, fmt.Sprintf("agent volume %q must have exactly one source type", volName))
				}
				var bad []string
				for key := range sources {
					if key != "configMap" && key != "hostPath" && key != "emptyDir" {
						bad = append(bad, key)
					}
				}
				sort.Strings(bad)
				if len(bad) > 0 {
					errors = append(errors, fmt.Sprintf("agent volume %q uses forbidden type(s) %v", volName, bad))
				}
				if _, ok := sources["configMap"]; ok {
					mount := mountByName[volName]
					if mount == nil || (mount["mountPath"] != "/etc/vulnfrog/agent.yaml" && mount["mountPath"] != "/etc/ssl/certs/vulnfrog-ca.crt") {
						errors = append(errors, fmt.Sprintf("agent ConfigMap volume %q is not an allowed config/CA mount", volName))
					} else if !isTrue(mount["readOnly"]) {
						errors = append(errors, fmt.Sprintf("agent ConfigMap mount %v must be readOnly", mount["mountPath"]))
					}
				}
				if _, ok := sources["emptyDir"]; ok {
					mount := mountByName[volName]
					if mount == nil || mount["mountPath"] != "/tmp" || isTrue(mount["readOnly"]) {
						errors = append(errors, fmt.Sprintf("agent emptyDir volume %q must only back /tmp", volName))
					}
					emptyDir := asMap(sources["emptyDir"])
					if emptyDir == nil || !truthy(emptyDir["sizeLimit"]) {
						errors = append(errors, fmt.Sprintf("agent emptyDir volume %q must be bounded", volName))
					}
				}
				if _, ok := sources["hostPath"]; ok {
					mount := mountByName[volName]
					if mount == nil {
						errors = append(errors, fmt.Sprintf("agent hostPath volume %q must be mounted read-only", volName))
					}
					hp := asMap(sources["hostPath"])
					if hp == nil {
						hp = map[string]any{}
					}
					path, _ := hp["path"].(string)
					if path == "/" || path == "/proc" || path == "/proc/" || strings.HasPrefix(path, "/proc/") {
						errors = append(errors, fmt.Sprintf("agent must never mount / or /proc (found %q)", path))
					}
					if path == "/sys" || path == "/dev" || strings.HasPrefix(path, "/dev/") {
						errors = append(errors, fmt.Sprintf("agent must not mount broad host path %q", path))
					}
					for _, sock := range forbiddenSocketStrings {
						if strings.Contains(path, sock) {
							errors = append(errors, fmt.Sprintf("agent must not mount daemon socket %q", path))
						}
					}
					mountPath := ""
					if mount != nil {
						mountPath, _ = mount["mountPath"].(string)
					}
					if _, ok := expectedHostMounts[mountPath]; !ok && mountPath != "/var/lib/vulnfrog-agent/agent.token" {
						errors = append(errors, fmt.Sprintf("agent has unexpected hostPath mount %q", mountPath))
					}
				}
			}
			tokenMount := mounts["/var/lib/vulnfrog-agent/agent.token"]
			if tokenMount == nil {
				errors = append(errors, "agent must mount per-node token at /var/lib/vulnfrog-agent/agent.token")
			} else {
				if !isTrue(tokenMount["readOnly"]) {
					errors = append(errors, "agent token mount must be readOnly")
				}
				tokenVol := volumes[fmt.Sprint(tokenMount["name"])]
				hostPath := asMap(tokenVol["hostPath"])
				if hostPath == nil {
					errors = append(errors, "agent token volume must be hostPath for per-node credential")
				} else {
					if hostPath["type"] != "File" {
						errors = append(errors, "agent token hostPath must use type: File (fail closed)")
					}
					tokenPath, _ := hostPath["path"].(string)
					if !validNodeTokenPath(tokenPath) {
						errors = append(errors, fmt.Sprintf("agent token hostPath must be inside an approved credential directory, got %q", tokenPath))
					}
				}
			}
			for mountPath, mount := range mounts {
				vol := volumes[fmt.Sprint(mount["name"])]
				if vol == nil {
					continue
				}
				if _, ok := vol["hostPath"]; !ok {
					continue
				}
				hp := asMap(vol["hostPath"])
				if hp == nil {
					hp = map[string]any{}
				}
				path, _ := hp["path"].(string)
				if !isTrue(mount["readOnly"]) {
					errors = append(errors, fmt.Sprintf("agent hostPath mount %s must be readOnly", mountPath))
				}
				if expect, ok := expectedHostMounts[mountPath]; ok {
					allowed := false
					for _, p := range expect.paths {
						if path == p {
							allowed = true
						}
					}
					if !allowed {
						errors = append(errors, fmt.Sprintf("agent host mount %s uses disallowed host path %q", mountPath, path))
					}
					if hp["type"] != expect.kind {
						errors = append(errors, fmt.Sprintf("agent host mount %s hostPath.type must be %s", mountPath, expect.kind))
					}
				} else if mountPath != "/var/lib/vulnfrog-agent/agent.token" {
					errors = append(errors, fmt.Sprintf("agent has unexpected hostPath mount %q", mountPath))
				}
				if strings.HasPrefix(mountPath, "/sys/") && mode != "ebpf" {
					errors = append(errors, fmt.Sprintf("default profile must not mount %s", mountPath))
				}
			}
			if mode == "ebpf" {
				for _, path := range []string{"/sys/kernel/btf/vmlinux", "/sys/kernel/tracing"} {
					if _, ok := mounts[path]; !ok {
						errors = append(errors, fmt.Sprintf("ebpf profile must mount %s read-only", path))
					}
				}
			} else {
				profile := asMap(asMap(agentC["securityContext"])["seccompProfile"])
				if profile["type"] != "RuntimeDefault" {
					errors = append(errors, "default profile seccompProfile.type must be RuntimeDefault")
				}
				for _, path := range []string{"/sys/kernel/btf/vmlinux", "/sys/kernel/tracing"} {
					if _, ok := mounts[path]; ok {
						errors = append(errors, fmt.Sprintf("default profile must not mount %s", path))
					}
				}
			}
		}
	}
	if agentCfg == nil {
		errors = append(errors, "missing agent ConfigMap with agent.yaml")
	} else {
		if !validAgentServerURL(agentCfg["server_url"]) {
			errors = append(errors, "agent.yaml: server_url must be a canonical credential-free https:// URL without @, ?, #, or '..'")
		}
		if v, ok := agentCfg["logs_enabled"].(bool); !ok || v {
			errors = append(errors, "agent.yaml: logs_enabled must be false")
		}
		if v, ok := agentCfg["insecure_skip_tls"]; ok && v != nil {
			if b, okb := v.(bool); !okb || b {
				errors = append(errors, "agent.yaml: insecure_skip_tls must not be true")
			}
		}
		agentTLSMin, ok := agentCfg["tls_min_version"].(string)
		if !ok || (agentTLSMin != "1.2" && agentTLSMin != "1.3") {
			errors = append(errors, fmt.Sprintf("agent.yaml: tls_min_version must be a quoted string in ('1.2', '1.3'), got %v", agentCfg["tls_min_version"]))
		}
		if nestedLogsRaw, ok := agentCfg["logs"]; ok && nestedLogsRaw != nil {
			nestedLogs := asMap(nestedLogsRaw)
			if nestedLogs == nil {
				errors = append(errors, "agent.yaml: logs.enabled must be false")
			} else if v, ok := nestedLogs["enabled"].(bool); !ok || v {
				errors = append(errors, "agent.yaml: logs.enabled must be false")
			}
		}
		if v, ok := agentCfg["retain_process_args"].(bool); !ok || v {
			errors = append(errors, "agent.yaml: retain_process_args must be false")
		}
		dsVal, ok := agentCfg["docker_socket"].(string)
		if !ok || dsVal != "" {
			errors = append(errors, "agent.yaml: docker_socket must be empty")
		}
		for _, key := range []string{"tls_paths", "tls_endpoints"} {
			list, ok := agentCfg[key].([]any)
			if !ok || len(list) != 0 {
				errors = append(errors, fmt.Sprintf("agent.yaml: %s must be empty", key))
			}
		}
		wantEbpf := mode == "ebpf"
		ebpfVal, ok := agentCfg["ebpf_enabled"].(bool)
		if !ok || ebpfVal != wantEbpf {
			errors = append(errors, fmt.Sprintf("agent.yaml: ebpf_enabled must be %s", map[bool]string{true: "true", false: "false"}[wantEbpf]))
		}
		for _, forbiddenKey := range []string{"enrollment_token", "agent_token"} {
			if _, ok := agentCfg[forbiddenKey]; ok {
				errors = append(errors, fmt.Sprintf("agent.yaml must not contain %s", forbiddenKey))
			}
		}
	}
	var testPods []map[string]any
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "Pod" {
			continue
		}
		ann := asMap(asMap(doc["metadata"])["annotations"])
		if ann["helm.sh/hook"] == "test" {
			testPods = append(testPods, doc)
		}
	}
	if len(testPods) != 1 {
		errors = append(errors, fmt.Sprintf("expected exactly one Helm test readiness Pod, found %d", len(testPods)))
	}
	testPodLabels := map[string]any{}
	for _, pod := range testPods {
		testPodLabels = podLabels(pod)
		if testPodLabels["app.kubernetes.io/component"] != "readiness-test" {
			errors = append(errors, "readiness test pod must use distinct label app.kubernetes.io/component=readiness-test")
		}
		for _, c := range specContainers(asMap(pod["spec"]), false) {
			image := c["image"]
			if image != "curlimages/curl:8.12.1" {
				errors = append(errors, fmt.Sprintf("readiness test image must be curlimages/curl:8.12.1, got %v", image))
			}
			hasReady := false
			for _, a := range asList(c["args"]) {
				if strings.Contains(fmt.Sprint(a), "/api/v1/ready") {
					hasReady = true
				}
			}
			if !hasReady {
				errors = append(errors, "readiness test must check /api/v1/ready")
			}
		}
		podSpec := asMap(pod["spec"])
		for _, volRaw := range asList(podSpec["volumes"]) {
			vol := asMap(volRaw)
			if vol == nil {
				errors = append(errors, "readiness test pod volume must be a mapping")
				continue
			}
			sources := volumeSources(vol)
			if len(sources) != 1 || asMap(sources["emptyDir"]) == nil {
				errors = append(errors, fmt.Sprintf("readiness test pod volume %v must be emptyDir only", vol["name"]))
			} else {
				emptyDir := asMap(sources["emptyDir"])
				if !truthy(emptyDir["sizeLimit"]) {
					errors = append(errors, fmt.Sprintf("readiness test pod volume %v must be bounded", vol["name"]))
				}
			}
		}
		if testPodLabels["app.kubernetes.io/component"] == "server" {
			errors = append(errors, "readiness test pod must not carry server selector labels")
		}
		if len(serverPodLabels) > 0 && selectorMatches(serverSelectorLabels, testPodLabels) {
			errors = append(errors, "readiness test pod must not match the StatefulSet selector")
		}
		for _, svc := range services {
			if selectorMatches(asMap(svc["spec"])["selector"], testPodLabels) {
				errors = append(errors, "readiness test pod must not match the server Service selector")
			}
		}
	}
	var policies []map[string]any
	for _, raw := range docs {
		if doc := asMap(raw); doc != nil && doc["kind"] == "NetworkPolicy" {
			policies = append(policies, doc)
		}
	}
	var serverNP, agentNP, testNP map[string]any
	npByComponent := map[string][]map[string]any{"server": {}, "agent": {}, "readiness-test": {}}
	for _, np := range policies {
		npName, _ := asMap(np["metadata"])["name"].(string)
		spec := asMap(np["spec"])
		annotations := asMap(asMap(np["metadata"])["annotations"])
		selector := npMatchLabels(spec["podSelector"], fmt.Sprintf("NetworkPolicy/%s podSelector", npName), &errors, true, nil)
		component, _ := selector["app.kubernetes.io/component"].(string)
		if _, ok := npByComponent[component]; !ok {
			errors = append(errors, fmt.Sprintf("unexpected NetworkPolicy %q with unrecognized podSelector %v", npName, selector))
			continue
		}
		if component == "server" || component == "agent" {
			if _, ok := annotations["helm.sh/hook"]; ok {
				errors = append(errors, fmt.Sprintf("NetworkPolicy/%s: production NetworkPolicy must not have helm.sh/hook annotation", npName))
			}
		} else if annotations["helm.sh/hook"] != "test" {
			errors = append(errors, fmt.Sprintf("NetworkPolicy/%s: readiness test NetworkPolicy must have helm.sh/hook: test", npName))
		}
		npByComponent[component] = append(npByComponent[component], np)
	}
	for _, component := range []string{"server", "agent", "readiness-test"} {
		items := npByComponent[component]
		if len(items) == 0 {
			if component == "server" {
				errors = append(errors, "missing NetworkPolicy selecting server pods")
			} else if component == "agent" {
				errors = append(errors, "missing NetworkPolicy selecting agent pods")
			} else {
				errors = append(errors, "missing Helm test NetworkPolicy selecting readiness-test pods")
			}
		} else if len(items) > 1 {
			errors = append(errors, fmt.Sprintf("expected exactly one NetworkPolicy selecting %s pods, found %d", component, len(items)))
		}
	}
	if len(npByComponent["server"]) > 0 {
		serverNP = npByComponent["server"][0]
	}
	if len(npByComponent["agent"]) > 0 {
		agentNP = npByComponent["agent"][0]
	}
	if len(npByComponent["readiness-test"]) > 0 {
		testNP = npByComponent["readiness-test"][0]
	}
	npSelector := func(np map[string]any) map[string]any {
		return asMap(asMap(asMap(np["spec"])["podSelector"])["matchLabels"])
	}
	if serverNP != nil {
		sel := npSelector(serverNP)
		if !selectorMatches(sel, serverPodLabels) {
			errors = append(errors, "server NetworkPolicy podSelector must match server pod labels")
		}
		if len(testPodLabels) > 0 && selectorMatches(sel, testPodLabels) {
			errors = append(errors, "server NetworkPolicy must not select readiness test pods")
		}
	}
	if agentNP != nil {
		if !selectorMatches(npSelector(agentNP), agentPodLabels) {
			errors = append(errors, "agent NetworkPolicy podSelector must match agent pod labels")
		}
	}
	if testNP != nil && len(testPodLabels) > 0 {
		if !selectorMatches(npSelector(testNP), testPodLabels) {
			errors = append(errors, "readiness test NetworkPolicy podSelector must match test pod labels")
		}
		annotations := asMap(asMap(testNP["metadata"])["annotations"])
		if annotations["helm.sh/hook"] != "test" {
			errors = append(errors, "readiness test NetworkPolicy must be a helm.sh/hook: test resource")
		}
	}
	targetPort := serverContainerPort
	if serverContainerPortPtr != nil {
		targetPort = *serverContainerPortPtr
	}
	if agentNP != nil {
		spec := asMap(agentNP["spec"])
		types := map[string]bool{}
		for _, t := range asList(spec["policyTypes"]) {
			if s, ok := t.(string); ok {
				types[s] = true
			}
		}
		if !types["Ingress"] || !types["Egress"] {
			errors = append(errors, "agent NetworkPolicy policyTypes must include Ingress and Egress")
		}
		if ingress, ok := spec["ingress"].([]any); !ok || len(ingress) != 0 {
			errors = append(errors, "agent NetworkPolicy ingress must be [] (deny all)")
		}
		egress := asList(spec["egress"])
		if len(egress) != 2 {
			errors = append(errors, fmt.Sprintf("agent NetworkPolicy must have exactly 2 egress rules, got %d", len(egress)))
		}
		sawServer := false
		sawDNS := false
		for _, rule := range egress {
			kinds := validateEgressRule(rule, "agent NetworkPolicy egress", &errors, targetPort, serverPodLabels, "kube-system")
			if kinds != nil {
				sawServer = sawServer || kinds["server"]
				sawDNS = sawDNS || kinds["dns"]
			}
		}
		if !sawServer {
			errors = append(errors, "agent NetworkPolicy missing egress to server pods")
		}
		if !sawDNS {
			errors = append(errors, "agent NetworkPolicy missing DNS egress")
		}
	}
	if serverNP != nil {
		spec := asMap(serverNP["spec"])
		types := map[string]bool{}
		for _, t := range asList(spec["policyTypes"]) {
			if s, ok := t.(string); ok {
				types[s] = true
			}
		}
		if !types["Ingress"] || !types["Egress"] {
			errors = append(errors, "server NetworkPolicy policyTypes must include Ingress and Egress")
		}
		ingress := asList(spec["ingress"])
		if len(ingress) == 0 {
			errors = append(errors, "server NetworkPolicy must allow agent and readiness-test ingress on container port")
		}
		sawAgent := false
		sawTest := false
		for _, ruleRaw := range ingress {
			rule := asMap(ruleRaw)
			if rule == nil {
				errors = append(errors, "server NetworkPolicy ingress rule must be a mapping")
				continue
			}
			fromPeers := rule["from"]
			if !validatePeerList(fromPeers, "server NetworkPolicy ingress", &errors) {
				continue
			}
			ports := validatePorts(rule["ports"], "server NetworkPolicy ingress", &errors)
			for _, p := range ports {
				if p.proto != "TCP" || !sameJSONValue(p.number, targetPort) {
					errors = append(errors, fmt.Sprintf("server NetworkPolicy ingress must allow only container TCP port %d", targetPort))
				}
			}
			for _, peerRaw := range asList(fromPeers) {
				peer := asMap(peerRaw)
				if peer == nil || len(peer) != 1 || asMap(peer["podSelector"]) == nil {
					errors = append(errors, "server NetworkPolicy ingress peers must be podSelectors only (no ipBlock or namespaceSelector)")
					continue
				}
				podSel := asMap(peer["podSelector"])
				if podSel == nil || len(podSel) != 1 || len(asMap(podSel["matchLabels"])) == 0 {
					errors = append(errors, "server NetworkPolicy ingress podSelector must have non-empty matchLabels only")
					continue
				}
				ml := asMap(podSel["matchLabels"])
				if len(ml) != len(npRequiredMatchLabels) {
					errors = append(errors, fmt.Sprintf("server NetworkPolicy ingress peer must have exact labels %v, got %v", sortedKeys(npRequiredMatchLabels), sortedMapKeys(ml)))
					continue
				}
				keysOK := true
				for k := range ml {
					if !npRequiredMatchLabels[k] {
						keysOK = false
					}
				}
				if !keysOK {
					errors = append(errors, fmt.Sprintf("server NetworkPolicy ingress peer must have exact labels %v, got %v", sortedKeys(npRequiredMatchLabels), sortedMapKeys(ml)))
					continue
				}
				peerComponent, _ := ml["app.kubernetes.io/component"].(string)
				if peerComponent != "agent" && peerComponent != "readiness-test" {
					errors = append(errors, "server NetworkPolicy ingress peer must select agent or readiness-test component")
					continue
				}
				if peerComponent == "agent" && selectorMatches(ml, agentPodLabels) {
					sawAgent = true
				} else if peerComponent == "readiness-test" && len(testPodLabels) > 0 && selectorMatches(ml, testPodLabels) {
					sawTest = true
				} else {
					errors = append(errors, fmt.Sprintf("server NetworkPolicy ingress peer must select only agent or readiness-test pods, got %v", ml))
				}
			}
		}
		if !sawAgent {
			errors = append(errors, "server NetworkPolicy must allow ingress from agent pods on container port")
		}
		if len(testPodLabels) > 0 && !sawTest {
			errors = append(errors, "server NetworkPolicy must allow ingress from readiness-test pods on container port")
		}
		if egress, ok := spec["egress"].([]any); !ok || len(egress) != 0 {
			errors = append(errors, "server NetworkPolicy egress must be [] by default")
		}
	}
	if testNP != nil {
		spec := asMap(testNP["spec"])
		types := map[string]bool{}
		for _, t := range asList(spec["policyTypes"]) {
			if s, ok := t.(string); ok {
				types[s] = true
			}
		}
		if !types["Ingress"] || !types["Egress"] {
			errors = append(errors, "readiness test NetworkPolicy policyTypes must include Ingress and Egress")
		}
		if ingress, ok := spec["ingress"].([]any); !ok || len(ingress) != 0 {
			errors = append(errors, "readiness test NetworkPolicy ingress must be [] (deny all)")
		}
		egress := asList(spec["egress"])
		if len(egress) != 2 {
			errors = append(errors, fmt.Sprintf("readiness test NetworkPolicy must have exactly 2 egress rules, got %d", len(egress)))
		}
		sawServer := false
		sawDNS := false
		for _, rule := range egress {
			kinds := validateEgressRule(rule, "readiness test NetworkPolicy egress", &errors, targetPort, serverPodLabels, "kube-system")
			if kinds != nil {
				sawServer = sawServer || kinds["server"]
				sawDNS = sawDNS || kinds["dns"]
			}
		}
		if !sawServer {
			errors = append(errors, "readiness test NetworkPolicy missing egress to server pods")
		}
		if !sawDNS {
			errors = append(errors, "readiness test NetworkPolicy missing DNS egress")
		}
	}
	return errors
}

func syntheticLabels(component string) map[string]any {
	return map[string]any{
		"helm.sh/chart":                "vulnfrog-0.7.0",
		"app.kubernetes.io/name":       "vulnfrog",
		"app.kubernetes.io/instance":   "vulnfrog",
		"app.kubernetes.io/version":    "0.22.0",
		"app.kubernetes.io/managed-by": "Helm",
		"app.kubernetes.io/component":  component,
	}
}

func syntheticSelector(component string) map[string]any {
	return map[string]any{
		"app.kubernetes.io/name":      "vulnfrog",
		"app.kubernetes.io/instance":  "vulnfrog",
		"app.kubernetes.io/component": component,
	}
}

func syntheticSecurityContext(add []any) map[string]any {
	if add == nil {
		add = []any{}
	}
	return map[string]any{
		"runAsNonRoot":             true,
		"runAsUser":                userID,
		"runAsGroup":               userID,
		"allowPrivilegeEscalation": false,
		"privileged":               false,
		"readOnlyRootFilesystem":   true,
		"capabilities":             map[string]any{"drop": []any{"ALL"}, "add": add},
		"seccompProfile":           map[string]any{"type": "RuntimeDefault"},
	}
}

func syntheticValidManifests(mode string) []any {
	serverLabels := syntheticLabels("server")
	agentLabels := syntheticLabels("agent")
	testLabels := syntheticLabels("readiness-test")
	ebpf := mode == "ebpf"
	serverYAML := `server:
  listen_addr: ":8080"
  base_url: "https://vulnfrog.vulnfrog.svc.cluster.local:8080"
  db_path: "/data/vulnfrog.db"
  cookie_secure: true
  airgap_mode: true
  allow_http_bootstrap: false
  log_store:
    driver: parquet
    dir: /data/logs
    retention_days: 30
    parquet:
      compact_min_files: 16
      auto_compact_min_files: 32
      compact_batch_mib: 16
  tls:
    mode: manual
    cert_file: /etc/vulnfrog/tls/tls.crt
    key_file: /etc/vulnfrog/tls/tls.key
    min_version: "1.2"
    outbound_min_version: "1.2"
`
	agentYAML := fmt.Sprintf(`agent:
  server_url: "https://vulnfrog.vulnfrog.svc.cluster.local"
  interval: "5m"
  inventory_interval: "60m"
  tls_min_version: "1.2"
  logs_enabled: false
  ebpf_enabled: %s
  retain_process_args: false
  docker_socket: ""
  tls_paths: []
  tls_endpoints: []
`, map[bool]string{true: "true", false: "false"}[ebpf])
	checksum := strings.Repeat("0", 64)
	serverVolumes := []any{
		map[string]any{
			"name": "config",
			"configMap": map[string]any{
				"name":  "vulnfrog-server-config",
				"items": []any{map[string]any{"key": "server.yaml", "path": "server.yaml"}},
			},
		},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "64Mi"}},
		map[string]any{
			"name": "tls",
			"secret": map[string]any{
				"secretName": "vulnfrog-tls",
				"items": []any{
					map[string]any{"key": "tls.crt", "path": "tls.crt"},
					map[string]any{"key": "tls.key", "path": "tls.key"},
				},
			},
		},
	}
	serverMounts := []any{
		map[string]any{
			"name":      "config",
			"mountPath": "/etc/vulnfrog/server.yaml",
			"subPath":   "server.yaml",
			"readOnly":  true,
		},
		map[string]any{"name": "data", "mountPath": "/data"},
		map[string]any{"name": "tmp", "mountPath": "/tmp"},
		map[string]any{"name": "tls", "mountPath": "/etc/vulnfrog/tls", "readOnly": true},
	}
	serverStatefulset := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "StatefulSet",
		"metadata":   map[string]any{"name": "vulnfrog-server", "labels": serverLabels},
		"spec": map[string]any{
			"replicas":    1,
			"serviceName": "vulnfrog-headless",
			"selector":    map[string]any{"matchLabels": syntheticSelector("server")},
			"template": map[string]any{
				"metadata": map[string]any{"annotations": map[string]any{"checksum/config": checksum}, "labels": serverLabels},
				"spec": map[string]any{
					"automountServiceAccountToken": false,
					"hostPID":                      false,
					"hostNetwork":                  false,
					"hostIPC":                      false,
					"securityContext": map[string]any{
						"runAsNonRoot":   true,
						"runAsUser":      userID,
						"runAsGroup":     userID,
						"fsGroup":        userID,
						"seccompProfile": map[string]any{"type": "RuntimeDefault"},
					},
					"containers": []any{
						map[string]any{
							"name":            "server",
							"image":           "ghcr.io/lilfrogdev/vulnfrog:0.22.0",
							"args":            []any{"--config", "/etc/vulnfrog/server.yaml"},
							"securityContext": syntheticSecurityContext(nil),
							"ports": []any{
								map[string]any{"name": "server", "containerPort": serverContainerPort, "protocol": "TCP"},
							},
							"env": []any{
								map[string]any{
									"name": "VULNFROG_SESSION_SECRET",
									"valueFrom": map[string]any{
										"secretKeyRef": map[string]any{"name": "vulnfrog-server", "key": "session-secret", "optional": false},
									},
								},
								map[string]any{
									"name": "VULNFROG_ADMIN_EMAIL",
									"valueFrom": map[string]any{
										"secretKeyRef": map[string]any{"name": "vulnfrog-server", "key": "admin-email", "optional": true},
									},
								},
								map[string]any{
									"name": "VULNFROG_ADMIN_PASSWORD",
									"valueFrom": map[string]any{
										"secretKeyRef": map[string]any{"name": "vulnfrog-server", "key": "admin-password", "optional": true},
									},
								},
							},
							"readinessProbe": map[string]any{
								"httpGet": map[string]any{"path": "/api/v1/ready", "port": serverContainerPort, "scheme": "HTTPS"},
							},
							"livenessProbe": map[string]any{
								"httpGet": map[string]any{"path": "/api/v1/health", "port": serverContainerPort, "scheme": "HTTPS"},
							},
							"volumeMounts": serverMounts,
						},
					},
					"volumes": serverVolumes,
				},
			},
			"volumeClaimTemplates": []any{
				map[string]any{
					"metadata": map[string]any{"name": "data", "labels": serverLabels},
					"spec": map[string]any{
						"accessModes": []any{"ReadWriteOnce"},
						"resources":   map[string]any{"requests": map[string]any{"storage": "10Gi"}},
					},
				},
			},
		},
	}
	svcPorts := []any{
		map[string]any{"name": "https", "port": 8080, "targetPort": serverContainerPort, "protocol": "TCP"},
	}
	serverService := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "vulnfrog", "labels": serverLabels},
		"spec": map[string]any{
			"type":     "ClusterIP",
			"ports":    svcPorts,
			"selector": syntheticSelector("server"),
		},
	}
	headlessService := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "vulnfrog-headless", "labels": serverLabels},
		"spec": map[string]any{
			"type":      "ClusterIP",
			"clusterIP": "None",
			"ports":     deepCopy(svcPorts),
			"selector":  syntheticSelector("server"),
		},
	}
	serverConfigmap := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "vulnfrog-server-config", "labels": serverLabels},
		"data":       map[string]any{"server.yaml": serverYAML},
	}
	agentConfigmap := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "vulnfrog-agent-config", "labels": agentLabels},
		"data":       map[string]any{"agent.yaml": agentYAML},
	}
	agentVolumes := []any{
		map[string]any{
			"name": "agent-config",
			"configMap": map[string]any{
				"name":  "vulnfrog-agent-config",
				"items": []any{map[string]any{"key": "agent.yaml", "path": "agent.yaml"}},
			},
		},
		map[string]any{"name": "node-token", "hostPath": map[string]any{"path": "/var/lib/vulnfrog/agent.token", "type": "File"}},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "64Mi"}},
		map[string]any{"name": "host-os-release", "hostPath": map[string]any{"path": "/etc/os-release", "type": "File"}},
	}
	agentMounts := []any{
		map[string]any{"name": "agent-config", "mountPath": "/etc/vulnfrog/agent.yaml", "subPath": "agent.yaml", "readOnly": true},
		map[string]any{"name": "node-token", "mountPath": "/var/lib/vulnfrog-agent/agent.token", "readOnly": true},
		map[string]any{"name": "tmp", "mountPath": "/tmp"},
		map[string]any{"name": "host-os-release", "mountPath": "/host/etc/os-release", "readOnly": true},
	}
	agentArgs := []any{"run", "--config=/etc/vulnfrog/agent.yaml", "--state-file=/var/lib/vulnfrog-agent/agent.token", "--node-posture", "--node-name=$(VULNFROG_NODE_NAME)"}
	agentEnv := []any{
		map[string]any{
			"name":      "VULNFROG_NODE_NAME",
			"valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "spec.nodeName"}},
		},
	}
	agentContainerSC := syntheticSecurityContext(nil)
	if ebpf {
		agentArgs = append(agentArgs, "--enable-ebpf")
		agentContainerSC["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": []any{"BPF", "PERFMON"}}
		agentContainerSC["seccompProfile"] = map[string]any{"type": "Localhost", "localhostProfile": "profiles/vulnfrog-ebpf.json"}
		agentVolumes = append(agentVolumes,
			map[string]any{"name": "ebpf-btf", "hostPath": map[string]any{"path": "/sys/kernel/btf/vmlinux", "type": "File"}},
			map[string]any{"name": "ebpf-tracing", "hostPath": map[string]any{"path": "/sys/kernel/tracing", "type": "Directory"}},
		)
		agentMounts = append(agentMounts,
			map[string]any{"name": "ebpf-btf", "mountPath": "/sys/kernel/btf/vmlinux", "readOnly": true},
			map[string]any{"name": "ebpf-tracing", "mountPath": "/sys/kernel/tracing", "readOnly": true},
		)
	}
	agentDaemonset := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "DaemonSet",
		"metadata":   map[string]any{"name": "vulnfrog-agent", "labels": agentLabels},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": syntheticSelector("agent")},
			"template": map[string]any{
				"metadata": map[string]any{"annotations": map[string]any{"checksum/config": checksum}, "labels": agentLabels},
				"spec": map[string]any{
					"automountServiceAccountToken": false,
					"hostPID":                      false,
					"hostNetwork":                  false,
					"hostIPC":                      false,
					"securityContext": map[string]any{
						"runAsNonRoot":   true,
						"runAsUser":      userID,
						"runAsGroup":     userID,
						"seccompProfile": map[string]any{"type": "RuntimeDefault"},
					},
					"containers": []any{
						map[string]any{
							"name":            "agent",
							"image":           "ghcr.io/lilfrogdev/vulnfrog-agent:0.22.0",
							"args":            agentArgs,
							"securityContext": agentContainerSC,
							"env":             agentEnv,
							"volumeMounts":    agentMounts,
						},
					},
					"volumes":      agentVolumes,
					"nodeSelector": map[string]any{"kubernetes.io/os": "linux"},
				},
			},
		},
	}
	serverNP := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"name": "vulnfrog-server", "labels": serverLabels},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": syntheticSelector("server")},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress": []any{
				map[string]any{
					"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": syntheticSelector("agent")}}},
					"ports": []any{map[string]any{"protocol": "TCP", "port": serverContainerPort}},
				},
				map[string]any{
					"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": syntheticSelector("readiness-test")}}},
					"ports": []any{map[string]any{"protocol": "TCP", "port": serverContainerPort}},
				},
			},
			"egress": []any{},
		},
	}
	agentNP := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"name": "vulnfrog-agent", "labels": agentLabels},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": syntheticSelector("agent")},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress":     []any{},
			"egress": []any{
				map[string]any{
					"to":    []any{map[string]any{"podSelector": map[string]any{"matchLabels": syntheticSelector("server")}}},
					"ports": []any{map[string]any{"protocol": "TCP", "port": serverContainerPort}},
				},
				map[string]any{
					"to": []any{
						map[string]any{
							"namespaceSelector": map[string]any{
								"matchLabels": map[string]any{"kubernetes.io/metadata.name": "kube-system"},
							},
						},
					},
					"ports": []any{
						map[string]any{"protocol": "UDP", "port": 53},
						map[string]any{"protocol": "TCP", "port": 53},
					},
				},
			},
		},
	}
	testNP := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":        "vulnfrog-server-readiness",
			"labels":      testLabels,
			"annotations": map[string]any{"helm.sh/hook": "test"},
		},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": syntheticSelector("readiness-test")},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress":     []any{},
			"egress": []any{
				map[string]any{
					"to":    []any{map[string]any{"podSelector": map[string]any{"matchLabels": syntheticSelector("server")}}},
					"ports": []any{map[string]any{"protocol": "TCP", "port": serverContainerPort}},
				},
				map[string]any{
					"to": []any{
						map[string]any{
							"namespaceSelector": map[string]any{
								"matchLabels": map[string]any{"kubernetes.io/metadata.name": "kube-system"},
							},
						},
					},
					"ports": []any{
						map[string]any{"protocol": "UDP", "port": 53},
						map[string]any{"protocol": "TCP", "port": 53},
					},
				},
			},
		},
	}
	testPod := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":        "vulnfrog-server-readiness",
			"labels":      testLabels,
			"annotations": map[string]any{"helm.sh/hook": "test"},
		},
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"restartPolicy":                "Never",
			"hostPID":                      false,
			"hostNetwork":                  false,
			"hostIPC":                      false,
			"securityContext": map[string]any{
				"runAsNonRoot":   true,
				"runAsUser":      userID,
				"runAsGroup":     userID,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
			"containers": []any{
				map[string]any{
					"name":  "readiness",
					"image": "curlimages/curl:8.12.1",
					"args": []any{
						"--fail",
						"--silent",
						"--show-error",
						"--insecure",
						"https://vulnfrog.vulnfrog.svc.cluster.local:8080/api/v1/ready",
					},
					"securityContext": syntheticSecurityContext(nil),
					"volumeMounts":    []any{map[string]any{"name": "tmp", "mountPath": "/tmp"}},
				},
			},
			"volumes": []any{map[string]any{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "16Mi"}}},
		},
	}
	return []any{
		serverConfigmap,
		agentConfigmap,
		serverService,
		headlessService,
		serverStatefulset,
		agentDaemonset,
		serverNP,
		agentNP,
		testNP,
		testPod,
	}
}

func deepCopyDocs(docs []any) []any {
	out, _ := deepCopy(docs).([]any)
	return out
}

func findDoc(docs []any, kind, name string) map[string]any {
	for _, raw := range docs {
		doc := asMap(raw)
		if doc != nil && doc["kind"] == kind && asMap(doc["metadata"])["name"] == name {
			return doc
		}
	}
	return nil
}

func findNP(docs []any, component string) map[string]any {
	for _, raw := range docs {
		doc := asMap(raw)
		if doc == nil || doc["kind"] != "NetworkPolicy" {
			continue
		}
		selector := asMap(asMap(asMap(doc["spec"])["podSelector"])["matchLabels"])
		if selector["app.kubernetes.io/component"] == component {
			return doc
		}
	}
	return nil
}

func workloadSpec(doc map[string]any) map[string]any {
	return asMap(asMap(asMap(doc["spec"])["template"])["spec"])
}

func firstContainer(doc map[string]any) map[string]any {
	containers := asList(workloadSpec(doc)["containers"])
	if len(containers) == 0 {
		return nil
	}
	return asMap(containers[0])
}

func runSelfTest() []string {
	var failures []string
	baseline := syntheticValidManifests("default")
	if errs := verifyManifests(baseline, "default"); len(errs) > 0 {
		failures = append(failures, "synthetic baseline rejected: "+strings.Join(errs, "; "))
	}
	if errs := verifyManifests(syntheticValidManifests("ebpf"), "ebpf"); len(errs) > 0 {
		failures = append(failures, "synthetic ebpf baseline rejected: "+strings.Join(errs, "; "))
	}
	enrichedAgent := deepCopyDocs(baseline)
	enrichedEnv := asList(firstContainer(findDoc(enrichedAgent, "DaemonSet", "vulnfrog-agent"))["env"])
	enrichedEnv = append(enrichedEnv,
		map[string]any{
			"name":      "VULNFROG_POD_NAME",
			"valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.name"}},
		},
		map[string]any{
			"name":      "VULNFROG_POD_NAMESPACE",
			"valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.namespace"}},
		},
	)
	firstContainer(findDoc(enrichedAgent, "DaemonSet", "vulnfrog-agent"))["env"] = enrichedEnv
	if errs := verifyManifests(enrichedAgent, "default"); len(errs) > 0 {
		failures = append(failures, "synthetic pod enrichment baseline rejected: "+strings.Join(errs, "; "))
	}
	collectorRBAC := deepCopyDocs(baseline)
	collectorSA := map[string]any{
		"apiVersion":                   "v1",
		"kind":                         "ServiceAccount",
		"metadata":                     map[string]any{"name": "vulnfrog-k8s-collector"},
		"automountServiceAccountToken": false,
	}
	collectorRole := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata":   map[string]any{"name": "vulnfrog-k8s-collector"},
		"rules": []any{
			map[string]any{
				"apiGroups": []any{""},
				"resources": []any{"pods", "namespaces", "nodes", "services", "serviceaccounts"},
				"verbs":     []any{"get", "list"},
			},
			map[string]any{
				"apiGroups": []any{"apps"},
				"resources": []any{"daemonsets"},
				"verbs":     []any{"get", "list"},
			},
			map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"},
				"resources": []any{"roles", "rolebindings", "clusterroles", "clusterrolebindings"},
				"verbs":     []any{"get", "list"},
			},
		},
	}
	collectorBinding := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata":   map[string]any{"name": "vulnfrog-k8s-collector"},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "vulnfrog-k8s-collector",
		},
		"subjects": []any{
			map[string]any{
				"kind":      "ServiceAccount",
				"name":      "vulnfrog-k8s-collector",
				"namespace": "vulnfrog",
			},
		},
	}
	collectorRBAC = append(collectorRBAC, collectorSA, collectorRole, collectorBinding)
	if errs := verifyManifests(collectorRBAC, "default"); len(errs) > 0 {
		failures = append(failures, "synthetic collector RBAC baseline rejected: "+strings.Join(errs, "; "))
	}
	baselineLogStoreBlock := `  log_store:
    driver: parquet
    dir: /data/logs
    retention_days: 30
    parquet:
      compact_min_files: 16
      auto_compact_min_files: 32
      compact_batch_mib: 16
`
	s3Parquet := deepCopyDocs(baseline)
	s3CM := findDoc(s3Parquet, "ConfigMap", "vulnfrog-server-config")
	s3YAML, _ := asMap(s3CM["data"])["server.yaml"].(string)
	if !strings.Contains(s3YAML, baselineLogStoreBlock) {
		failures = append(failures, "synthetic s3_parquet fixture could not locate baseline log_store block")
	}
	s3YAML = strings.Replace(s3YAML, baselineLogStoreBlock, `  log_store:
    driver: s3_parquet
    dir: /data/logs
    retention_days: 30
    s3_endpoint: "https://s3.example.com"
    s3_region: "us-east-1"
    s3_bucket: "vulnfrog-logs"
    s3_prefix: "vulnfrog/logs"
    s3:
      timeout: "60s"
      reconcile_interval: "30s"
      upload_concurrency: 4
      uploads_per_pass: 32
      pass_budget: "5s"
`, 1)
	asMap(s3CM["data"])["server.yaml"] = s3YAML
	s3Env := asList(firstContainer(findDoc(s3Parquet, "StatefulSet", "vulnfrog-server"))["env"])
	s3Env = append(s3Env,
		map[string]any{
			"name": "VULNFROG_S3_ACCESS_KEY",
			"valueFrom": map[string]any{
				"secretKeyRef": map[string]any{"name": "vulnfrog-s3", "key": "s3-access-key", "optional": false},
			},
		},
		map[string]any{
			"name": "VULNFROG_S3_SECRET_KEY",
			"valueFrom": map[string]any{
				"secretKeyRef": map[string]any{"name": "vulnfrog-s3", "key": "s3-secret-key", "optional": false},
			},
		},
	)
	firstContainer(findDoc(s3Parquet, "StatefulSet", "vulnfrog-server"))["env"] = s3Env
	clickhouse := deepCopyDocs(baseline)
	chCM := findDoc(clickhouse, "ConfigMap", "vulnfrog-server-config")
	chYAML, _ := asMap(chCM["data"])["server.yaml"].(string)
	chYAML = strings.Replace(chYAML, baselineLogStoreBlock, `  log_store:
    driver: clickhouse
    retention_days: 30
    clickhouse_url: "https://clickhouse.example.com:8443"
    clickhouse_db: "default"
    clickhouse:
      timeout: "30s"
      max_insert_rows: 0
`, 1)
	asMap(chCM["data"])["server.yaml"] = chYAML
	chEnv := asList(firstContainer(findDoc(clickhouse, "StatefulSet", "vulnfrog-server"))["env"])
	chEnv = append(chEnv,
		map[string]any{
			"name": "VULNFROG_CLICKHOUSE_USER",
			"valueFrom": map[string]any{
				"secretKeyRef": map[string]any{"name": "vulnfrog-clickhouse", "key": "clickhouse-user", "optional": false},
			},
		},
		map[string]any{
			"name": "VULNFROG_CLICKHOUSE_PASSWORD",
			"valueFrom": map[string]any{
				"secretKeyRef": map[string]any{"name": "vulnfrog-clickhouse", "key": "clickhouse-password", "optional": false},
			},
		},
	)
	firstContainer(findDoc(clickhouse, "StatefulSet", "vulnfrog-server"))["env"] = chEnv
	for _, pair := range []struct {
		label string
		docs  []any
	}{{"s3_parquet", s3Parquet}, {"clickhouse", clickhouse}} {
		if errs := verifyManifests(pair.docs, "default"); len(errs) > 0 {
			failures = append(failures, fmt.Sprintf("synthetic valid %s fixture rejected: %s", pair.label, strings.Join(errs, "; ")))
		}
	}
	clickhouseNoSecret := deepCopyDocs(clickhouse)
	chNoSecretContainer := firstContainer(findDoc(clickhouseNoSecret, "StatefulSet", "vulnfrog-server"))
	var filteredChEnv []any
	for _, entryRaw := range asList(chNoSecretContainer["env"]) {
		entry := asMap(entryRaw)
		name, _ := entry["name"].(string)
		if name == "VULNFROG_CLICKHOUSE_USER" || name == "VULNFROG_CLICKHOUSE_PASSWORD" {
			continue
		}
		filteredChEnv = append(filteredChEnv, entryRaw)
	}
	chNoSecretContainer["env"] = filteredChEnv
	if errs := verifyManifests(clickhouseNoSecret, "default"); len(errs) > 0 {
		failures = append(failures, "synthetic valid clickhouse fixture without secret env rejected: "+strings.Join(errs, "; "))
	}

	mutateServerYAML := func(docs []any, old, new string) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-server-config")
		text, _ := asMap(cm["data"])["server.yaml"].(string)
		if !strings.Contains(text, old) {
			failures = append(failures, fmt.Sprintf("self-test fixture missing server.yaml fragment %q", old))
			return
		}
		asMap(cm["data"])["server.yaml"] = strings.Replace(text, old, new, 1)
	}
	serverEnvEntries := func(docs []any) []any {
		return asList(firstContainer(findDoc(docs, "StatefulSet", "vulnfrog-server"))["env"])
	}
	removeServerEnv := func(docs []any, envName string) {
		c := firstContainer(findDoc(docs, "StatefulSet", "vulnfrog-server"))
		entries := asList(c["env"])
		var kept []any
		for _, entryRaw := range entries {
			entry := asMap(entryRaw)
			if entry["name"] == envName {
				continue
			}
			kept = append(kept, entryRaw)
		}
		if len(kept) == len(entries) {
			failures = append(failures, fmt.Sprintf("self-test fixture missing server env %s", envName))
		}
		c["env"] = kept
	}
	setServerEnvOptional := func(docs []any, envName string, optional bool) {
		for _, entryRaw := range serverEnvEntries(docs) {
			entry := asMap(entryRaw)
			if entry["name"] == envName {
				ref := asMap(asMap(entry["valueFrom"])["secretKeyRef"])
				ref["optional"] = optional
				return
			}
		}
		failures = append(failures, fmt.Sprintf("self-test fixture missing server env %s", envName))
	}
	setServerEnvInlineValue := func(docs []any, envName, value string) {
		for _, entryRaw := range serverEnvEntries(docs) {
			entry := asMap(entryRaw)
			if entry["name"] == envName {
				delete(entry, "valueFrom")
				entry["value"] = value
				return
			}
		}
		failures = append(failures, fmt.Sprintf("self-test fixture missing server env %s", envName))
	}
	coalesced := coalesceHelmNulls(map[string]any{
		"server": map[string]any{"tls": map[string]any{"minVersion": nil, "outboundMinVersion": nil}},
		"agent":  map[string]any{"tls": map[string]any{"minVersion": nil}},
	})
	coalescedExpected := map[string]any{
		"server": map[string]any{"tls": map[string]any{}},
		"agent":  map[string]any{"tls": map[string]any{}},
	}
	if !sameJSONValue(coalesced, coalescedExpected) {
		failures = append(failures, "coalesce_helm_nulls did not remove nested null TLS minimum keys")
	}
	preserved := coalesceHelmNulls(map[string]any{
		"server": map[string]any{"tls": map[string]any{"minVersion": "", "keep": false, "zero": 0, "drop": nil}},
	})
	preservedExpected := map[string]any{
		"server": map[string]any{"tls": map[string]any{"minVersion": "", "keep": false, "zero": 0}},
	}
	if !sameJSONValue(preserved, preservedExpected) {
		failures = append(failures, "coalesce_helm_nulls altered non-null falsy values")
	}
	baselineServerYAML, _ := asMap(findDoc(baseline, "ConfigMap", "vulnfrog-server-config")["data"])["server.yaml"].(string)
	baselineAgentYAML, _ := asMap(findDoc(baseline, "ConfigMap", "vulnfrog-agent-config")["data"])["agent.yaml"].(string)
	for _, needle := range []string{`min_version: "1.2"`, `outbound_min_version: "1.2"`} {
		if !strings.Contains(baselineServerYAML, needle) {
			failures = append(failures, fmt.Sprintf("coalesced default server manifest missing %s", needle))
		}
	}
	if !strings.Contains(baselineAgentYAML, `tls_min_version: "1.2"`) {
		failures = append(failures, "coalesced default agent manifest missing tls_min_version 1.2")
	}
	tlsOff := deepCopyDocs(baseline)
	tlsOffCM := findDoc(tlsOff, "ConfigMap", "vulnfrog-server-config")
	tlsOffYAML, _ := asMap(tlsOffCM["data"])["server.yaml"].(string)
	tlsOffYAML = strings.Replace(tlsOffYAML, `base_url: "https://vulnfrog.vulnfrog.svc.cluster.local:8080"`, `base_url: "http://vulnfrog.vulnfrog.svc.cluster.local:8080"`, 1)
	tlsOffYAML = strings.Replace(tlsOffYAML, "  cookie_secure: true\n", "  cookie_secure: false\n", 1)
	tlsOffYAML = strings.Replace(tlsOffYAML, `  tls:
    mode: manual
    cert_file: /etc/vulnfrog/tls/tls.crt
    key_file: /etc/vulnfrog/tls/tls.key
    min_version: "1.2"
    outbound_min_version: "1.2"
`, `  tls:
    mode: "off"
    min_version: "1.2"
    outbound_min_version: "1.2"
`, 1)
	asMap(tlsOffCM["data"])["server.yaml"] = tlsOffYAML
	tlsOffContainer := firstContainer(findDoc(tlsOff, "StatefulSet", "vulnfrog-server"))
	for _, probeName := range []string{"readinessProbe", "livenessProbe"} {
		asMap(asMap(tlsOffContainer[probeName])["httpGet"])["scheme"] = "HTTP"
	}
	if errs := verifyManifests(tlsOff, "default"); len(errs) > 0 {
		failures = append(failures, "valid TLS-off server manifest with quoted mode/min_version/outbound_min_version rejected: "+strings.Join(errs, "; "))
	}
	servicePort443 := deepCopyDocs(baseline)
	svc443Spec := asMap(findDoc(servicePort443, "Service", "vulnfrog")["spec"])
	asMap(asList(svc443Spec["ports"])[0])["port"] = 443
	headless443Spec := asMap(findDoc(servicePort443, "Service", "vulnfrog-headless")["spec"])
	asMap(asList(headless443Spec["ports"])[0])["port"] = 443
	if errs := verifyManifests(servicePort443, "default"); len(errs) > 0 {
		failures = append(failures, "baseline with Service port 443 and NetworkPolicy port 8080 rejected: "+strings.Join(errs, "; "))
	}

	mutateServerIngressUnrestricted := func(docs []any) {
		asMap(findNP(docs, "server")["spec"])["ingress"] = []any{map[string]any{}}
	}
	mutateExtraCapability := func(docs []any) {
		c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
		caps := asMap(asMap(c["securityContext"])["capabilities"])
		caps["add"] = append(asList(caps["add"]), "NET_RAW")
	}
	mutateProjectedSecretVolume := func(docs []any) {
		spec := workloadSpec(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
		spec["volumes"] = append(asList(spec["volumes"]), map[string]any{
			"name":      "injected",
			"projected": map[string]any{"sources": []any{map[string]any{"secret": map[string]any{"name": "shared-enrollment"}}}},
		})
	}
	mutateEnrollArg := func(docs []any) {
		c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
		c["args"] = append(asList(c["args"]), "--enroll-stdin")
	}
	mutateEnrollEnv := func(docs []any) {
		c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
		c["env"] = append(asList(c["env"]), map[string]any{"name": "VULNFROG_ENROLL_TOKEN", "value": "vfe_secret"})
	}
	mutateServerHostpath := func(docs []any) {
		spec := workloadSpec(findDoc(docs, "StatefulSet", "vulnfrog-server"))
		spec["volumes"] = append(asList(spec["volumes"]), map[string]any{"name": "injected-host", "hostPath": map[string]any{"path": "/etc", "type": "Directory"}})
	}
	mutateServerDuplicateServe := func(docs []any) {
		firstContainer(findDoc(docs, "StatefulSet", "vulnfrog-server"))["args"] = []any{"serve", "--config", "/etc/vulnfrog/server.yaml"}
	}
	mutateServerCommandOverride := func(docs []any) {
		firstContainer(findDoc(docs, "StatefulSet", "vulnfrog-server"))["command"] = []any{"/bin/sh"}
	}
	mutateMissingTLSVolume := func(docs []any) {
		spec := workloadSpec(findDoc(docs, "StatefulSet", "vulnfrog-server"))
		var kept []any
		for _, vRaw := range asList(spec["volumes"]) {
			if asMap(vRaw)["name"] != "tls" {
				kept = append(kept, vRaw)
			}
		}
		spec["volumes"] = kept
	}
	mutateNonpersistentData := func(docs []any) {
		sts := findDoc(docs, "StatefulSet", "vulnfrog-server")
		delete(asMap(sts["spec"]), "volumeClaimTemplates")
		spec := workloadSpec(sts)
		spec["volumes"] = append(asList(spec["volumes"]), map[string]any{"name": "data", "emptyDir": map[string]any{}})
	}
	mutateSelectorMismatch := func(docs []any) {
		pod := findDoc(docs, "Pod", "vulnfrog-server-readiness")
		asMap(asMap(pod["metadata"])["labels"])["app.kubernetes.io/component"] = "server"
	}
	mutateNPUsesServicePort := func(docs []any) {
		for _, component := range []string{"server", "agent", "readiness-test"} {
			np := findNP(docs, component)
			spec := asMap(np["spec"])
			for _, section := range []string{"ingress", "egress"} {
				for _, ruleRaw := range asList(spec[section]) {
					rule := asMap(ruleRaw)
					for _, portRaw := range asList(rule["ports"]) {
						port := asMap(portRaw)
						if sameJSONValue(port["port"], serverContainerPort) {
							port["port"] = 443
						}
					}
				}
			}
		}
		svc := findDoc(docs, "Service", "vulnfrog")
		asMap(asList(asMap(svc["spec"])["ports"])[0])["port"] = 443
	}
	mutateMissingChecksum := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		template := asMap(asMap(ds["spec"])["template"])
		delete(asMap(template["metadata"]), "annotations")
	}
	mutateServiceSelector := func(docs []any) {
		svc := findDoc(docs, "Service", "vulnfrog")
		asMap(asMap(svc["spec"])["selector"])["app.kubernetes.io/component"] = "wrong"
	}
	mutateServerIngressIPBlock := func(docs []any) {
		np := findNP(docs, "server")
		spec := asMap(np["spec"])
		spec["ingress"] = append(asList(spec["ingress"]), map[string]any{
			"from":  []any{map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0"}}},
			"ports": []any{map[string]any{"protocol": "TCP", "port": serverContainerPort}},
		})
	}
	mutateNetworkpolicyEndport := func(docs []any) {
		np := findNP(docs, "agent")
		egress := asList(asMap(np["spec"])["egress"])
		rule := asMap(egress[0])
		asMap(asList(rule["ports"])[0])["endPort"] = 9000
	}
	mutateAgentInitTokenEnv := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		spec := workloadSpec(ds)
		main := asMap(asList(spec["containers"])[0])
		spec["initContainers"] = []any{
			map[string]any{
				"name":            "init-helper",
				"image":           main["image"],
				"securityContext": deepCopy(main["securityContext"]),
				"env":             []any{map[string]any{"name": "VULNFROG_AGENT_TOKEN", "value": "vfe_secret"}},
			},
		}
	}
	mutateAgentEnvfrom := func(docs []any) {
		c := firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))
		c["envFrom"] = []any{map[string]any{"configMapRef": map[string]any{"name": "vulnfrog-agent-env"}}}
	}
	mutateAgentCommand := func(docs []any) {
		firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))["command"] = []any{"/bin/sh"}
	}
	mutateAgentPlaintextURL := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, "https://", "http://", 1)
	}
	mutateAgentTokenHostFile := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		for _, vRaw := range asList(workloadSpec(ds)["volumes"]) {
			v := asMap(vRaw)
			if v["name"] == "node-token" {
				asMap(v["hostPath"])["path"] = "/etc/shadow"
			}
		}
	}
	mutateIncorrectConfigmapRef := func(docs []any) {
		sts := findDoc(docs, "StatefulSet", "vulnfrog-server")
		for _, vRaw := range asList(workloadSpec(sts)["volumes"]) {
			v := asMap(vRaw)
			if v["name"] == "config" {
				asMap(v["configMap"])["name"] = "vulnfrog-missing-server-config"
			}
		}
	}
	mutateMissingAgentConfigMount := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		spec := workloadSpec(ds)
		var keptVolumes []any
		for _, vRaw := range asList(spec["volumes"]) {
			if asMap(vRaw)["name"] != "agent-config" {
				keptVolumes = append(keptVolumes, vRaw)
			}
		}
		spec["volumes"] = keptVolumes
		main := asMap(asList(spec["containers"])[0])
		var keptMounts []any
		for _, mRaw := range asList(main["volumeMounts"]) {
			if asMap(mRaw)["name"] != "agent-config" {
				keptMounts = append(keptMounts, mRaw)
			}
		}
		main["volumeMounts"] = keptMounts
	}
	mutateNPAllPodsSelector := func(docs []any) {
		np := findNP(docs, "server")
		spec := asMap(np["spec"])
		ingress := asList(spec["ingress"])
		asMap(ingress[0])["from"] = []any{map[string]any{"podSelector": map[string]any{}}}
	}
	mutateNPContradictoryMatchExpressions := func(docs []any) {
		np := findNP(docs, "server")
		spec := asMap(np["spec"])
		ingress := asList(spec["ingress"])
		from := asList(asMap(ingress[0])["from"])
		podSel := asMap(asMap(from[0])["podSelector"])
		podSel["matchExpressions"] = []any{
			map[string]any{
				"key":      "app.kubernetes.io/component",
				"operator": "NotIn",
				"values":   []any{"agent"},
			},
		}
	}
	mutateAgentNPHelmHook := func(docs []any) {
		np := findNP(docs, "agent")
		asMap(np["metadata"])["annotations"] = map[string]any{"helm.sh/hook": "test"}
	}
	mutateAgentInitContainerCredentials := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		spec := workloadSpec(ds)
		main := asMap(asList(spec["containers"])[0])
		spec["initContainers"] = []any{
			map[string]any{
				"name":            "injected-init",
				"image":           main["image"],
				"securityContext": deepCopy(main["securityContext"]),
				"args":            []any{"run", "--enroll-stdin"},
				"env":             []any{map[string]any{"name": "VULNFROG_AGENT_TOKEN", "value": "vfe_secret"}},
				"volumeMounts": []any{
					map[string]any{
						"name":      "node-token",
						"mountPath": "/var/lib/vulnfrog-agent/agent.token",
						"readOnly":  false,
					},
				},
			},
		}
	}
	mutateWrongServerConfigmapKey := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-server-config")
		data := asMap(cm["data"])
		val := data["server.yaml"]
		delete(data, "server.yaml")
		data["wrong-server.yaml"] = val
	}
	mutateMissingServerConfigSubpath := func(docs []any) {
		sts := findDoc(docs, "StatefulSet", "vulnfrog-server")
		for _, mRaw := range asList(firstContainer(sts)["volumeMounts"]) {
			m := asMap(mRaw)
			if m["mountPath"] == "/etc/vulnfrog/server.yaml" {
				delete(m, "subPath")
			}
		}
	}
	mutateMissingAgentConfigSubpath := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		for _, mRaw := range asList(firstContainer(ds)["volumeMounts"]) {
			m := asMap(mRaw)
			if m["mountPath"] == "/etc/vulnfrog/agent.yaml" {
				delete(m, "subPath")
			}
		}
	}
	mutateAgentInsecureSkipTLS := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, "  logs_enabled: false\n", "  logs_enabled: false\n  insecure_skip_tls: true\n", 1)
	}
	mutateAgentNestedLogsEnabled := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, "  logs_enabled: false\n", "  logs_enabled: false\n  logs:\n    enabled: true\n", 1)
	}
	mutateServerCookieInsecure := func(docs []any) {
		mutateServerYAML(docs, "cookie_secure: true", "cookie_secure: false")
	}
	mutateServerRWXPVC := func(docs []any) {
		sts := findDoc(docs, "StatefulSet", "vulnfrog-server")
		vct := asMap(asList(asMap(sts["spec"])["volumeClaimTemplates"])[0])
		asMap(vct["spec"])["accessModes"] = []any{"ReadWriteMany"}
	}
	mutateAgentMissingLinuxNodeSelector := func(docs []any) {
		ds := findDoc(docs, "DaemonSet", "vulnfrog-agent")
		workloadSpec(ds)["nodeSelector"] = map[string]any{}
	}
	mutateServerPlaintextBaseURL := func(docs []any) {
		mutateServerYAML(docs, "https://vulnfrog.vulnfrog.svc.cluster.local:8080", "http://vulnfrog.vulnfrog.svc.cluster.local:8080")
	}
	mutateServerCredentialBaseURL := func(docs []any) {
		mutateServerYAML(docs, "https://vulnfrog.vulnfrog.svc.cluster.local:8080", "https://user:pass@vulnfrog.vulnfrog.svc.cluster.local:8080")
	}
	mutateServerTLSMinVersionUnquoted := func(docs []any) {
		mutateServerYAML(docs, `    min_version: "1.2"`, "    min_version: 1.2")
	}
	mutateServerTLSOutboundMinVersionUnquoted := func(docs []any) {
		mutateServerYAML(docs, `    outbound_min_version: "1.2"`, "    outbound_min_version: 1.2")
	}
	mutateServerTLSMinVersionInvalid := func(docs []any) {
		mutateServerYAML(docs, `    min_version: "1.2"`, `    min_version: "1.1"`)
	}
	mutateServerTLSOutboundMinVersionInvalid := func(docs []any) {
		mutateServerYAML(docs, `    outbound_min_version: "1.2"`, `    outbound_min_version: "1.1"`)
	}
	mutateAgentTLSMinVersionUnquoted := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, `  tls_min_version: "1.2"`, "  tls_min_version: 1.2", 1)
	}
	mutateAgentTLSMinVersionInvalid := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, `  tls_min_version: "1.2"`, `  tls_min_version: "1.1"`, 1)
	}
	mutateServerTLSMinVersionEmpty := func(docs []any) {
		mutateServerYAML(docs, `    min_version: "1.2"`, `    min_version: ""`)
	}
	mutateServerTLSOutboundMinVersionEmpty := func(docs []any) {
		mutateServerYAML(docs, `    outbound_min_version: "1.2"`, `    outbound_min_version: ""`)
	}
	mutateAgentTLSMinVersionEmpty := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, `  tls_min_version: "1.2"`, `  tls_min_version: ""`, 1)
	}
	mutateServerTLSMinVersionOmitted := func(docs []any) {
		mutateServerYAML(docs, "    min_version: \"1.2\"\n", "")
	}
	mutateServerTLSOutboundMinVersionOmitted := func(docs []any) {
		mutateServerYAML(docs, "    outbound_min_version: \"1.2\"\n", "")
	}
	mutateAgentTLSMinVersionOmitted := func(docs []any) {
		cm := findDoc(docs, "ConfigMap", "vulnfrog-agent-config")
		text, _ := asMap(cm["data"])["agent.yaml"].(string)
		asMap(cm["data"])["agent.yaml"] = strings.Replace(text, "  tls_min_version: \"1.2\"\n", "", 1)
	}

	agentEnvEntry := func(docs []any, name string) map[string]any {
		for _, entryRaw := range asList(firstContainer(findDoc(docs, "DaemonSet", "vulnfrog-agent"))["env"]) {
			entry := asMap(entryRaw)
			if entry["name"] == name {
				return entry
			}
		}
		return nil
	}
	mutatePodNameInline := func(docs []any) {
		entry := agentEnvEntry(docs, "VULNFROG_POD_NAME")
		delete(entry, "valueFrom")
		entry["value"] = "vulnfrog-agent-pod"
	}
	mutatePodNameWrongPath := func(docs []any) {
		asMap(asMap(agentEnvEntry(docs, "VULNFROG_POD_NAME")["valueFrom"])["fieldRef"])["fieldPath"] = "spec.nodeName"
	}
	mutatePodNamespaceInline := func(docs []any) {
		entry := agentEnvEntry(docs, "VULNFROG_POD_NAMESPACE")
		delete(entry, "valueFrom")
		entry["value"] = "vulnfrog"
	}
	mutatePodNamespaceWrongPath := func(docs []any) {
		asMap(asMap(agentEnvEntry(docs, "VULNFROG_POD_NAMESPACE")["valueFrom"])["fieldRef"])["fieldPath"] = "metadata.name"
	}
	mutateAgentServiceAccount := func(docs []any) {
		workloadSpec(findDoc(docs, "DaemonSet", "vulnfrog-agent"))["serviceAccountName"] = "vulnfrog-k8s-collector"
	}
	mutateRBACWatchVerb := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		asMap(asList(role["rules"])[0])["verbs"] = []any{"get", "list", "watch"}
	}
	mutateRBACWriteVerb := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		asMap(asList(role["rules"])[0])["verbs"] = []any{"get", "create"}
	}
	mutateRBACWildcardVerb := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		rule := asMap(asList(role["rules"])[0])
		rule["verbs"] = append(asList(rule["verbs"]), "*")
	}
	mutateRBACWildcardResource := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		rule := asMap(asList(role["rules"])[0])
		rule["resources"] = append(asList(rule["resources"]), "*")
	}
	mutateRBACWildcardGroup := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		asMap(asList(role["rules"])[1])["apiGroups"] = []any{"*"}
	}
	mutateRBACSecretsResource := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		rule := asMap(asList(role["rules"])[0])
		rule["resources"] = append(asList(rule["resources"]), "secrets")
	}
	mutateRBACPodsLog := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		rule := asMap(asList(role["rules"])[0])
		rule["resources"] = append(asList(rule["resources"]), "pods/log")
	}
	mutateRBACNodesProxy := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		rule := asMap(asList(role["rules"])[0])
		rule["resources"] = append(asList(rule["resources"]), "nodes/proxy")
	}
	mutateRBACAggregationRule := func(docs []any) {
		role := findDoc(docs, "ClusterRole", "vulnfrog-k8s-collector")
		role["aggregationRule"] = map[string]any{"clusterRoleSelectors": []any{map[string]any{"matchLabels": map[string]any{"aggregate": "true"}}}}
	}
	mutateRBACDefaultSubject := func(docs []any) {
		binding := findDoc(docs, "ClusterRoleBinding", "vulnfrog-k8s-collector")
		asMap(asList(binding["subjects"])[0])["name"] = "default"
	}
	mutateRBACAutomountSA := func(docs []any) {
		findDoc(docs, "ServiceAccount", "vulnfrog-k8s-collector")["automountServiceAccountToken"] = true
	}
	mutateRBACDefaultSA := func(docs []any) {
		asMap(findDoc(docs, "ServiceAccount", "vulnfrog-k8s-collector")["metadata"])["name"] = "default"
	}

	mutations := []struct {
		label string
		fn    func([]any)
	}{
		{"unrestricted server ingress rule", mutateServerIngressUnrestricted},
		{"additional capability beyond exact set", mutateExtraCapability},
		{"projected/secret volume on agent", mutateProjectedSecretVolume},
		{"enrollment argument on agent", mutateEnrollArg},
		{"enrollment env on agent", mutateEnrollEnv},
		{"hostPath volume on server", mutateServerHostpath},
		{"duplicate serve argument on server", mutateServerDuplicateServe},
		{"server command override", mutateServerCommandOverride},
		{"missing server TLS secret volume", mutateMissingTLSVolume},
		{"non-persistent server data", mutateNonpersistentData},
		{"selector mismatch / readiness pod carries server labels", mutateSelectorMismatch},
		{"NetworkPolicy uses Service port instead of container port", mutateNPUsesServicePort},
		{"missing config checksum annotation", mutateMissingChecksum},
		{"Service selector mismatch", mutateServiceSelector},
		{"server ingress from ipBlock 0.0.0.0/0", mutateServerIngressIPBlock},
		{"NetworkPolicy endPort range expansion", mutateNetworkpolicyEndport},
		{"token env on agent init container", mutateAgentInitTokenEnv},
		{"agent envFrom configMapRef/secretRef", mutateAgentEnvfrom},
		{"agent command override", mutateAgentCommand},
		{"plaintext agent server_url", mutateAgentPlaintextURL},
		{"arbitrary agent token host file", mutateAgentTokenHostFile},
		{"incorrect ConfigMap reference", mutateIncorrectConfigmapRef},
		{"missing agent config mount and volume", mutateMissingAgentConfigMount},
		{"NetworkPolicy all-pod selector", mutateNPAllPodsSelector},
		{"NetworkPolicy contradictory matchExpressions", mutateNPContradictoryMatchExpressions},
		{"helm.sh/hook on production agent NetworkPolicy", mutateAgentNPHelmHook},
		{"agent init container with secret env, writable token, enrollment arg", mutateAgentInitContainerCredentials},
		{"wrong server ConfigMap key", mutateWrongServerConfigmapKey},
		{"missing server config subPath", mutateMissingServerConfigSubpath},
		{"missing agent config subPath", mutateMissingAgentConfigSubpath},
		{"agent.yaml insecure_skip_tls true", mutateAgentInsecureSkipTLS},
		{"agent.yaml nested logs.enabled true", mutateAgentNestedLogsEnabled},
		{"server.yaml cookie_secure false", mutateServerCookieInsecure},
		{"server PVC ReadWriteMany", mutateServerRWXPVC},
		{"missing Linux agent nodeSelector", mutateAgentMissingLinuxNodeSelector},
		{"plaintext server.yaml base_url with manual TLS", mutateServerPlaintextBaseURL},
		{"credential-bearing server.yaml base_url", mutateServerCredentialBaseURL},
		{"unquoted server.yaml tls.min_version float", mutateServerTLSMinVersionUnquoted},
		{"unquoted server.yaml tls.outbound_min_version float", mutateServerTLSOutboundMinVersionUnquoted},
		{"invalid server.yaml tls.min_version", mutateServerTLSMinVersionInvalid},
		{"invalid server.yaml tls.outbound_min_version", mutateServerTLSOutboundMinVersionInvalid},
		{"unquoted agent.yaml tls_min_version float", mutateAgentTLSMinVersionUnquoted},
		{"invalid agent.yaml tls_min_version", mutateAgentTLSMinVersionInvalid},
		{"empty server.yaml tls.min_version", mutateServerTLSMinVersionEmpty},
		{"empty server.yaml tls.outbound_min_version", mutateServerTLSOutboundMinVersionEmpty},
		{"empty agent.yaml tls_min_version", mutateAgentTLSMinVersionEmpty},
		{"omitted server.yaml tls.min_version", mutateServerTLSMinVersionOmitted},
		{"omitted server.yaml tls.outbound_min_version", mutateServerTLSOutboundMinVersionOmitted},
		{"omitted agent.yaml tls_min_version", mutateAgentTLSMinVersionOmitted},
	}
	for _, m := range mutations {
		candidate := deepCopyDocs(baseline)
		m.fn(candidate)
		if errs := verifyManifests(candidate, "default"); len(errs) == 0 {
			failures = append(failures, fmt.Sprintf("self-test mutation was NOT rejected: %s", m.label))
		}
	}
	extraNPDocs := append(deepCopyDocs(baseline), map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"name": "vulnfrog-allow-all"},
		"spec": map[string]any{
			"podSelector": map[string]any{},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress":     []any{map[string]any{}},
			"egress":      []any{map[string]any{}},
		},
	})
	if errs := verifyManifests(extraNPDocs, "default"); len(errs) == 0 {
		failures = append(failures, "self-test mutation was NOT rejected: additional unrestricted NetworkPolicy")
	}

	driverNegativeCases := []struct {
		label   string
		fixture []any
		fn      func([]any)
	}{
		{"parquet log_store.dir /tmp/logs", baseline, func(docs []any) { mutateServerYAML(docs, "    dir: /data/logs\n", "    dir: /tmp/logs\n") }},
		{"parquet log_store.dir traversal", baseline, func(docs []any) { mutateServerYAML(docs, "    dir: /data/logs\n", "    dir: /data/../etc\n") }},
		{"parquet auto_compact_min_files < compact_min_files", baseline, func(docs []any) {
			mutateServerYAML(docs, "      auto_compact_min_files: 32\n", "      auto_compact_min_files: 8\n")
		}},
		{"parquet negative retention_days", baseline, func(docs []any) { mutateServerYAML(docs, "    retention_days: 30\n", "    retention_days: -1\n") }},
		{"s3_parquet invalid upload_concurrency", s3Parquet, func(docs []any) {
			mutateServerYAML(docs, "      upload_concurrency: 4\n", "      upload_concurrency: 99\n")
		}},
		{"s3_parquet invalid pass_budget", s3Parquet, func(docs []any) {
			mutateServerYAML(docs, "      pass_budget: \"5s\"\n", "      pass_budget: \"120s\"\n")
		}},
		{"s3_parquet malformed endpoint port", s3Parquet, func(docs []any) {
			mutateServerYAML(docs, "    s3_endpoint: \"https://s3.example.com\"\n", "    s3_endpoint: \"https://s3.example.com:bad\"\n")
		}},
		{"clickhouse malformed url port", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "    clickhouse_url: \"https://clickhouse.example.com:8443\"\n", "    clickhouse_url: \"https://clickhouse.example.com:bad\"\n")
		}},
		{"clickhouse invalid max_insert_rows", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "      max_insert_rows: 0\n", "      max_insert_rows: 10001\n")
		}},
		{"clickhouse invalid timeout", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "      timeout: \"30s\"\n", "      timeout: \"1s\"\n")
		}},
		{"s3_parquet credential in ConfigMap", s3Parquet, func(docs []any) {
			mutateServerYAML(docs, "    s3_bucket: \"vulnfrog-logs\"\n", "    s3_bucket: \"vulnfrog-logs\"\n    s3_access_key: \"plaintext-key\"\n")
		}},
		{"s3_parquet missing bucket", s3Parquet, func(docs []any) {
			mutateServerYAML(docs, "    s3_bucket: \"vulnfrog-logs\"\n", "    s3_bucket: \"\"\n")
		}},
		{"s3_parquet /tmp/logs dir", s3Parquet, func(docs []any) { mutateServerYAML(docs, "    dir: /data/logs\n", "    dir: /tmp/logs\n") }},
		{"s3_parquet missing S3 secretKeyRef", s3Parquet, func(docs []any) { removeServerEnv(docs, "VULNFROG_S3_SECRET_KEY") }},
		{"s3_parquet optional S3 secretKeyRef", s3Parquet, func(docs []any) { setServerEnvOptional(docs, "VULNFROG_S3_ACCESS_KEY", true) }},
		{"s3_parquet inline S3 env value", s3Parquet, func(docs []any) { setServerEnvInlineValue(docs, "VULNFROG_S3_ACCESS_KEY", "plaintext-key") }},
		{"clickhouse credential in ConfigMap", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "    clickhouse_db: \"default\"\n", "    clickhouse_db: \"default\"\n    clickhouse_password: \"plaintext\"\n")
		}},
		{"clickhouse credential-bearing url", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "    clickhouse_url: \"https://clickhouse.example.com:8443\"\n", "    clickhouse_url: \"https://user:pass@clickhouse.example.com:8443\"\n")
		}},
		{"clickhouse missing url", clickhouse, func(docs []any) {
			mutateServerYAML(docs, "    clickhouse_url: \"https://clickhouse.example.com:8443\"\n", "    clickhouse_url: \"\"\n")
		}},
		{"clickhouse optional secretKeyRef", clickhouse, func(docs []any) { setServerEnvOptional(docs, "VULNFROG_CLICKHOUSE_USER", true) }},
		{"clickhouse inline credential env value", clickhouse, func(docs []any) { setServerEnvInlineValue(docs, "VULNFROG_CLICKHOUSE_PASSWORD", "plaintext-password") }},
		{"clickhouse missing password secretKeyRef", clickhouse, func(docs []any) { removeServerEnv(docs, "VULNFROG_CLICKHOUSE_PASSWORD") }},
		{"agent pod name env inline value", enrichedAgent, mutatePodNameInline},
		{"agent pod name env wrong fieldRef", enrichedAgent, mutatePodNameWrongPath},
		{"agent pod namespace env inline value", enrichedAgent, mutatePodNamespaceInline},
		{"agent pod namespace env wrong fieldRef", enrichedAgent, mutatePodNamespaceWrongPath},
		{"agent DaemonSet ServiceAccount attachment", collectorRBAC, mutateAgentServiceAccount},
		{"collector ClusterRole watch verb", collectorRBAC, mutateRBACWatchVerb},
		{"collector ClusterRole write verb", collectorRBAC, mutateRBACWriteVerb},
		{"collector ClusterRole wildcard verb", collectorRBAC, mutateRBACWildcardVerb},
		{"collector ClusterRole wildcard resource", collectorRBAC, mutateRBACWildcardResource},
		{"collector ClusterRole wildcard API group", collectorRBAC, mutateRBACWildcardGroup},
		{"collector ClusterRole secrets resource", collectorRBAC, mutateRBACSecretsResource},
		{"collector ClusterRole pods/log subresource", collectorRBAC, mutateRBACPodsLog},
		{"collector ClusterRole nodes/proxy subresource", collectorRBAC, mutateRBACNodesProxy},
		{"collector ClusterRole aggregationRule", collectorRBAC, mutateRBACAggregationRule},
		{"collector ClusterRole empty aggregationRule", collectorRBAC, func(docs []any) {
			for _, raw := range docs {
				if d := asMap(raw); d != nil && d["kind"] == "ClusterRole" {
					d["aggregationRule"] = map[string]any{}
				}
			}
		}},
		{"collector ClusterRole empty nonResourceURLs", collectorRBAC, func(docs []any) {
			for _, raw := range docs {
				if d := asMap(raw); d != nil && d["kind"] == "ClusterRole" {
					asMap(asList(d["rules"])[0])["nonResourceURLs"] = []any{}
				}
			}
		}},
		{"collector ClusterRoleBinding default ServiceAccount subject", collectorRBAC, mutateRBACDefaultSubject},
		{"collector ServiceAccount automount enabled", collectorRBAC, mutateRBACAutomountSA},
		{"collector ServiceAccount named default", collectorRBAC, mutateRBACDefaultSA},
	}
	for _, dc := range driverNegativeCases {
		candidate := deepCopyDocs(dc.fixture)
		dc.fn(candidate)
		if errs := verifyManifests(candidate, "default"); len(errs) == 0 {
			failures = append(failures, fmt.Sprintf("self-test mutation was NOT rejected: %s", dc.label))
		}
	}
	if len(failures) > 0 {
		return failures
	}
	fmt.Printf("self-test OK: valid baselines accepted, %d negative mutations rejected\n", len(mutations)+len(driverNegativeCases)+1)
	return nil
}

func validateRawCLIArgs(args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		name, val, hasEq := strings.Cut(trimmed, "=")
		switch name {
		case "mode", "check-chart-dir", "file":
			if !hasEq {
				if i+1 >= len(args) {
					return fmt.Errorf("--%s requires a non-empty value", name)
				}
				val = args[i+1]
				i++
			}
			if val == "" {
				return fmt.Errorf("--%s requires a non-empty value", name)
			}
			if strings.HasPrefix(val, "-") && val != "-" {
				return fmt.Errorf("--%s value %q must not be a flag", name, val)
			}
		}
	}
	return nil
}

func main() {
	if err := validateRawCLIArgs(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(2)
	}
	checkChartDirFlag := flag.String("check-chart-dir", "", "validate chart structure and schema")
	mode := flag.String("mode", "", "rendered manifest profile to verify")
	file := flag.String("file", "", "rendered YAML file (default: stdin)")
	selfTest := flag.Bool("self-test", false, "run verifier mutation self-test")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "ERROR: unexpected positional arguments: %s\n", strings.Join(flag.Args(), " "))
		os.Exit(2)
	}
	if *checkChartDirFlag == "" && *mode == "" && !*selfTest {
		fmt.Fprintln(os.Stderr, "ERROR: provide --check-chart-dir, --mode, or --self-test")
		os.Exit(2)
	}
	if *mode != "" && *mode != "default" && *mode != "ebpf" {
		fmt.Fprintf(os.Stderr, "ERROR: invalid --mode %q\n", *mode)
		os.Exit(2)
	}
	exitCode := 0
	if *selfTest {
		if failures := runSelfTest(); len(failures) > 0 {
			for _, failure := range failures {
				fmt.Fprintf(os.Stderr, "ERROR: %s\n", failure)
			}
			exitCode = 1
		}
	}
	if *checkChartDirFlag != "" {
		if errs := checkChartDir(*checkChartDirFlag); len(errs) > 0 {
			for _, err := range errs {
				fmt.Fprintf(os.Stderr, "ERROR: %s\n", err)
			}
			exitCode = 1
		}
	}
	if *mode != "" {
		var text string
		if *file != "" {
			data, err := os.ReadFile(*file)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				os.Exit(1)
			}
			text = string(data)
		} else {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				os.Exit(1)
			}
			text = string(data)
		}
		docs, err := loadYamlAll(text)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
		if errs := verifyManifests(docs, *mode); len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintf(os.Stderr, "ERROR: %s\n", e)
			}
			exitCode = 1
		} else {
			fmt.Printf("manifest verification OK (%s mode, %d resources)\n", *mode, len(docs))
		}
	}
	os.Exit(exitCode)
}
