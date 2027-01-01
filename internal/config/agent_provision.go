package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"gopkg.in/yaml.v3"
)

type AgentLogPathEntry struct{ Kind, Path string }

func ParseAgentLogPath(raw string) (AgentLogPathEntry, error) {
	kind, pathRaw, ok := strings.Cut(raw, "=")
	if !ok {
		return AgentLogPathEntry{}, fmt.Errorf("invalid log path %q: expected kind=/absolute/path", raw)
	}
	if kind = strings.ToLower(strings.TrimSpace(kind)); kind != "auth" && kind != "audit" && kind != "firewall" {
		return AgentLogPathEntry{}, fmt.Errorf("invalid log path kind %q: must be auth, audit, or firewall", kind)
	}
	cleaned, err := ValidateAbsolutePOSIXPath("log_path", pathRaw, false)
	return AgentLogPathEntry{Kind: kind, Path: cleaned}, err
}

func ValidateAbsolutePOSIXPath(label, raw string, allowGlobs bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.IndexFunc(trimmed, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 || strings.Contains(trimmed, "\\") || !strings.HasPrefix(trimmed, "/") {
		msg := fmt.Sprintf("invalid %s %q: must be an absolute POSIX path without control characters or backslashes", label, trimmed)
		if len(trimmed) >= 3 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' && (trimmed[2] == '/' || trimmed[2] == '\\') {
			msg += " (Git Bash path conversion detected; set MSYS_NO_PATHCONV=1)"
		}
		return "", errors.New(msg)
	}
	if strings.Contains("/"+trimmed+"/", "/../") {
		return "", fmt.Errorf("invalid %s %q: must not contain '..' path segments", label, trimmed)
	}
	if !allowGlobs && strings.ContainsAny(trimmed, "*?[") {
		return "", fmt.Errorf("invalid %s %q: globs are not allowed", label, trimmed)
	}
	clean := path.Clean(trimmed)
	if clean == "/" || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("invalid %s %q: must be an absolute POSIX path other than /", label, trimmed)
	}
	return clean, nil
}

func ValidateManagedLogCursorPath(raw string) (string, error) {
	cleaned, err := ValidateAbsolutePOSIXPath("log_cursor", raw, false)
	if err == nil && (!strings.HasPrefix(cleaned, ManagedAgentStateDir+"/") || cleaned == ManagedAgentTokenPath || cleaned == ManagedAgentTokenPath+".pending") {
		return "", fmt.Errorf("invalid log_cursor %q: must be inside %s and not a reserved agent token path", cleaned, ManagedAgentStateDir)
	}
	return cleaned, err
}

func ValidateTLSEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.IndexFunc(trimmed, func(r rune) bool { return r < 0x20 || r == 0x7f || unicode.IsSpace(r) }) >= 0 {
		return "", fmt.Errorf("invalid tls endpoint %q: must not be empty or contain whitespace or control characters", trimmed)
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if port, perr := strconv.Atoi(portStr); host == "" || perr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid tls endpoint %q: host must not be empty and port must be 1-65535", trimmed)
		}
		return trimmed, nil
	}
	if strings.HasPrefix(trimmed, "[") || strings.Contains(trimmed, ":") {
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if host := trimmed[1 : len(trimmed)-1]; net.ParseIP(host) != nil && strings.Contains(host, ":") {
				return trimmed, nil
			}
		}
		return "", fmt.Errorf("invalid tls endpoint %q: invalid IPv6 literal or unexpected ':' in host", trimmed)
	}
	return trimmed, nil
}

func dedupStrings(raw []string, validate func(string) (string, error)) ([]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		cleaned, err := validate(item)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, cleaned) {
			out = append(out, cleaned)
		}
	}
	return out, nil
}

func posixList(label string, raw []string, allowGlobs bool) ([]string, error) {
	return dedupStrings(raw, func(v string) (string, error) { return ValidateAbsolutePOSIXPath(label, v, allowGlobs) })
}

type AgentProvisionSpec struct {
	ServerURL, TLSMinVersion, LogCursorFile, DockerSocket, PodmanSocket             *string
	Tags                                                                            map[string]string
	EnableLogs, EnableEBPF, JournaldFallback, UseDefaultTLSPaths, RetainProcessArgs *bool
	ProcessExeInspection, ContainerPreloadCheck                                     *bool
	AutoUpgrade                                                                     *bool
	AutoUpgradeWave, UpgradePubKey                                                  *string
	FIMPaths, CanaryPaths, AuthLogPaths, AuditLogPaths, FirewallLogPaths            *[]string
	TLSPaths, TLSEndpoints                                                          *[]string
	Interval, InventoryInterval, Heartbeat, LogsInterval, RuntimeInterval           *time.Duration
	LogMaxBytes                                                                     *int64
	LogMaxEvents                                                                    *int
	ReplaceConfig                                                                   bool
}

type AgentProvisionValidationOptions struct{ ManagedCursorContainment bool }
type AgentMergeOptions struct{ ManagedCursorContainment, AllowTLSDowngrade bool }

func (s AgentProvisionSpec) HasConfigOverrides() bool {
	v := reflect.ValueOf(s)
	for i := 0; i < v.NumField(); i++ {
		if n := v.Type().Field(i).Name; n != "ServerURL" && n != "ReplaceConfig" && !v.Field(i).IsNil() {
			return true
		}
	}
	return false
}

func (s AgentProvisionSpec) Validate(opts AgentProvisionValidationOptions) (AgentProvisionSpec, error) {
	out := s
	if s.Tags != nil {
		if err := models.ValidateHostTags(s.Tags); err != nil {
			return AgentProvisionSpec{}, fmt.Errorf("tags: %w", err)
		}
		out.Tags = maps.Clone(s.Tags)
	}
	if s.TLSMinVersion != nil {
		v, _, err := netutil.ParseExplicitTLSMinVersion(*s.TLSMinVersion)
		if err != nil {
			return AgentProvisionSpec{}, fmt.Errorf("tls_min_version: %w", err)
		}
		out.TLSMinVersion = &v
	}
	if s.AutoUpgradeWave != nil {
		v, err := ValidateAutoUpgradeWave(*s.AutoUpgradeWave)
		if err != nil {
			return AgentProvisionSpec{}, err
		}
		out.AutoUpgradeWave = &v
	}
	if s.UpgradePubKey != nil {
		v, err := ValidateUpgradePubKey(*s.UpgradePubKey)
		if err != nil {
			return AgentProvisionSpec{}, err
		}
		out.UpgradePubKey = &v
	}
	pl := func(l string, g bool) func([]string) ([]string, error) {
		return func(in []string) ([]string, error) { return posixList(l, in, g) }
	}
	for _, r := range []struct {
		dst **[]string
		fn  func([]string) ([]string, error)
	}{
		{&out.CanaryPaths, ebpf.ValidateCanaryPaths}, {&out.TLSEndpoints, func(in []string) ([]string, error) { return dedupStrings(in, ValidateTLSEndpoint) }},
		{&out.FIMPaths, pl("fim_paths", true)}, {&out.TLSPaths, pl("tls_paths", true)},
		{&out.AuthLogPaths, pl("auth_log_paths", false)}, {&out.AuditLogPaths, pl("audit_log_paths", false)}, {&out.FirewallLogPaths, pl("firewall_log_paths", false)},
	} {
		if *r.dst != nil {
			v, err := r.fn(**r.dst)
			if err != nil {
				return AgentProvisionSpec{}, err
			}
			*r.dst = &v
		}
	}
	for _, r := range []struct {
		label string
		dst   **string
	}{{"docker_socket", &out.DockerSocket}, {"podman_socket", &out.PodmanSocket}, {"log_cursor", &out.LogCursorFile}} {
		if *r.dst != nil {
			fn := func(v string) (string, error) { return ValidateAbsolutePOSIXPath(r.label, v, false) }
			if r.label == "log_cursor" && opts.ManagedCursorContainment {
				fn = ValidateManagedLogCursorPath
			}
			v, err := fn(**r.dst)
			if err != nil {
				return AgentProvisionSpec{}, err
			}
			*r.dst = &v
		}
	}
	for _, d := range []struct {
		name string
		val  *time.Duration
	}{{"interval", s.Interval}, {"inventory_interval", s.InventoryInterval}, {"heartbeat", s.Heartbeat}, {"logs_interval", s.LogsInterval}, {"runtime_interval", s.RuntimeInterval}} {
		if d.val != nil && *d.val <= 0 {
			return AgentProvisionSpec{}, fmt.Errorf("%s must be > 0", d.name)
		}
	}
	if s.LogMaxBytes != nil && (*s.LogMaxBytes < MinLogMaxBytes || *s.LogMaxBytes > MaxLogMaxBytes) {
		return AgentProvisionSpec{}, fmt.Errorf("log_max_bytes %d out of range [%d, %d]", *s.LogMaxBytes, MinLogMaxBytes, MaxLogMaxBytes)
	}
	if s.LogMaxEvents != nil && (*s.LogMaxEvents < MinLogMaxEvents || *s.LogMaxEvents > MaxLogMaxEvents) {
		return AgentProvisionSpec{}, fmt.Errorf("log_max_events %d out of range [%d, %d]", *s.LogMaxEvents, MinLogMaxEvents, MaxLogMaxEvents)
	}
	return out, nil
}

func RenderAgentYAMLFromSpec(spec AgentProvisionSpec, opts AgentProvisionValidationOptions) ([]byte, error) {
	spec.ReplaceConfig = true
	out, _, err := MergeAgentYAML(nil, spec, AgentMergeOptions{ManagedCursorContainment: opts.ManagedCursorContainment})
	return out, err
}

func renderSpecDoc(s AgentProvisionSpec) (*yaml.Node, error) {
	d, root := DefaultAgentConfig(), &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, kv := range [][3]string{
		{"server_url", "!!str", d.ServerURL}, {"interval", "!!str", FormatSpecDuration(d.Interval)},
		{"inventory_interval", "!!str", FormatSpecDuration(d.InventoryInterval)}, {"logs_enabled", "!!bool", "false"},
		{"ebpf_enabled", "!!bool", strconv.FormatBool(d.EBPFEnabled)}, {"retain_process_args", "!!bool", "false"},
	} {
		upsertMapNode(root, kv[0], func(n *yaml.Node) { setScalarNode(n, kv[1], kv[2]) })
	}
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	if err := applySpecToNode(doc, root, s); err != nil {
		return nil, err
	}
	if s.Tags != nil && len(s.Tags) == 0 {
		if err := mergeTagsNode(root, s.Tags); err != nil {
			return nil, err
		}
	}
	return doc, nil
}

func MergeAgentYAML(existingYAML []byte, spec AgentProvisionSpec, opts AgentMergeOptions) ([]byte, AgentConfig, error) {
	validated, err := spec.Validate(AgentProvisionValidationOptions{ManagedCursorContainment: opts.ManagedCursorContainment})
	if err != nil {
		return nil, AgentConfig{}, err
	}
	existingCfg := DefaultAgentConfig()
	if len(bytes.TrimSpace(existingYAML)) > 0 {
		if existingCfg, err = ParseAgentConfigBytes(existingYAML); err != nil {
			return nil, AgentConfig{}, err
		}
	}
	if existingCfg.TLSMinVersion == "1.3" && validated.TLSMinVersion != nil && *validated.TLSMinVersion == "1.2" && !opts.AllowTLSDowngrade {
		return nil, AgentConfig{}, errors.New("refusing to downgrade existing agent tls_min_version from 1.3 to 1.2")
	}
	var doc *yaml.Node
	if validated.ReplaceConfig {
		if existingCfg.TLSMinVersion == "1.3" && validated.TLSMinVersion == nil {
			v := existingCfg.TLSMinVersion
			validated.TLSMinVersion = &v
		}
		doc, err = renderSpecDoc(validated)
	} else {
		var root *yaml.Node
		if doc, root, err = loadAgentYAMLDoc(existingYAML); err == nil {
			err = applySpecToNode(doc, root, validated)
		}
	}
	if err != nil {
		return nil, AgentConfig{}, err
	}
	out, got, err := encodeAndValidateAgentYAML(doc)
	if err == nil {
		err = verifySpecApplied(validated, got)
	}
	return out, got, err
}

func verifySpecApplied(s AgentProvisionSpec, got AgentConfig) error {
	sv, gv := reflect.ValueOf(s), reflect.ValueOf(got)
	var bad []string
	for i := 0; i < sv.NumField(); i++ {
		name, fv := sv.Type().Field(i).Name, sv.Field(i)
		if name == "Tags" || name == "ReplaceConfig" || fv.IsNil() {
			continue
		}
		gname := strings.NewReplacer("EnableLogs", "LogsEnabled", "EnableEBPF", "EBPFEnabled").Replace(name)
		want, have := fv.Elem().Interface(), gv.FieldByName(gname).Interface()
		if sl, ok := want.([]string); ok {
			exp := slices.Clone(sl)
			for j, v := range exp {
				exp[j] = ExpandEnvVars(v)
			}
			if name == "TLSPaths" && len(exp) == 0 && got.UseDefaultTLSPaths {
				exp = DefaultAgentTLSPaths
			}
			if !slices.Equal(exp, have.([]string)) {
				bad = append(bad, name)
			}
		} else if str, ok := want.(string); ok {
			if strings.TrimSpace(ExpandEnvVars(str)) != strings.TrimSpace(have.(string)) {
				bad = append(bad, name)
			}
		} else if !reflect.DeepEqual(want, have) {
			bad = append(bad, name)
		}
	}
	for k, v := range s.Tags {
		if gotVal, ok := got.Tags[ExpandEnvVars(k)]; !ok || gotVal != ExpandEnvVars(v) {
			bad = append(bad, "tags")
			break
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("merge override did not apply: %s", strings.Join(bad, ", "))
	}
	return nil
}

func encodeAndValidateAgentYAML(doc *yaml.Node) ([]byte, AgentConfig, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(doc), enc.Close()); err != nil {
		return nil, AgentConfig{}, err
	}
	parsed, err := ParseAgentConfigBytes(buf.Bytes())
	if err == nil {
		if err = models.ValidateHostTags(parsed.Tags); err != nil {
			err = fmt.Errorf("tags: %w", err)
		}
	}
	return buf.Bytes(), parsed, err
}

func loadAgentYAMLDoc(raw []byte) (*yaml.Node, *yaml.Node, error) {
	doc := &yaml.Node{}
	if err := yaml.Unmarshal(raw, doc); err != nil {
		return nil, nil, err
	}
	root := doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	if root.Kind == 0 || root.Kind == yaml.DocumentNode || (root.Kind == yaml.ScalarNode && root.Tag == "!!null") {
		root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		*doc = yaml.Node{Kind: yaml.DocumentNode, HeadComment: doc.HeadComment, Content: []*yaml.Node{root}}
		return doc, root, nil
	}
	var err error
	if root, err = detachAlias(doc, 0, root); err != nil || root == nil || root.Kind != yaml.MappingNode {
		if err == nil {
			err = errors.New("agent config root must be a YAML mapping")
		}
		return nil, nil, err
	}
	val, err := writableMapEntry(doc, root, "agent")
	if err != nil || val == nil {
		return doc, root, err
	}
	if val.Kind != yaml.MappingNode {
		return nil, nil, errors.New("agent config 'agent' value must be a YAML mapping")
	}
	return doc, val, nil
}

func writableMapEntry(doc, root *yaml.Node, key string) (*yaml.Node, error) {
	if val, idx := findMapEntry(root, key); idx >= 0 {
		val, err := detachAlias(root, idx, val)
		if err != nil || val == nil {
			return val, err
		}
		if err := detachAnchoredSubtree(doc, val, false); err != nil {
			return nil, err
		}
		return val, nil
	}
	val, err := findInheritedMapEntry(root, key)
	if err != nil || val == nil {
		return nil, err
	}
	val, err = cloneYAMLNode(val, map[*yaml.Node]bool{}, 0)
	if err == nil && val != nil && val.Kind == yaml.MappingNode {
		root.Content = append(root.Content, strNode(key), val)
	}
	return val, err
}

func collectAnchoredNodes(n *yaml.Node, recursive bool, out map[*yaml.Node]bool) {
	if n == nil {
		return
	}
	if n.Anchor != "" {
		out[n] = true
	}
	if !recursive {
		return
	}
	for _, child := range n.Content {
		collectAnchoredNodes(child, true, out)
	}
}

// detachAnchoredSubtree clones any aliases referencing anchored nodes in target before mutating or deleting target.
func detachAnchoredSubtree(doc, target *yaml.Node, recursive bool) error {
	if doc == nil || target == nil {
		return nil
	}
	targets := map[*yaml.Node]bool{}
	collectAnchoredNodes(target, recursive, targets)
	if len(targets) == 0 {
		return nil
	}
	var walk func(n *yaml.Node, depth int) error
	walk = func(n *yaml.Node, depth int) error {
		if n == nil {
			return nil
		}
		if depth > 64 {
			return errors.New("agent config YAML nesting depth exceeded")
		}
		for i, child := range n.Content {
			if child != nil && child.Kind == yaml.AliasNode && targets[child.Alias] {
				cloned, err := cloneYAMLNode(child.Alias, map[*yaml.Node]bool{}, 0)
				if err != nil {
					return err
				}
				n.Content[i] = cloned
				continue
			}
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(doc, 0); err != nil {
		return err
	}
	for n := range targets {
		n.Anchor = ""
	}
	return nil
}

var provisionYAMLFields = []struct{ field, section, nestedKey, flatKey string }{
	{"ServerURL", "", "", "server_url"}, {"Interval", "", "", "interval"}, {"InventoryInterval", "", "", "inventory_interval"}, {"Heartbeat", "", "", "heartbeat"},
	{"TLSPaths", "", "", "tls_paths"}, {"TLSEndpoints", "", "", "tls_endpoints"}, {"TLSMinVersion", "", "", "tls_min_version"}, {"UseDefaultTLSPaths", "", "", "use_default_tls_paths"},
	{"DockerSocket", "", "", "docker_socket"}, {"PodmanSocket", "", "", "podman_socket"}, {"FIMPaths", "", "", "fim_paths"}, {"RetainProcessArgs", "", "", "retain_process_args"},
	{"ProcessExeInspection", "", "", "process_exe_inspection"}, {"ContainerPreloadCheck", "", "", "container_preload_check"},
	{"AutoUpgrade", "", "", "auto_upgrade"}, {"AutoUpgradeWave", "", "", "auto_upgrade_wave"}, {"UpgradePubKey", "", "", "upgrade_pubkey"},
	{"EnableLogs", "logs", "enabled", "logs_enabled"}, {"LogsInterval", "logs", "interval", "logs_interval"}, {"LogCursorFile", "logs", "cursor_file", "log_cursor_file"},
	{"AuthLogPaths", "logs", "auth_paths", "auth_log_paths"}, {"AuditLogPaths", "logs", "audit_paths", "audit_log_paths"}, {"FirewallLogPaths", "logs", "firewall_paths", "firewall_log_paths"},
	{"JournaldFallback", "logs", "journald_fallback", "journald_fallback"}, {"LogMaxBytes", "logs", "max_bytes", "log_max_bytes"}, {"LogMaxEvents", "logs", "max_events", "log_max_events"},
	{"EnableEBPF", "runtime", "enabled", "ebpf_enabled"}, {"RuntimeInterval", "runtime", "interval", "runtime_interval"}, {"CanaryPaths", "runtime", "canary_paths", "canary_paths"},
}

func applySpecToNode(doc, r *yaml.Node, s AgentProvisionSpec) error {
	sections := map[string]*yaml.Node{}
	ensureSection := func(k string) (*yaml.Node, error) {
		if k == "" {
			return nil, nil
		}
		if v, ok := sections[k]; ok {
			return v, nil
		}
		v, err := writableMapEntry(doc, r, k)
		if err != nil {
			return nil, err
		}
		if v != nil && v.Kind == yaml.MappingNode {
			sections[k] = v
		}
		return sections[k], nil
	}
	if s.EnableEBPF != nil && !*s.EnableEBPF {
		rt, err := ensureSection("runtime")
		if err != nil {
			return err
		}
		if rt == nil {
			if existing, idx := findMapEntry(r, "runtime"); idx >= 0 {
				if err := detachAnchoredSubtree(doc, existing, true); err != nil {
					return err
				}
			}
			upsertMapNode(r, "runtime", func(n *yaml.Node) {
				*n = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				rt = n
			})
			sections["runtime"] = rt
		}
		if err := upsertMapNodeDetached(doc, rt, "enabled", func(n *yaml.Node) { setScalarNode(n, "!!bool", "false") }); err != nil {
			return err
		}
		if err := removeMapEntry(doc, r, "ebpf_enabled"); err != nil {
			return err
		}
		s.EnableEBPF = nil
	}
	rv := reflect.ValueOf(s)
	for _, f := range provisionYAMLFields {
		if fv := rv.FieldByName(f.field); !fv.IsNil() {
			var nested *yaml.Node
			if f.section != "" && f.nestedKey != "" {
				cand, err := findInheritedMapEntry(r, f.section)
				if err != nil {
					return err
				}
				if cand, err = resolveAlias(cand, map[*yaml.Node]bool{}); err != nil {
					return err
				}
				if cand != nil && cand.Kind == yaml.MappingNode {
					if found, err := findInheritedMapEntry(cand, f.nestedKey); err != nil {
						return err
					} else if found != nil {
						if nested, err = ensureSection(f.section); err != nil {
							return err
						}
					}
				}
			}
			val := fv.Elem().Interface()
			if err := setReconciled(doc, r, nested, f.nestedKey, f.flatKey, func(node *yaml.Node) {
				switch v := val.(type) {
				case []string:
					setSeqNode(node, v)
				case time.Duration:
					setScalarNode(node, "!!str", FormatSpecDuration(v))
				case string:
					setScalarNode(node, "!!str", v)
					if strings.Contains(v, "\n") {
						node.Style = yaml.LiteralStyle
					}
				case bool:
					setScalarNode(node, "!!bool", strconv.FormatBool(v))
				case int, int64:
					setScalarNode(node, "!!int", fmt.Sprint(v))
				}
			}); err != nil {
				return err
			}
		}
	}
	if len(s.Tags) > 0 {
		return mergeTagsNode(r, s.Tags)
	}
	return nil
}

func FormatSpecDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", d/time.Second)
	}
	return d.String()
}

func strNode(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
func setScalarNode(n *yaml.Node, tag, value string) {
	n.Kind, n.Tag, n.Value, n.Style, n.Alias, n.Content = yaml.ScalarNode, tag, value, 0, nil, nil
}
func setSeqNode(n *yaml.Node, values []string) {
	style := yaml.Style(0)
	if n.Kind == yaml.SequenceNode {
		style = n.Style
	}
	n.Kind, n.Tag, n.Value, n.Style, n.Alias, n.Content = yaml.SequenceNode, "!!seq", "", style, nil, make([]*yaml.Node, len(values))
	for i, v := range values {
		n.Content[i] = strNode(v)
	}
}
func findMapEntry(m *yaml.Node, key string) (*yaml.Node, int) {
	for i := 0; m != nil && m.Kind == yaml.MappingNode && i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind == yaml.ScalarNode && k.Value == key {
			return m.Content[i+1], i + 1
		}
	}
	return nil, -1
}
func resolveAlias(n *yaml.Node, active map[*yaml.Node]bool) (*yaml.Node, error) {
	for n != nil && n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return nil, errors.New("dangling YAML alias")
		}
		if active[n] || active[n.Alias] {
			return nil, errors.New("cyclic YAML alias")
		}
		active[n] = true
		defer delete(active, n)
		n = n.Alias
	}
	return n, nil
}
func cloneYAMLNode(n *yaml.Node, active map[*yaml.Node]bool, depth int) (*yaml.Node, error) {
	if depth > 64 {
		return nil, errors.New("agent config YAML nesting depth exceeded")
	}
	var err error
	if n, err = resolveAlias(n, active); err != nil || n == nil {
		return nil, err
	}
	if active[n] {
		return nil, errors.New("cyclic YAML alias")
	}
	active[n] = true
	defer delete(active, n)
	c := *n
	c.Anchor, c.Alias, c.Content = "", nil, make([]*yaml.Node, len(n.Content))
	for i, child := range n.Content {
		if c.Content[i], err = cloneYAMLNode(child, active, depth+1); err != nil {
			return nil, err
		}
	}
	return &c, nil
}
func detachAlias(parent *yaml.Node, idx int, n *yaml.Node) (*yaml.Node, error) {
	if n == nil || n.Kind != yaml.AliasNode {
		return n, nil
	}
	c, err := cloneYAMLNode(n, map[*yaml.Node]bool{}, 0)
	if err == nil {
		parent.Content[idx] = c
	}
	return c, err
}
func isMergeKey(k *yaml.Node) bool {
	return k.Kind == yaml.ScalarNode && (k.Tag == "!!merge" || (k.Style == 0 && k.Value == "<<"))
}

// walkMergeTree visits mappings in YAML precedence order (direct keys win over earlier << entries).
func walkMergeTree(m *yaml.Node, active map[*yaml.Node]bool, depth int, visit func(*yaml.Node) bool) (bool, error) {
	if depth > 64 {
		return false, errors.New("agent config YAML nesting depth exceeded")
	}
	var err error
	if m, err = resolveAlias(m, active); err != nil || m == nil {
		return false, err
	}
	if m.Kind == yaml.SequenceNode {
		for _, item := range m.Content {
			if stop, err := walkMergeTree(item, active, depth+1, visit); err != nil || stop {
				return stop, err
			}
		}
		return false, nil
	}
	if m.Kind != yaml.MappingNode {
		return false, nil
	}
	if active[m] {
		return false, errors.New("cyclic YAML alias")
	}
	active[m] = true
	defer delete(active, m)
	if visit(m) {
		return true, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if isMergeKey(m.Content[i]) {
			if stop, err := walkMergeTree(m.Content[i+1], active, depth+1, visit); err != nil || stop {
				return stop, err
			}
		}
	}
	return false, nil
}
func upsertMapNode(m *yaml.Node, key string, mutate func(*yaml.Node)) {
	val, idx := findMapEntry(m, key)
	if idx < 0 {
		val = &yaml.Node{}
		m.Content = append(m.Content, strNode(key), val)
	}
	mutate(val)
}
func findInheritedMapEntry(m *yaml.Node, key string) (*yaml.Node, error) {
	var found *yaml.Node
	_, err := walkMergeTree(m, map[*yaml.Node]bool{}, 0, func(cur *yaml.Node) bool {
		if v, idx := findMapEntry(cur, key); idx >= 0 {
			found = v
			return true
		}
		return false
	})
	return found, err
}
func upsertMapNodeDetached(doc, m *yaml.Node, key string, mutate func(*yaml.Node)) error {
	if val, idx := findMapEntry(m, key); idx >= 0 {
		if err := detachAnchoredSubtree(doc, val, true); err != nil {
			return err
		}
	}
	upsertMapNode(m, key, mutate)
	return nil
}
func removeMapEntry(doc, m *yaml.Node, key string) error {
	for {
		val, idx := findMapEntry(m, key)
		if idx < 0 {
			return nil
		}
		if err := detachAnchoredSubtree(doc, m.Content[idx-1], true); err != nil {
			return err
		}
		if err := detachAnchoredSubtree(doc, val, true); err != nil {
			return err
		}
		m.Content = slices.Delete(m.Content, idx-1, idx+1)
	}
}
func setReconciled(doc, root, nested *yaml.Node, nestedKey, flatKey string, mutate func(*yaml.Node)) error {
	if nested != nil && nestedKey != "" {
		if found, err := findInheritedMapEntry(nested, nestedKey); err != nil {
			return err
		} else if found != nil {
			if err := upsertMapNodeDetached(doc, nested, nestedKey, mutate); err != nil {
				return err
			}
			return removeMapEntry(doc, root, flatKey)
		}
	}
	return upsertMapNodeDetached(doc, root, flatKey, mutate)
}
func mergeTagsNode(root *yaml.Node, tags map[string]string) error {
	node, idx := findMapEntry(root, "tags")
	src, err := detachAlias(root, idx, node)
	if err != nil {
		return err
	}
	if node = src; src == nil {
		if src, err = findInheritedMapEntry(root, "tags"); err != nil {
			return err
		}
	}
	inherited := map[string]*yaml.Node{}
	if _, err = walkMergeTree(src, map[*yaml.Node]bool{}, 0, func(cur *yaml.Node) bool {
		for i := 0; i+1 < len(cur.Content); i += 2 {
			if k := cur.Content[i]; !isMergeKey(k) && k.Kind == yaml.ScalarNode && inherited[k.Value] == nil {
				inherited[k.Value] = cur.Content[i+1]
			}
		}
		return false
	}); err != nil {
		return err
	}
	if node == nil || node.Kind != yaml.MappingNode {
		node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if idx >= 0 {
			root.Content[idx] = node
		} else {
			root.Content = append(root.Content, strNode("tags"), node)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(inherited)) {
		if _, i := findMapEntry(node, k); i < 0 {
			c, err := cloneYAMLNode(inherited[k], map[*yaml.Node]bool{}, 0)
			if err != nil {
				return err
			}
			if c != nil {
				node.Content = append(node.Content, strNode(k), c)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		upsertMapNode(node, k, func(n *yaml.Node) { setScalarNode(n, "!!str", tags[k]) })
	}
	return nil
}
