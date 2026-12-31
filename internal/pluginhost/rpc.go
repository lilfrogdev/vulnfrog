package pluginhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	maxScanBytes   = 16 << 20
	maxStderrBytes = 64 << 10
)

type DescribeResult struct {
	APIVersion   string                 `json:"api_version,omitempty"`
	Name         string                 `json:"name"`
	Version      string                 `json:"version"`
	Description  string                 `json:"description,omitempty"`
	CLICommands  []CLICommandSpec       `json:"cli_commands,omitempty"`
	Scanners     []ScannerSpec          `json:"scanners,omitempty"`
	MCPTools     []RPCMCPToolDescriptor `json:"mcp_tools,omitempty"`
	MCPResources []MCPResourceDecl      `json:"mcp_resources,omitempty"`
}

type RPCMCPToolDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	ReadOnly    bool            `json:"read_only"`
	Perm        string          `json:"perm,omitempty"`
	AnyPerms    []string        `json:"any_perms,omitempty"`
	AllPerms    []string        `json:"all_perms,omitempty"`
}

type PluginFinding struct {
	SchemaVersion  string         `json:"schema_version,omitempty"`
	ID             string         `json:"id,omitempty"`
	RuleID         string         `json:"rule_id,omitempty"`
	TargetID       string         `json:"target_id,omitempty"`
	Category       string         `json:"category,omitempty"`
	Severity       string         `json:"severity"`
	Title          string         `json:"title"`
	Description    string         `json:"description,omitempty"`
	Resource       string         `json:"resource,omitempty"`
	ResourceID     string         `json:"resource_id,omitempty"`
	ResourceType   string         `json:"resource_type,omitempty"`
	Remediation    string         `json:"remediation,omitempty"`
	RemediationCmd string         `json:"remediation_cmd,omitempty"`
	Evidence       map[string]any `json:"evidence,omitempty"`
	References     []string       `json:"references,omitempty"`
	Controls       []string       `json:"controls,omitempty"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	ObservedAt     string         `json:"observed_at,omitempty"`
}

type ScanRunParams struct {
	Scanner        string            `json:"scanner"`
	HostRoot       string            `json:"host_root,omitempty"`
	TargetID       string            `json:"target_id,omitempty"`
	Options        map[string]string `json:"options,omitempty"`
	DeadlineUnixMS int64             `json:"deadline_unix_ms,omitempty"`
	AirgapMode     bool              `json:"airgap_mode,omitempty"`
}

type ScanRunResult struct {
	SchemaVersion   string                  `json:"schema_version"`
	Scanner         string                  `json:"scanner,omitempty"`
	Findings        []PluginFinding         `json:"findings"`
	CollectorReport *models.CollectorReport `json:"collector_report,omitempty"`
	Report          models.CollectorReport  `json:"report"`
	Summary         map[string]any          `json:"summary,omitempty"`
}

type MCPCallParams struct {
	WorkspaceID string          `json:"workspace_id,omitempty"`
	Name        string          `json:"name"`
	Arguments   json.RawMessage `json:"arguments"`
	AirgapMode  bool            `json:"airgap_mode,omitempty"`
}

type limitedOutput struct {
	buf      bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	exceeded bool
}

func (w *limitedOutput) Write(b []byte) (int, error) {
	if len(b) > w.limit-w.buf.Len() {
		w.exceeded = true
		w.cancel()
		return 0, errors.New("plugin output exceeds limit")
	}
	return w.buf.Write(b)
}

func (p *LoadedPlugin) execute(parent context.Context, args []string, stdin io.Reader, limit int) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(parent, p.host.opts.DefaultTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	e := p.entry
	f, err := openAndVerifyBinary(p.host.opts.PluginDir, e.Name, filepath.Base(e.BinPath), e.SHA256, p.host.trust)
	if err != nil {
		return nil, "", err
	}
	stdout := &limitedOutput{limit: limit, cancel: cancel}
	stderr := &limitedOutput{limit: maxStderrBytes, cancel: cancel}
	cmd := verifiedCommand(ctx, e.BinPath, f, args)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	extra := make(map[string]string)
	for k, value := range p.host.opts.ExtraEnv {
		if slices.Contains(p.allowed, k) {
			extra[k] = value
		}
	}
	cmd.Env = ScrubChildEnv(os.Environ(), p.allowed, extra)
	if p.host.opts.AirgapMode {
		cmd.Env = append(cmd.Env, "VULNFROG_AIRGAP_MODE=1")
	}
	cmd.WaitDelay = 250 * time.Millisecond
	err = cmd.Start()
	f.Close()
	if err != nil {
		return nil, "", err
	}
	err = cmd.Wait()
	if errors.Is(err, exec.ErrWaitDelay) {
		_ = cmd.Cancel()
	}
	if stdout.exceeded || stderr.exceeded {
		return nil, "", errors.New("plugin output exceeds limit")
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	return stdout.buf.Bytes(), secret.ScrubSecrets(stderr.buf.String()), err
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (p *LoadedPlugin) rpc(ctx context.Context, method string, params, dest any) error {
	var limit int
	switch method {
	case "plugin/describe":
		limit = maxManifestBytes
	case "scan/run":
		limit = maxScanBytes
	case "mcp/call":
		limit = MaxMCPResponseBytes
	default:
		return errors.New("unsupported plugin RPC method")
	}
	request, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params})
	if err != nil {
		return errors.New("invalid plugin RPC parameters")
	}
	raw, stderr, err := p.execute(ctx, []string{RPCFlag}, bytes.NewReader(append(request, '\n')), limit)
	if err != nil {
		if msg := strings.TrimSpace(stderr); msg != "" {
			return fmt.Errorf("%s: %w: %s", method, err, msg)
		}
		return fmt.Errorf("%s: %w", method, err)
	}
	var response rpcResponse
	line := bytes.TrimSpace(raw)
	if bytes.ContainsAny(line, "\r\n") || json.Unmarshal(line, &response) != nil || response.JSONRPC != "2.0" || response.ID != 1 ||
		(response.Error == nil) == (response.Result == nil) {
		return errors.New("invalid plugin JSON-RPC response")
	}
	if response.Error != nil {
		return fmt.Errorf("%s: RPC error %d: %s", method, response.Error.Code, secret.ScrubSecrets(response.Error.Message))
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(response.Result))
	dec.UseNumber()
	if dec.Decode(&value) != nil || (value == nil && method != "mcp/call") {
		return errors.New("invalid plugin result")
	}
	clean, err := json.Marshal(ScrubJSONValue(value))
	if err != nil {
		return errors.New("invalid plugin result encoding")
	}
	dec = json.NewDecoder(bytes.NewReader(clean))
	dec.UseNumber()
	if dec.Decode(dest) != nil {
		return fmt.Errorf("invalid %s result", method)
	}
	return nil
}

func checkDeclared[T any](reported, signed []T, key func(T) string) error {
	names := make(map[string]bool, len(signed))
	for _, item := range signed {
		names[key(item)] = true
	}
	for _, item := range reported {
		name := key(item)
		if !names[name] {
			return fmt.Errorf("undeclared or duplicate plugin capability %q", name)
		}
		delete(names, name)
	}
	return nil
}

func validateDescription(m Manifest, d DescribeResult) error {
	if d.Name != m.Name || d.Version != m.Version || d.APIVersion != "" && d.APIVersion != APIVersion {
		return errors.New("plugin description identity does not match manifest")
	}
	c := m.Capabilities
	if err := errors.Join(
		checkDeclared(d.CLICommands, c.CLICommands, func(v CLICommandSpec) string { return v.Name }),
		checkDeclared(d.Scanners, c.Scanners, func(v ScannerSpec) string { return v.Name }),
		checkDeclared(d.MCPResources, c.MCPResources, func(v MCPResourceDecl) string { return v.URI }),
	); err != nil {
		return err
	}
	for _, resource := range d.MCPResources {
		if resource.Perm != "" && !slices.ContainsFunc(c.MCPResources, func(decl MCPResourceDecl) bool {
			return decl.URI == resource.URI && decl.Perm == resource.Perm
		}) {
			return errors.New("MCP resource permission does not match manifest")
		}
	}
	tools := make(map[string]MCPToolDecl, len(c.MCPTools))
	for _, t := range c.MCPTools {
		tools[t.Name] = t
	}
	for _, t := range d.MCPTools {
		decl, ok := tools[t.Name]
		if !ok || decl.ReadOnly != t.ReadOnly {
			return fmt.Errorf("undeclared, duplicate or inconsistent MCP tool %q", t.Name)
		}
		if t.Perm != "" && t.Perm != decl.Perm {
			return fmt.Errorf("MCP tool %q permission does not match manifest", t.Name)
		}
		if len(t.AnyPerms) != 0 && !samePermSet(t.AnyPerms, decl.AnyPerms) {
			return fmt.Errorf("MCP tool %q any_perms do not match manifest", t.Name)
		}
		if len(t.AllPerms) != 0 && !samePermSet(t.AllPerms, decl.AllPerms) {
			return fmt.Errorf("MCP tool %q all_perms do not match manifest", t.Name)
		}
		if len(t.InputSchema) != 0 && t.InputSchema[0] != '{' {
			return errors.New("invalid MCP tool input schema")
		}
		if len(decl.InputSchema) != 0 && len(t.InputSchema) != 0 {
			signed, err := json.Marshal(decl.InputSchema)
			if err != nil {
				return errors.New("invalid MCP tool input schema")
			}
			want, err := decodeJSONValue(signed)
			if err != nil {
				return errors.New("invalid MCP tool input schema")
			}
			got, err := decodeJSONValue(t.InputSchema)
			if err != nil || !reflect.DeepEqual(want, got) {
				return fmt.Errorf("MCP tool %q input schema does not match manifest", t.Name)
			}
		}
		delete(tools, t.Name)
	}
	return nil
}

type canonicalJSONNumber string

func decodeJSONValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return normalizeJSONNumbers(value)
}

func normalizeJSONNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		rat, ok := new(big.Rat).SetString(string(x))
		if !ok {
			return nil, fmt.Errorf("invalid JSON number %q", string(x))
		}
		return canonicalJSONNumber(rat.RatString()), nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			norm, err := normalizeJSONNumbers(val)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			norm, err := normalizeJSONNumbers(val)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	default:
		return v, nil
	}
}

func samePermSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as, bs := slices.Clone(a), slices.Clone(b)
	slices.Sort(as)
	slices.Sort(bs)
	return slices.Equal(as, bs)
}
