package pluginhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

func (p *LoadedPlugin) Module() extension.DomainModule { return p }
func (p *LoadedPlugin) Meta() extension.Meta {
	return extension.Meta{Name: p.entry.Name, Version: p.entry.Version, Description: secret.ScrubSecrets(p.manifest.Description)}
}

func (p *LoadedPlugin) Commands() []extension.CLICommand { return p.CLICommands() }

type cliCommandProxy struct {
	plugin *LoadedPlugin
	spec   CLICommandSpec
}

func (p *LoadedPlugin) CLICommands() []extension.CLICommand {
	out := make([]extension.CLICommand, 0, len(p.descriptor.CLICommands))
	for _, cmd := range p.descriptor.CLICommands {
		out = append(out, &cliCommandProxy{p, cmd})
	}
	return out
}

func (c *cliCommandProxy) Name() string    { return c.spec.Name }
func (c *cliCommandProxy) Summary() string { return c.spec.Summary }
func (c *cliCommandProxy) Usage() string   { return c.spec.Usage }
func (c *cliCommandProxy) Run(ctx context.Context, args []string, streams extension.IOStreams) int {
	return c.plugin.RunCLI(ctx, append([]string{c.Name()}, args...), streams)
}

func (p *LoadedPlugin) RunCLI(ctx context.Context, args []string, streams extension.IOStreams) int {
	if streams.ErrOut == nil {
		streams.ErrOut = io.Discard
	}
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		if trimmed == "vulnfrog-plugin-rpc" || strings.HasPrefix(trimmed, "vulnfrog-plugin-rpc=") {
			fmt.Fprintln(streams.ErrOut, "reserved plugin RPC flag")
			return 2
		}
	}
	stdout, stderr, err := p.execute(ctx, args, streams.In, maxScanBytes)
	if streams.Out != nil {
		fmt.Fprint(streams.Out, secret.ScrubSecrets(string(stdout)))
	}
	fmt.Fprint(streams.ErrOut, stderr)
	if err == nil {
		return 0
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() > 0 {
		return exit.ExitCode()
	}
	fmt.Fprintln(streams.ErrOut, secret.ScrubSecrets(err.Error()))
	return 1
}

type CollectorProxy struct {
	plugin *LoadedPlugin
	spec   ScannerSpec
}

func (p *LoadedPlugin) Collectors() []extension.Collector {
	out := make([]extension.Collector, 0, len(p.descriptor.Scanners))
	for _, scanner := range p.descriptor.Scanners {
		for _, signed := range p.manifest.Capabilities.Scanners {
			if signed.Name == scanner.Name {
				out = append(out, &CollectorProxy{p, signed})
				break
			}
		}
	}
	return out
}

func (c *CollectorProxy) Name() string           { return c.spec.Name }
func (c *CollectorProxy) Capabilities() []string { return slices.Clone(c.spec.Capabilities) }

func (c *CollectorProxy) Collect(ctx context.Context, target extension.CollectorTarget) (extension.CollectorResult, error) {
	started := time.Now().UTC()
	var result ScanRunResult
	params := ScanRunParams{
		Scanner:    c.Name(),
		HostRoot:   target.HostRoot,
		TargetID:   target.TargetID,
		Options:    target.Options,
		AirgapMode: c.plugin.host.opts.AirgapMode,
	}
	if deadline, ok := ctx.Deadline(); ok {
		params.DeadlineUnixMS = deadline.UnixMilli()
	}
	err := c.plugin.rpc(ctx, "scan/run", params, &result)
	report := result.Report
	if result.CollectorReport != nil {
		report = *result.CollectorReport
	}
	report.StartedAt = started
	report.CollectedAt = time.Now().UTC()
	report.Capabilities = c.Capabilities()
	if err == nil {
		err = normalizeFindings(&result)
	}
	if statusErr := finalizeCollectorReport(&report); err == nil && statusErr != nil {
		err = statusErr
	}
	out := extension.CollectorResult{Name: c.Name(), Report: report}
	if err != nil {
		out.Report.Status = models.CollectorStatusUnavailable
		out.Report.Authoritative = false
		out.Report.Error = secret.ScrubSecrets(err.Error())
		return out, err
	}
	result.Report = report
	repCopy := report
	result.CollectorReport = &repCopy
	out.Payload, err = json.Marshal(result)
	return out, err
}

func finalizeCollectorReport(report *models.CollectorReport) error {
	switch report.Status {
	case "":
		report.Status = models.CollectorStatusUnavailable
		report.Authoritative = false
	case models.CollectorStatusComplete:
	case models.CollectorStatusPartial, models.CollectorStatusUnavailable, models.CollectorStatusUnsupported, models.CollectorStatusSkipped:
		report.Authoritative = false
	default:
		return errors.New("invalid plugin collector status")
	}
	if report.Status == models.CollectorStatusComplete {
		badObservation := report.Observation != nil &&
			(strings.EqualFold(report.Observation.State, "unknown") ||
				report.Observation.IsCarriedInventory() || models.ValidateObservation(*report.Observation) != nil)
		if !report.Authoritative || badObservation {
			report.Status = models.CollectorStatusPartial
			report.Authoritative = false
		}
	}
	if report.Truncated || report.Error != "" {
		report.Authoritative = false
		if report.Status == models.CollectorStatusComplete {
			report.Status = models.CollectorStatusPartial
		}
	}
	return nil
}

func normalizeFindings(result *ScanRunResult) error {
	reportStatus := result.Report.Status
	if result.CollectorReport != nil && result.CollectorReport.Status != "" {
		reportStatus = result.CollectorReport.Status
	}
	if result.SchemaVersion == "" && result.Findings == nil && reportStatus == "" {
		return errors.New("missing plugin scan result")
	}
	if result.SchemaVersion != "" && result.SchemaVersion != FindingSchemaVersion {
		return errors.New("unsupported plugin finding schema")
	}
	result.SchemaVersion = FindingSchemaVersion
	if result.Findings == nil {
		result.Findings = []PluginFinding{}
	}
	for i := range result.Findings {
		f := &result.Findings[i]
		if f.SchemaVersion != "" && f.SchemaVersion != FindingSchemaVersion {
			return errors.New("unsupported plugin finding schema")
		}
		f.SchemaVersion = FindingSchemaVersion
	}
	return nil
}

type MCPProviderProxy struct {
	plugin *LoadedPlugin
}

func (p *LoadedPlugin) MCPProvider() *MCPProviderProxy { return &MCPProviderProxy{p} }

func (p *LoadedPlugin) MCPProviders() []extension.MCPProvider {
	if len(p.descriptor.MCPTools) == 0 && len(p.descriptor.MCPResources) == 0 {
		return nil
	}
	return []extension.MCPProvider{p.MCPProvider()}
}

func (m *MCPProviderProxy) Name() string       { return m.PluginName() }
func (m *MCPProviderProxy) PluginName() string { return m.plugin.entry.Name }

func (m *MCPProviderProxy) Tools() []extension.MCPToolSpec {
	tools := make([]extension.MCPToolSpec, 0, len(m.plugin.descriptor.MCPTools))
	for _, t := range m.plugin.descriptor.MCPTools {
		schema := slices.Clone(t.InputSchema)
		for _, decl := range m.plugin.manifest.Capabilities.MCPTools {
			if decl.Name != t.Name || len(decl.InputSchema) == 0 {
				continue
			}
			if signed, err := json.Marshal(decl.InputSchema); err == nil {
				schema = signed
			}
			break
		}
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		tools = append(tools, extension.MCPToolSpec{Name: t.Name, Description: t.Description, InputSchema: schema, ReadOnly: t.ReadOnly})
	}
	return tools
}

func (m *MCPProviderProxy) Resources() []MCPResourceDecl {
	var resources []MCPResourceDecl
	for _, resource := range m.plugin.descriptor.MCPResources {
		for _, decl := range m.plugin.manifest.Capabilities.MCPResources {
			if decl.URI == resource.URI {
				resource.Perm = decl.Perm
				resources = append(resources, resource)
				break
			}
		}
	}
	return resources
}

func applyPinPolicy(perm string, anyPerms, allPerms []string, pin *HubPluginPin) (string, []string, []string, bool) {
	if pin != nil {
		if pin.Perm != "" && pin.Perm != perm {
			if perm != "" {
				allPerms = append(allPerms, perm)
			}
			perm = pin.Perm
		}
		if len(pin.AnyPerms) != 0 {
			if len(anyPerms) == 0 {
				anyPerms = slices.Clone(pin.AnyPerms)
			} else {
				anyPerms = slices.DeleteFunc(anyPerms, func(s string) bool { return !slices.Contains(pin.AnyPerms, s) })
				if len(anyPerms) == 0 {
					return "", nil, nil, false
				}
			}
		}
		allPerms = append(allPerms, pin.AllPerms...)
	}
	return perm, anyPerms, allPerms, true
}

func (m *MCPProviderProxy) ToolPolicy(name string) (perm string, anyPerms, allPerms []string, ok bool) {
	if !slices.ContainsFunc(m.plugin.descriptor.MCPTools, func(t RPCMCPToolDescriptor) bool { return t.Name == name }) {
		return "", nil, nil, false
	}
	for _, t := range m.plugin.manifest.Capabilities.MCPTools {
		if t.Name != name {
			continue
		}
		return applyPinPolicy(t.Perm, slices.Clone(t.AnyPerms), slices.Clone(t.AllPerms), m.plugin.pin)
	}
	return "", nil, nil, false
}

func (m *MCPProviderProxy) ResourcePolicy(uri string) (perm string, anyPerms, allPerms []string, ok bool) {
	if !slices.ContainsFunc(m.plugin.descriptor.MCPResources, func(r MCPResourceDecl) bool { return r.URI == uri }) {
		return "", nil, nil, false
	}
	for _, r := range m.plugin.manifest.Capabilities.MCPResources {
		if r.URI != uri {
			continue
		}
		return applyPinPolicy(r.Perm, nil, nil, m.plugin.pin)
	}
	return "", nil, nil, false
}

func (m *MCPProviderProxy) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return m.CallToolWithWorkspace(ctx, "", name, args)
}

func (m *MCPProviderProxy) CallToolWithWorkspace(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error) {
	if _, _, _, ok := m.ToolPolicy(name); !ok {
		return nil, errors.New("undeclared or disallowed plugin tool")
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	var result any
	err := m.plugin.rpc(ctx, "mcp/call", MCPCallParams{WorkspaceID: workspaceID, Name: name, Arguments: args, AirgapMode: m.plugin.host.opts.AirgapMode}, &result)
	return result, err
}
