package extension

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type stubCollector struct {
	name string
	caps []string
}

func (c *stubCollector) Name() string { return c.name }

func (c *stubCollector) Capabilities() []string { return c.caps }

func (c *stubCollector) Collect(ctx context.Context, target CollectorTarget) (CollectorResult, error) {
	if target.HostRoot == "" {
		return CollectorResult{}, errors.New("host root required")
	}
	return CollectorResult{
		Name:    c.name,
		Report:  models.CollectorReport{Status: models.CollectorStatusComplete},
		Payload: json.RawMessage(`{"host":"` + target.HostRoot + `"}`),
	}, nil
}

type stubCommand struct {
	name    string
	summary string
	usage   string
}

func (c *stubCommand) Name() string { return c.name }

func (c *stubCommand) Summary() string { return c.summary }

func (c *stubCommand) Usage() string { return c.usage }

func (c *stubCommand) Run(ctx context.Context, args []string, io IOStreams) int {
	if io.Out != nil {
		fmt.Fprintf(io.Out, "%s:%s", c.name, strings.Join(args, ","))
	}
	return len(args)
}

type stubProvider struct {
	name  string
	tools []MCPToolSpec
}

func (p *stubProvider) Name() string { return p.name }

func (p *stubProvider) Tools() []MCPToolSpec { return p.tools }

func (p *stubProvider) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return map[string]any{"provider": p.name, "tool": name, "args": string(args)}, nil
}

type stubModule struct {
	meta       Meta
	collectors []Collector
	commands   []CLICommand
	providers  []MCPProvider
}

func (m *stubModule) Meta() Meta { return m.meta }

func (m *stubModule) Collectors() []Collector { return m.collectors }

func (m *stubModule) Commands() []CLICommand { return m.commands }

func (m *stubModule) MCPProviders() []MCPProvider { return m.providers }

func TestRegistryRegisterAndLookup(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	collector := &stubCollector{name: "host", caps: []string{"processes"}}
	command := &stubCommand{name: "scan", summary: "run a scan", usage: "scan [target]"}
	provider := &stubProvider{
		name: "security",
		tools: []MCPToolSpec{
			{
				Name:        "list_findings",
				Description: "list findings",
				InputSchema: json.RawMessage(`{"type":"object"}`),
				ReadOnly:    true,
			},
		},
	}
	module := &stubModule{
		meta: Meta{
			Name:         "core",
			Version:      "0.24.0",
			Description:  "core security module",
			Capabilities: []string{"collect", "mcp"},
		},
		collectors: []Collector{collector},
		commands:   []CLICommand{command},
		providers:  []MCPProvider{provider},
	}

	if err := reg.RegisterModule(module); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	foundCollector, ok := reg.LookupCollector("host")
	if !ok || foundCollector != collector {
		t.Fatalf("LookupCollector = %v, %v", foundCollector, ok)
	}
	result, err := foundCollector.Collect(context.Background(), CollectorTarget{HostRoot: "/host"})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if result.Report.Status != models.CollectorStatusComplete || string(result.Payload) != `{"host":"/host"}` {
		t.Fatalf("Collect result = %+v", result)
	}
	if caps := foundCollector.Capabilities(); len(caps) != 1 || caps[0] != "processes" {
		t.Fatalf("Capabilities = %v", caps)
	}

	foundCommand, ok := reg.LookupCommand("scan")
	if !ok || foundCommand != command {
		t.Fatalf("LookupCommand = %v, %v", foundCommand, ok)
	}
	var out bytes.Buffer
	if code := foundCommand.Run(context.Background(), []string{"target"}, IOStreams{Out: &out}); code != 1 {
		t.Fatalf("Run code = %d, want 1", code)
	}
	if out.String() != "scan:target" {
		t.Fatalf("Run output = %q", out.String())
	}

	foundProvider, spec, ok := reg.LookupMCPTool("list_findings")
	if !ok || foundProvider != provider {
		t.Fatalf("LookupMCPTool = %v, %v", foundProvider, ok)
	}
	if spec.Description != "list findings" || !spec.ReadOnly || string(spec.InputSchema) != `{"type":"object"}` {
		t.Fatalf("tool spec = %+v", spec)
	}
	value, err := foundProvider.CallTool(context.Background(), spec.Name, json.RawMessage(`{"limit":1}`))
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	call := value.(map[string]any)
	if call["provider"] != "security" || call["tool"] != "list_findings" {
		t.Fatalf("CallTool result = %v", call)
	}

	modules := reg.Modules()
	if len(modules) != 1 || modules[0].Meta().Name != "core" {
		t.Fatalf("Modules = %v", modules)
	}
	if reg.MCPProviders()[0] != provider {
		t.Fatalf("MCPProviders missing provider")
	}

	if collector, ok := reg.LookupCollector("missing"); ok || collector != nil {
		t.Fatalf("LookupCollector missing = %v, %v", collector, ok)
	}
	if command, ok := reg.LookupCommand("missing"); ok || command != nil {
		t.Fatalf("LookupCommand missing = %v, %v", command, ok)
	}
	if p, tool, ok := reg.LookupMCPTool("missing"); ok || p != nil || tool.Name != "" {
		t.Fatalf("LookupMCPTool missing = %v, %+v, %v", p, tool, ok)
	}
}

func TestRegistryRejectsDuplicates(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	if err := reg.RegisterCollector(&stubCollector{name: "dup-collector"}); err != nil {
		t.Fatalf("RegisterCollector: %v", err)
	}
	if err := reg.RegisterCommand(&stubCommand{name: "dup-command"}); err != nil {
		t.Fatalf("RegisterCommand: %v", err)
	}
	if err := reg.RegisterMCPProvider(&stubProvider{
		name:  "dup-provider",
		tools: []MCPToolSpec{{Name: "dup-tool"}},
	}); err != nil {
		t.Fatalf("RegisterMCPProvider: %v", err)
	}
	if err := reg.RegisterModule(&stubModule{meta: Meta{Name: "dup-module"}}); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	if err := reg.RegisterCollector(&stubCollector{name: "dup-collector"}); !errors.Is(err, ErrDuplicateExtension) {
		t.Errorf("duplicate collector err = %v", err)
	}
	if err := reg.RegisterCommand(&stubCommand{name: "dup-command"}); !errors.Is(err, ErrDuplicateExtension) {
		t.Errorf("duplicate command err = %v", err)
	}
	if err := reg.RegisterMCPProvider(&stubProvider{name: "dup-provider"}); !errors.Is(err, ErrDuplicateExtension) {
		t.Errorf("duplicate provider err = %v", err)
	}
	if err := reg.RegisterMCPProvider(&stubProvider{
		name:  "other-provider",
		tools: []MCPToolSpec{{Name: "dup-tool"}},
	}); !errors.Is(err, ErrDuplicateExtension) {
		t.Errorf("duplicate tool err = %v", err)
	}
	if _, _, ok := reg.LookupMCPTool("dup-tool"); !ok {
		t.Error("duplicate tool registration removed original tool")
	}
	if _, ok := reg.LookupCollector("other-provider"); ok {
		t.Error("failed provider registration leaked provider")
	}
	if len(reg.MCPProviders()) != 1 {
		t.Errorf("failed provider registration changed provider count to %d", len(reg.MCPProviders()))
	}
	if err := reg.RegisterModule(&stubModule{meta: Meta{Name: "dup-module"}}); !errors.Is(err, ErrDuplicateExtension) {
		t.Errorf("duplicate module err = %v", err)
	}
}

func TestRegistryRejectsInvalidAndFailsClosed(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	typedNilCollector := (*stubCollector)(nil)
	typedNilCommand := (*stubCommand)(nil)
	typedNilProvider := (*stubProvider)(nil)
	typedNilModule := (*stubModule)(nil)

	invalid := []struct {
		name string
		err  error
		want error
	}{
		{"nil collector", reg.RegisterCollector(nil), ErrInvalidExtension},
		{"typed nil collector", reg.RegisterCollector(typedNilCollector), ErrInvalidExtension},
		{"empty collector name", reg.RegisterCollector(&stubCollector{name: ""}), ErrInvalidExtension},
		{"blank collector name", reg.RegisterCollector(&stubCollector{name: "   "}), ErrInvalidExtension},
		{"nil command", reg.RegisterCommand(nil), ErrInvalidExtension},
		{"typed nil command", reg.RegisterCommand(typedNilCommand), ErrInvalidExtension},
		{"empty command name", reg.RegisterCommand(&stubCommand{name: ""}), ErrInvalidExtension},
		{"nil provider", reg.RegisterMCPProvider(nil), ErrInvalidExtension},
		{"typed nil provider", reg.RegisterMCPProvider(typedNilProvider), ErrInvalidExtension},
		{"empty provider name", reg.RegisterMCPProvider(&stubProvider{name: ""}), ErrInvalidExtension},
		{"empty tool name", reg.RegisterMCPProvider(&stubProvider{name: "p", tools: []MCPToolSpec{{Name: ""}}}), ErrInvalidExtension},
		{"duplicate tool inside provider", reg.RegisterMCPProvider(&stubProvider{name: "p", tools: []MCPToolSpec{{Name: "t"}, {Name: "t"}}}), ErrDuplicateExtension},
		{"nil module", reg.RegisterModule(nil), ErrInvalidExtension},
		{"typed nil module", reg.RegisterModule(typedNilModule), ErrInvalidExtension},
		{"empty module name", reg.RegisterModule(&stubModule{meta: Meta{Name: ""}}), ErrInvalidExtension},
		{"module nil collector", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, collectors: []Collector{nil}}), ErrInvalidExtension},
		{"module nil command", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, commands: []CLICommand{nil}}), ErrInvalidExtension},
		{"module nil provider", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, providers: []MCPProvider{nil}}), ErrInvalidExtension},
		{"module empty tool name", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, providers: []MCPProvider{&stubProvider{name: "p", tools: []MCPToolSpec{{Name: ""}}}}}), ErrInvalidExtension},
		{"module duplicate collector", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, collectors: []Collector{&stubCollector{name: "c"}, &stubCollector{name: "c"}}}), ErrDuplicateExtension},
		{"module duplicate command", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, commands: []CLICommand{&stubCommand{name: "c"}, &stubCommand{name: "c"}}}), ErrDuplicateExtension},
		{"module duplicate provider", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, providers: []MCPProvider{&stubProvider{name: "p"}, &stubProvider{name: "p"}}}), ErrDuplicateExtension},
		{"module duplicate tool across providers", reg.RegisterModule(&stubModule{meta: Meta{Name: "m"}, providers: []MCPProvider{
			&stubProvider{name: "p1", tools: []MCPToolSpec{{Name: "t"}}},
			&stubProvider{name: "p2", tools: []MCPToolSpec{{Name: "t"}}},
		}}), ErrDuplicateExtension},
	}
	for _, tc := range invalid {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, tc.err, tc.want)
		}
	}
	if len(reg.Collectors()) != 0 || len(reg.Commands()) != 0 || len(reg.MCPProviders()) != 0 || len(reg.Modules()) != 0 {
		t.Fatalf("failed registrations mutated registry")
	}
}

func TestRegistryModuleRegistrationIsAtomic(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	if err := reg.RegisterCollector(&stubCollector{name: "taken-collector"}); err != nil {
		t.Fatalf("RegisterCollector: %v", err)
	}
	if err := reg.RegisterMCPProvider(&stubProvider{name: "taken-provider", tools: []MCPToolSpec{{Name: "taken-tool"}}}); err != nil {
		t.Fatalf("RegisterMCPProvider: %v", err)
	}

	module := &stubModule{
		meta:       Meta{Name: "atomic"},
		collectors: []Collector{&stubCollector{name: "fresh-collector"}, &stubCollector{name: "taken-collector"}},
		commands:   []CLICommand{&stubCommand{name: "fresh-command"}},
		providers:  []MCPProvider{&stubProvider{name: "fresh-provider", tools: []MCPToolSpec{{Name: "fresh-tool"}}}},
	}
	if err := reg.RegisterModule(module); !errors.Is(err, ErrDuplicateExtension) {
		t.Fatalf("RegisterModule duplicate err = %v", err)
	}
	if _, ok := reg.LookupCollector("fresh-collector"); ok {
		t.Error("failed module leaked collector")
	}
	if _, ok := reg.LookupCommand("fresh-command"); ok {
		t.Error("failed module leaked command")
	}
	if _, _, ok := reg.LookupMCPTool("fresh-tool"); ok {
		t.Error("failed module leaked MCP tool")
	}
	if len(reg.Modules()) != 0 {
		t.Error("failed module leaked module")
	}

	collidingTool := &stubModule{
		meta:      Meta{Name: "tool-collision"},
		commands:  []CLICommand{&stubCommand{name: "unused-command"}},
		providers: []MCPProvider{&stubProvider{name: "other-provider", tools: []MCPToolSpec{{Name: "taken-tool"}}}},
	}
	if err := reg.RegisterModule(collidingTool); !errors.Is(err, ErrDuplicateExtension) {
		t.Fatalf("RegisterModule tool collision err = %v", err)
	}
	if _, ok := reg.LookupCommand("unused-command"); ok {
		t.Error("failed module leaked command on tool collision")
	}
	if len(reg.MCPProviders()) != 1 {
		t.Error("failed module leaked provider on tool collision")
	}
	if len(reg.Modules()) != 0 {
		t.Error("failed module leaked module on tool collision")
	}
}

func TestRegistryDeterministicSortedOrder(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	for _, name := range []string{"c-collector", "a-collector", "b-collector"} {
		if err := reg.RegisterCollector(&stubCollector{name: name}); err != nil {
			t.Fatalf("RegisterCollector(%s): %v", name, err)
		}
	}
	for _, name := range []string{"z-command", "m-command", "a-command"} {
		if err := reg.RegisterCommand(&stubCommand{name: name}); err != nil {
			t.Fatalf("RegisterCommand(%s): %v", name, err)
		}
	}
	for _, name := range []string{"z-provider", "a-provider"} {
		if err := reg.RegisterMCPProvider(&stubProvider{name: name}); err != nil {
			t.Fatalf("RegisterMCPProvider(%s): %v", name, err)
		}
	}
	for _, name := range []string{"z-module", "a-module"} {
		if err := reg.RegisterModule(&stubModule{meta: Meta{Name: name}}); err != nil {
			t.Fatalf("RegisterModule(%s): %v", name, err)
		}
	}

	for attempt := 0; attempt < 5; attempt++ {
		gotCollectors := make([]string, 0, 3)
		for _, item := range reg.Collectors() {
			gotCollectors = append(gotCollectors, item.Name())
		}
		if want := "a-collector,b-collector,c-collector"; strings.Join(gotCollectors, ",") != want {
			t.Fatalf("Collectors order = %v, want %s", gotCollectors, want)
		}

		gotCommands := make([]string, 0, 3)
		for _, item := range reg.Commands() {
			gotCommands = append(gotCommands, item.Name())
		}
		if want := "a-command,m-command,z-command"; strings.Join(gotCommands, ",") != want {
			t.Fatalf("Commands order = %v, want %s", gotCommands, want)
		}

		gotProviders := make([]string, 0, 2)
		for _, item := range reg.MCPProviders() {
			gotProviders = append(gotProviders, item.Name())
		}
		if want := "a-provider,z-provider"; strings.Join(gotProviders, ",") != want {
			t.Fatalf("MCPProviders order = %v, want %s", gotProviders, want)
		}

		gotModules := make([]string, 0, 2)
		for _, item := range reg.Modules() {
			gotModules = append(gotModules, item.Meta().Name)
		}
		if want := "a-module,z-module"; strings.Join(gotModules, ",") != want {
			t.Fatalf("Modules order = %v, want %s", gotModules, want)
		}
	}

	collectors := reg.Collectors()
	collectors[0] = nil
	if reg.Collectors()[0] == nil {
		t.Error("Collectors returned internal slice")
	}
	modules := reg.Modules()
	modules[0] = nil
	if reg.Modules()[0] == nil {
		t.Error("Modules returned internal slice")
	}
}

func TestRegistryConcurrentReadWrite(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	if err := reg.RegisterCollector(&stubCollector{name: "seed-collector"}); err != nil {
		t.Fatalf("RegisterCollector: %v", err)
	}
	if err := reg.RegisterCommand(&stubCommand{name: "seed-command"}); err != nil {
		t.Fatalf("RegisterCommand: %v", err)
	}
	if err := reg.RegisterMCPProvider(&stubProvider{name: "seed-provider", tools: []MCPToolSpec{{Name: "seed-tool"}}}); err != nil {
		t.Fatalf("RegisterMCPProvider: %v", err)
	}
	if err := reg.RegisterModule(&stubModule{meta: Meta{Name: "seed-module"}}); err != nil {
		t.Fatalf("RegisterModule: %v", err)
	}

	const writers = 8
	const perWriter = 20
	var wg sync.WaitGroup
	errs := make(chan error, writers*(perWriter+4))

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				collectorName := fmt.Sprintf("collector-%02d-%02d", w, i)
				commandName := fmt.Sprintf("command-%02d-%02d", w, i)
				providerName := fmt.Sprintf("provider-%02d-%02d", w, i)
				moduleName := fmt.Sprintf("module-%02d-%02d", w, i)
				toolName := fmt.Sprintf("tool-%02d-%02d", w, i)
				if err := reg.RegisterCollector(&stubCollector{name: collectorName}); err != nil {
					errs <- err
				}
				if err := reg.RegisterCommand(&stubCommand{name: commandName}); err != nil {
					errs <- err
				}
				if err := reg.RegisterMCPProvider(&stubProvider{name: providerName, tools: []MCPToolSpec{{Name: toolName}}}); err != nil {
					errs <- err
				}
				if err := reg.RegisterModule(&stubModule{
					meta:       Meta{Name: moduleName},
					collectors: []Collector{&stubCollector{name: moduleName + "-collector"}},
					commands:   []CLICommand{&stubCommand{name: moduleName + "-command"}},
					providers:  []MCPProvider{&stubProvider{name: moduleName + "-provider", tools: []MCPToolSpec{{Name: moduleName + "-tool"}}}},
				}); err != nil {
					errs <- err
				}
			}
			if err := reg.RegisterCollector(&stubCollector{name: "seed-collector"}); !errors.Is(err, ErrDuplicateExtension) {
				errs <- fmt.Errorf("concurrent duplicate collector: %w", err)
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = reg.Collectors()
				_ = reg.Commands()
				_ = reg.MCPProviders()
				_ = reg.Modules()
				_, _ = reg.LookupCollector("seed-collector")
				_, _ = reg.LookupCommand("seed-command")
				_, _, _ = reg.LookupMCPTool("seed-tool")
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent registration: %v", err)
	}

	wantCollectors := 1 + writers*perWriter*2
	if got := len(reg.Collectors()); got != wantCollectors {
		t.Errorf("collectors = %d, want %d", got, wantCollectors)
	}
	wantCommands := 1 + writers*perWriter*2
	if got := len(reg.Commands()); got != wantCommands {
		t.Errorf("commands = %d, want %d", got, wantCommands)
	}
	wantProviders := 1 + writers*perWriter*2
	if got := len(reg.MCPProviders()); got != wantProviders {
		t.Errorf("providers = %d, want %d", got, wantProviders)
	}
	wantModules := 1 + writers*perWriter
	if got := len(reg.Modules()); got != wantModules {
		t.Errorf("modules = %d, want %d", got, wantModules)
	}
}
