package extension

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
)

var (
	ErrDuplicateExtension = errors.New("duplicate extension")
	ErrInvalidExtension   = errors.New("invalid extension")
)

type collectorEntry struct {
	name      string
	collector Collector
}

type commandEntry struct {
	name    string
	command CLICommand
}

type providerEntry struct {
	name     string
	provider MCPProvider
}

type moduleEntry struct {
	name   string
	module DomainModule
}

type registeredTool struct {
	provider MCPProvider
	spec     MCPToolSpec
}

type Registry struct {
	mu         sync.RWMutex
	modules    map[string]moduleEntry
	collectors map[string]collectorEntry
	commands   map[string]commandEntry
	providers  map[string]providerEntry
	tools      map[string]registeredTool
}

func NewRegistry() *Registry {
	return &Registry{
		modules:    map[string]moduleEntry{},
		collectors: map[string]collectorEntry{},
		commands:   map[string]commandEntry{},
		providers:  map[string]providerEntry{},
		tools:      map[string]registeredTool{},
	}
}

func (r *Registry) RegisterModule(module DomainModule) error {
	if isNilValue(module) {
		return fmt.Errorf("%w: nil module", ErrInvalidExtension)
	}
	meta := module.Meta()
	meta.Capabilities = append([]string(nil), meta.Capabilities...)
	if err := validateName("module", meta.Name); err != nil {
		return err
	}
	collectors, err := prepareCollectors(module.Collectors())
	if err != nil {
		return err
	}
	commands, err := prepareCommands(module.Commands())
	if err != nil {
		return err
	}
	providers, tools, err := prepareProviders(module.MCPProviders())
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	if _, exists := r.modules[meta.Name]; exists {
		return fmt.Errorf("%w: module %q", ErrDuplicateExtension, meta.Name)
	}
	for _, entry := range collectors {
		if _, exists := r.collectors[entry.name]; exists {
			return fmt.Errorf("%w: collector %q", ErrDuplicateExtension, entry.name)
		}
	}
	for _, entry := range commands {
		if _, exists := r.commands[entry.name]; exists {
			return fmt.Errorf("%w: command %q", ErrDuplicateExtension, entry.name)
		}
	}
	for _, entry := range providers {
		if _, exists := r.providers[entry.name]; exists {
			return fmt.Errorf("%w: MCP provider %q", ErrDuplicateExtension, entry.name)
		}
	}
	for _, tool := range tools {
		if _, exists := r.tools[tool.spec.Name]; exists {
			return fmt.Errorf("%w: MCP tool %q", ErrDuplicateExtension, tool.spec.Name)
		}
	}

	r.modules[meta.Name] = moduleEntry{name: meta.Name, module: module}
	for _, entry := range collectors {
		r.collectors[entry.name] = entry
	}
	for _, entry := range commands {
		r.commands[entry.name] = entry
	}
	for _, entry := range providers {
		r.providers[entry.name] = entry
	}
	for _, tool := range tools {
		r.tools[tool.spec.Name] = tool
	}
	return nil
}

func (r *Registry) RegisterCollector(collector Collector) error {
	entry, err := prepareCollector(collector)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	if _, exists := r.collectors[entry.name]; exists {
		return fmt.Errorf("%w: collector %q", ErrDuplicateExtension, entry.name)
	}
	r.collectors[entry.name] = entry
	return nil
}

func (r *Registry) RegisterCommand(command CLICommand) error {
	entry, err := prepareCommand(command)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	if _, exists := r.commands[entry.name]; exists {
		return fmt.Errorf("%w: command %q", ErrDuplicateExtension, entry.name)
	}
	r.commands[entry.name] = entry
	return nil
}

func (r *Registry) RegisterMCPProvider(provider MCPProvider) error {
	entry, tools, err := prepareProvider(provider)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	if _, exists := r.providers[entry.name]; exists {
		return fmt.Errorf("%w: MCP provider %q", ErrDuplicateExtension, entry.name)
	}
	for _, tool := range tools {
		if _, exists := r.tools[tool.spec.Name]; exists {
			return fmt.Errorf("%w: MCP tool %q", ErrDuplicateExtension, tool.spec.Name)
		}
	}
	r.providers[entry.name] = entry
	for _, tool := range tools {
		r.tools[tool.spec.Name] = tool
	}
	return nil
}

func (r *Registry) Collectors() []Collector {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]collectorEntry, 0, len(r.collectors))
	for _, entry := range r.collectors {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]Collector, len(entries))
	for i, entry := range entries {
		out[i] = entry.collector
	}
	return out
}

func (r *Registry) Commands() []CLICommand {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]commandEntry, 0, len(r.commands))
	for _, entry := range r.commands {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]CLICommand, len(entries))
	for i, entry := range entries {
		out[i] = entry.command
	}
	return out
}

func (r *Registry) MCPProviders() []MCPProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]providerEntry, 0, len(r.providers))
	for _, entry := range r.providers {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]MCPProvider, len(entries))
	for i, entry := range entries {
		out[i] = entry.provider
	}
	return out
}

func (r *Registry) Modules() []DomainModule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]moduleEntry, 0, len(r.modules))
	for _, entry := range r.modules {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]DomainModule, len(entries))
	for i, entry := range entries {
		out[i] = entry.module
	}
	return out
}

func (r *Registry) LookupCollector(name string) (Collector, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.collectors[name]
	if !ok {
		return nil, false
	}
	return entry.collector, true
}

func (r *Registry) LookupCommand(name string) (CLICommand, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.commands[name]
	if !ok {
		return nil, false
	}
	return entry.command, true
}

func (r *Registry) LookupMCPTool(name string) (MCPProvider, MCPToolSpec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	tool, ok := r.tools[name]
	if !ok {
		return nil, MCPToolSpec{}, false
	}
	spec := tool.spec
	spec.InputSchema = append(json.RawMessage(nil), tool.spec.InputSchema...)
	return tool.provider, spec, true
}

func (r *Registry) ensureMapsLocked() {
	if r.modules == nil {
		r.modules = map[string]moduleEntry{}
	}
	if r.collectors == nil {
		r.collectors = map[string]collectorEntry{}
	}
	if r.commands == nil {
		r.commands = map[string]commandEntry{}
	}
	if r.providers == nil {
		r.providers = map[string]providerEntry{}
	}
	if r.tools == nil {
		r.tools = map[string]registeredTool{}
	}
}

func prepareCollector(collector Collector) (collectorEntry, error) {
	if isNilValue(collector) {
		return collectorEntry{}, fmt.Errorf("%w: nil collector", ErrInvalidExtension)
	}
	name := collector.Name()
	if err := validateName("collector", name); err != nil {
		return collectorEntry{}, err
	}
	return collectorEntry{name: name, collector: collector}, nil
}

func prepareCollectors(list []Collector) ([]collectorEntry, error) {
	entries := make([]collectorEntry, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, collector := range list {
		entry, err := prepareCollector(collector)
		if err != nil {
			return nil, err
		}
		if seen[entry.name] {
			return nil, fmt.Errorf("%w: collector %q", ErrDuplicateExtension, entry.name)
		}
		seen[entry.name] = true
		entries = append(entries, entry)
	}
	return entries, nil
}

func prepareCommand(command CLICommand) (commandEntry, error) {
	if isNilValue(command) {
		return commandEntry{}, fmt.Errorf("%w: nil command", ErrInvalidExtension)
	}
	name := command.Name()
	if err := validateName("command", name); err != nil {
		return commandEntry{}, err
	}
	return commandEntry{name: name, command: command}, nil
}

func prepareCommands(list []CLICommand) ([]commandEntry, error) {
	entries := make([]commandEntry, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, command := range list {
		entry, err := prepareCommand(command)
		if err != nil {
			return nil, err
		}
		if seen[entry.name] {
			return nil, fmt.Errorf("%w: command %q", ErrDuplicateExtension, entry.name)
		}
		seen[entry.name] = true
		entries = append(entries, entry)
	}
	return entries, nil
}

func prepareProvider(provider MCPProvider) (providerEntry, []registeredTool, error) {
	if isNilValue(provider) {
		return providerEntry{}, nil, fmt.Errorf("%w: nil MCP provider", ErrInvalidExtension)
	}
	name := provider.Name()
	if err := validateName("MCP provider", name); err != nil {
		return providerEntry{}, nil, err
	}
	rawTools := provider.Tools()
	tools := make([]registeredTool, 0, len(rawTools))
	seen := make(map[string]bool, len(rawTools))
	for _, spec := range rawTools {
		if err := validateName("MCP tool", spec.Name); err != nil {
			return providerEntry{}, nil, err
		}
		if seen[spec.Name] {
			return providerEntry{}, nil, fmt.Errorf("%w: MCP tool %q on provider %q", ErrDuplicateExtension, spec.Name, name)
		}
		seen[spec.Name] = true
		spec.InputSchema = append(json.RawMessage(nil), spec.InputSchema...)
		tools = append(tools, registeredTool{provider: provider, spec: spec})
	}
	return providerEntry{name: name, provider: provider}, tools, nil
}

func prepareProviders(list []MCPProvider) ([]providerEntry, []registeredTool, error) {
	entries := make([]providerEntry, 0, len(list))
	tools := make([]registeredTool, 0)
	seenProviders := make(map[string]bool, len(list))
	seenTools := make(map[string]bool)
	for _, provider := range list {
		entry, providerTools, err := prepareProvider(provider)
		if err != nil {
			return nil, nil, err
		}
		if seenProviders[entry.name] {
			return nil, nil, fmt.Errorf("%w: MCP provider %q", ErrDuplicateExtension, entry.name)
		}
		seenProviders[entry.name] = true
		for _, tool := range providerTools {
			if seenTools[tool.spec.Name] {
				return nil, nil, fmt.Errorf("%w: MCP tool %q", ErrDuplicateExtension, tool.spec.Name)
			}
			seenTools[tool.spec.Name] = true
			tools = append(tools, tool)
		}
		entries = append(entries, entry)
	}
	return entries, tools, nil
}

func validateName(kind, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: %s name is empty", ErrInvalidExtension, kind)
	}
	return nil
}

func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}
