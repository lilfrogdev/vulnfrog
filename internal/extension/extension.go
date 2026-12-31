package extension

import (
	"context"
	"encoding/json"
	"io"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type IOStreams struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
}

type Meta struct {
	Name         string
	Version      string
	Description  string
	Capabilities []string
}

type CollectorTarget struct {
	HostRoot string
	TargetID string
	Options  map[string]string
}

type CollectorResult struct {
	Name    string
	Report  models.CollectorReport
	Payload json.RawMessage
}

type MCPToolSpec struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	ReadOnly    bool
}

type Collector interface {
	Name() string
	Capabilities() []string
	Collect(ctx context.Context, target CollectorTarget) (CollectorResult, error)
}

type CLICommand interface {
	Name() string
	Summary() string
	Usage() string
	Run(ctx context.Context, args []string, io IOStreams) int
}

type MCPProvider interface {
	Name() string
	Tools() []MCPToolSpec
	CallTool(ctx context.Context, name string, args json.RawMessage) (any, error)
}

type DomainModule interface {
	Meta() Meta
	Collectors() []Collector
	Commands() []CLICommand
	MCPProviders() []MCPProvider
}
