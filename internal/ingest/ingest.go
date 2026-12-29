package ingest

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type Format string

const (
	FormatSyslog    Format = "syslog"
	FormatCEF       Format = "cef"
	FormatLEEF      Format = "leef"
	FormatJSON      Format = "json"
	FormatOTLP      Format = "otlp"
	FormatDatadogS3 Format = "datadog-s3"
	FormatCanonical Format = "canonical"
	FormatDNS       Format = "dns"
	FormatSuricata  Format = "suricata"
)

const (
	MaxLineBytes       = 256 << 10
	MaxPayloadBytes    = 4 << 20
	MaxEventsPerCall   = 5000
	MaxMessageBytes    = 4096
	MaxFieldsPerEvent  = 64
	MaxFieldKeyBytes   = 64
	MaxFieldValueBytes = 512
	MaxSourceBytes     = 64
	MaxOTLPNestDepth   = 16
	MaxWarnings        = 100
)

var (
	ErrReservedSource             = errors.New("ingest: reserved log source")
	ErrUnsupportedFormat          = errors.New("ingest: unsupported log format")
	ErrUnsupportedCompression     = errors.New("ingest: unsupported archive compression")
	ErrCompressedLimitExceeded    = errors.New("ingest: compressed size limit exceeded")
	ErrDecompressionLimitExceeded = errors.New("ingest: decompressed size limit exceeded")
	ErrCompressionRatioExceeded   = errors.New("ingest: compression ratio limit exceeded")
)

type ParseOptions struct {
	Now                  time.Time
	WorkspaceID          string
	DefaultHostID        string
	DefaultHost          string
	DefaultSource        string
	MaxEvents            int
	RemapReservedSources bool
}

type ParseResult struct {
	Events      []models.SecurityLogEvent `json:"events"`
	Parsed      int                       `json:"parsed"`
	ParseErrors int                       `json:"parse_errors"`
	Truncated   bool                      `json:"truncated,omitempty"`
	Warnings    []string                  `json:"warnings,omitempty"`
}

func ParseFormat(raw string) (Format, error) {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "\x00", "")))
	switch s {
	case string(FormatSyslog), "rfc5424", "rfc3164":
		return FormatSyslog, nil
	case string(FormatCEF):
		return FormatCEF, nil
	case string(FormatLEEF):
		return FormatLEEF, nil
	case string(FormatJSON), "jsonl", "ndjson":
		return FormatJSON, nil
	case string(FormatOTLP), "otlp-json", "otlp_logs":
		return FormatOTLP, nil
	case string(FormatDatadogS3), "datadog":
		return FormatDatadogS3, nil
	case string(FormatCanonical):
		return FormatCanonical, nil
	case string(FormatDNS), "dns-jsonl", "adguard", "coredns", "systemd-resolved":
		return FormatDNS, nil
	case string(FormatSuricata), "suricata-eve", "eve":
		return FormatSuricata, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedFormat, raw)
	}
}

func IsReservedSource(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "\x00", "")))
	return s == "audit" || s == "ebpf" || s == "runtime"
}

func Parse(format Format, r io.Reader, opts ParseOptions) (ParseResult, error) {
	if r == nil {
		return ParseResult{}, errors.New("ingest: nil reader")
	}
	f, err := ParseFormat(string(format))
	if err != nil {
		return ParseResult{}, err
	}
	opts.DefaultSource = canonicalSource(opts.DefaultSource)
	opts.DefaultHost = normalizeDefaultHost(opts.DefaultHost)
	if IsReservedSource(opts.DefaultSource) && !opts.RemapReservedSources {
		return ParseResult{}, ErrReservedSource
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	opts.Now = now
	if strings.TrimSpace(opts.WorkspaceID) == "" {
		opts.WorkspaceID = models.DefaultWorkspaceID
	}
	maxEvents := opts.MaxEvents
	if maxEvents <= 0 || maxEvents > MaxEventsPerCall {
		maxEvents = MaxEventsPerCall
	}

	data, err := io.ReadAll(io.LimitReader(r, MaxPayloadBytes+1))
	if err != nil {
		return ParseResult{}, err
	}
	payloadTruncated := false
	if len(data) > MaxPayloadBytes {
		data = data[:MaxPayloadBytes]
		payloadTruncated = true
	}

	ctx := &parseContext{
		opts:      opts,
		format:    f,
		now:       now,
		maxEvents: maxEvents,
	}
	switch f {
	case FormatSyslog:
		err = parseSyslogData(ctx, data)
	case FormatCEF:
		err = parseCEFData(ctx, data)
	case FormatLEEF:
		err = parseLEEFData(ctx, data)
	case FormatJSON, FormatDatadogS3:
		err = parseJSONData(ctx, data)
	case FormatOTLP:
		err = parseOTLPData(ctx, data)
	case FormatCanonical:
		err = parseCanonicalData(ctx, data)
	case FormatDNS:
		err = parseDNSData(ctx, data)
	case FormatSuricata:
		err = parseSuricataData(ctx, data)
	default:
		err = fmt.Errorf("%w: %q", ErrUnsupportedFormat, string(f))
	}
	if err != nil {
		return ctx.result, err
	}
	if payloadTruncated {
		ctx.truncate("payload_limit")
	}
	return ctx.result, nil
}

type parseContext struct {
	opts      ParseOptions
	format    Format
	now       time.Time
	maxEvents int
	result    ParseResult
}

func (c *parseContext) defaultSource() string {
	if c.opts.DefaultSource != "" {
		return c.opts.DefaultSource
	}
	switch c.format {
	case FormatSyslog:
		return "syslog"
	case FormatCEF:
		return "cef"
	case FormatLEEF:
		return "leef"
	case FormatJSON:
		return "json"
	case FormatOTLP:
		return "otlp"
	case FormatDatadogS3:
		return "datadog"
	case FormatDNS:
		return "dns"
	case FormatSuricata:
		return "suricata"
	default:
		return "external"
	}
}

func (c *parseContext) defaultCategory() string {
	switch c.format {
	case FormatDatadogS3:
		return "datadog"
	case FormatCanonical:
		return "log"
	default:
		return string(c.format)
	}
}

func (c *parseContext) full() bool {
	return len(c.result.Events) >= c.maxEvents
}

func (c *parseContext) truncate(reason string) {
	if c.result.Truncated {
		return
	}
	c.result.Truncated = true
	c.warn("truncated: " + reason)
}

func (c *parseContext) warn(msg string) {
	if msg == "" || len(c.result.Warnings) >= MaxWarnings {
		return
	}
	for _, existing := range c.result.Warnings {
		if existing == msg {
			return
		}
	}
	c.result.Warnings = append(c.result.Warnings, msg)
}

func (c *parseContext) parseError(msg string) {
	c.result.ParseErrors++
	if msg != "" {
		c.warn(msg)
	}
}

func (c *parseContext) addEvent(ev models.SecurityLogEvent) error {
	if c.full() {
		c.truncate("max_events")
		return nil
	}
	if strings.TrimSpace(ev.Source) == "" {
		ev.Source = c.defaultSource()
	}
	if strings.TrimSpace(ev.Category) == "" {
		ev.Category = c.defaultCategory()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = c.now
	}
	if err := sanitizeEvent(&ev, c.opts, c.opts.DefaultSource, c.opts.DefaultHost); err != nil {
		return err
	}
	c.result.Events = append(c.result.Events, ev)
	c.result.Parsed = len(c.result.Events)
	return nil
}
