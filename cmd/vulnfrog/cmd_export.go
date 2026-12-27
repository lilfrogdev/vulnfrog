package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func entParseTypes(values []string) ([]string, error) {
	out := []string{}
	seen := map[string]struct{}{}
	for _, raw := range values {
		for _, part := range splitCSVList(raw) {
			t := strings.ToLower(strings.TrimSpace(part))
			switch t {
			case "finding", "runtime", "case", "compliance":
			default:
				return nil, fmt.Errorf("invalid event type %q (valid: finding, runtime, case, compliance)", part)
			}
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	if len(values) > 0 && len(out) == 0 {
		return nil, fmt.Errorf("--types must include at least one event type")
	}
	return out, nil
}

func entParseConfig(values []string) (map[string]string, error) {
	out := map[string]string{}
	for _, raw := range values {
		key, val, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, fmt.Errorf("config %q must be key=value", raw)
		}
		out[key] = val
	}
	return out, nil
}

func entParseSIEMKind(raw string) (models.SIEMSinkKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(models.SIEMSinkSplunkHEC):
		return models.SIEMSinkSplunkHEC, nil
	case string(models.SIEMSinkSentinel):
		return models.SIEMSinkSentinel, nil
	case string(models.SIEMSinkGoogleSecOps):
		return models.SIEMSinkGoogleSecOps, nil
	case string(models.SIEMSinkDatadog):
		return models.SIEMSinkDatadog, nil
	case string(models.SIEMSinkElastic):
		return models.SIEMSinkElastic, nil
	case string(models.SIEMSinkSyslogCEF):
		return models.SIEMSinkSyslogCEF, nil
	default:
		return "", fmt.Errorf("invalid --kind %q (valid: splunk_hec, sentinel, google_secops, datadog, elastic, syslog_cef)", raw)
	}
}

func entConfigSummary(cfg map[string]string) string {
	summary := opsConfigSummary(cfg)
	if summary == "" {
		return "-"
	}
	return summary
}

func (a *cliApp) cmdExport(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "ocsf":
			return a.cmdExportOCSF(args[1:], g)
		case "sinks":
			return a.cmdExportSinks(args[1:], g)
		case "dispatch":
			return a.cmdExportDispatch(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, exportUsage)
			return 0
		}
	}
	fmt.Fprintln(a.stderr, exportUsage)
	return 2
}

const exportUsage = "usage: vulnfrog export <ocsf|sinks|dispatch> [flags]"

func (a *cliApp) cmdExportOCSF(args []string, g globalFlags) int {
	p := a.newParser("export ocsf", &g)
	var typeFlags stringListFlag
	p.fs.Var(&typeFlags, "types", "comma-separated event types (finding, runtime, case, compliance)")
	format := p.fs.String("format", "json", "output format (json or ndjson)")
	out := p.fs.String("out", "", "write output to a file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog export ocsf [--types finding,runtime,case,compliance] [--format json|ndjson] [--out <file>] [--json]")
	}
	types, err := entParseTypes(typeFlags)
	if err != nil {
		return a.usagef("%v", err)
	}
	fmtName := strings.ToLower(strings.TrimSpace(*format))
	if fmtName != "json" && fmtName != "ndjson" {
		return a.usagef("invalid --format %q (valid: json, ndjson)", *format)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	data, truncated, err := c.ExportOCSF(context.Background(), strings.Join(types, ","), fmtName)
	if err != nil {
		return a.errf("export ocsf: %v", err)
	}
	if truncated {
		fmt.Fprintln(a.stderr, "warning: OCSF export was truncated or partial; output may be incomplete")
	}
	outPath := strings.TrimSpace(*out)
	if outPath == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := writeFileAtomic(outPath, data, 0o600); err != nil {
		return a.errf("write %s: %v", outPath, err)
	}
	if code, done := writeJSONField(a, g, map[string]any{
		"ok":     true,
		"out":    outPath,
		"bytes":  len(data),
		"format": fmtName,
		"types":  types,
	}, "OCSF export confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Wrote OCSF export to %s (%s, %s)\n", outPath, formatBytes(int64(len(data))), fmtName)
	return 0
}

func (a *cliApp) cmdExportSinks(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog export sinks <list|add|delete> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return a.cmdExportSinksList(args[1:], g)
	case "add":
		return a.cmdExportSinksAdd(args[1:], g)
	case "delete":
		return a.cmdExportSinksDelete(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog export sinks <list|add|delete> [flags]")
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog export sinks <list|add|delete> [flags]")
		return 2
	}
}

func (a *cliApp) cmdExportSinksList(args []string, g globalFlags) int {
	p := a.newParser("export sinks list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog export sinks list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	sinks, err := c.ListSIEMSinks(context.Background())
	if err != nil {
		return a.errf("export sinks list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"sinks": sinks}, "SIEM sinks"); done {
		return code
	}
	rows := make([][]string, 0, len(sinks))
	for _, sink := range sinks {
		rows = append(rows, []string{
			sink.ID,
			sink.Name,
			string(sink.Kind),
			opsYesNo(sink.Enabled),
			string(sink.MinSeverity),
			joinOrDash(sink.EventTypes),
			entConfigSummary(sink.Config),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "KIND", "ENABLED", "MIN SEV", "EVENT TYPES", "CONFIG"}, rows)
	return 0
}

func (a *cliApp) cmdExportSinksAdd(args []string, g globalFlags) int {
	p := a.newParser("export sinks add", &g)
	name := p.fs.String("name", "", "SIEM sink name")
	kind := p.fs.String("kind", "", "sink kind (splunk_hec, sentinel, google_secops, datadog, elastic, syslog_cef)")
	minSeverity := p.fs.String("min-severity", "low", "minimum severity (critical, high, medium, low, info)")
	var typeFlags, configFlags stringListFlag
	p.fs.Var(&typeFlags, "types", "comma-separated event types (repeatable)")
	p.fs.Var(&configFlags, "config", "sink config entry key=value (repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog export sinks add --name <name> --kind <kind> [--min-severity low] [--types finding,case] [--config key=value] [--json]")
	}
	nameVal := strings.TrimSpace(*name)
	if nameVal == "" {
		return a.usagef("--name is required")
	}
	kindVal, err := entParseSIEMKind(*kind)
	if err != nil {
		return a.usagef("%v", err)
	}
	sevVal := models.Severity(strings.ToLower(strings.TrimSpace(*minSeverity)))
	if models.SeverityRank(sevVal) == 0 {
		return a.usagef("invalid --min-severity %q (valid: critical, high, medium, low, info)", *minSeverity)
	}
	types, err := entParseTypes(typeFlags)
	if err != nil {
		return a.usagef("%v", err)
	}
	cfg, err := entParseConfig(configFlags)
	if err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	sink, err := c.CreateSIEMSink(context.Background(), SIEMSinkCreateRequest{
		Name:        nameVal,
		Kind:        kindVal,
		Enabled:     true,
		MinSeverity: sevVal,
		EventTypes:  types,
		Config:      cfg,
	})
	if err != nil {
		return a.errf("export sinks add: %v", err)
	}
	if code, done := writeJSONField(a, g, sink, "SIEM sink"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "SIEM sink created")
	fmt.Fprintf(a.stdout, "  ID: %s\n  Name: %s\n  Kind: %s\n  Enabled: %s\n  Min severity: %s\n  Event types: %s\n",
		sink.ID, sink.Name, sink.Kind, opsYesNo(sink.Enabled), sink.MinSeverity, joinOrDash(sink.EventTypes))
	return 0
}

func (a *cliApp) cmdExportSinksDelete(args []string, g globalFlags) int {
	p := a.newParser("export sinks delete", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog export sinks delete <sink-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.DeleteSIEMSink(context.Background(), id); err != nil {
		return a.errf("export sinks delete: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Deleted SIEM sink %s\n", id)
	return 0
}

func (a *cliApp) cmdExportDispatch(args []string, g globalFlags) int {
	p := a.newParser("export dispatch", &g)
	var typeFlags stringListFlag
	p.fs.Var(&typeFlags, "types", "comma-separated event types (finding, runtime, case, compliance)")
	sinkID := p.fs.String("sink-id", "", "dispatch only to this sink ID")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog export dispatch [--types finding,case] [--sink-id <id>] [--json]")
	}
	types, err := entParseTypes(typeFlags)
	if err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.DispatchSIEM(context.Background(), SIEMDispatchRequest{
		Types:  types,
		SinkID: strings.TrimSpace(*sinkID),
	})
	if err != nil {
		return a.errf("export dispatch: %v", err)
	}
	if resp.Partial || resp.Truncated {
		fmt.Fprintln(a.stderr, "warning: SIEM dispatch was truncated or partial; results may be incomplete")
	}
	if code, done := writeJSONField(a, g, resp, "SIEM dispatch result"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "SIEM dispatch complete: enqueued=%d events=%d\n", resp.Enqueued, resp.Events)
	return 0
}
