package main

import (
	"context"
	"fmt"
	"strings"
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

func (a *cliApp) cmdExport(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "ocsf":
			return a.cmdExportOCSF(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, exportUsage)
			return 0
		}
	}
	fmt.Fprintln(a.stderr, exportUsage)
	return 2
}

const exportUsage = "usage: vulnfrog export ocsf [flags]"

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
