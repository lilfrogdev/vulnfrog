package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"gopkg.in/yaml.v3"
)

type nativeRulesDocument struct {
	Rules []detection.Rule `yaml:"rules"`
}

type falcoImportOutput struct {
	*detection.ShadowReplayReport
	Rules       []detection.Rule       `json:"rules"`
	Diagnostics []detection.Diagnostic `json:"diagnostics,omitempty"`
	MacrosCount int                    `json:"macros_count"`
	ListsCount  int                    `json:"lists_count"`
	Imported    int                    `json:"imported"`
	Skipped     int                    `json:"skipped"`
}

func (a *migratorApp) cmdSigma(args []string) int {
	fs := flag.NewFlagSet("vulnfrog-migrate sigma", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	file := fs.String("file", "", "Sigma YAML file (max 1 MiB)")
	outPath := fs.String("out", "", "write native VulnFrog rules YAML to path")
	jsonFlag := fs.Bool("json", false, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog-migrate sigma --file path [--out path] [--json]")
	}
	raw, err := readBoundedRegularFile(*file, detection.MaxRuleYAMLBytes)
	if err != nil {
		return a.errf("read sigma rules: %v", err)
	}
	res, err := detection.ImportSigmaYAML(raw)
	if err != nil {
		return a.errf("import sigma rules: %v", err)
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeNativeRulesYAML(*outPath, res.Rules); err != nil {
			return a.errf("write %s: %v", *outPath, err)
		}
	}
	if *jsonFlag {
		return a.emitJSON(res, "encode sigma import")
	}
	fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\n", res.Imported, res.Skipped)
	a.printRuleDiagnostics(res.Diagnostics)
	if strings.TrimSpace(*outPath) != "" {
		fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeLine(*outPath))
	}
	return 0
}

func (a *migratorApp) cmdFalco(args []string) int {
	fs := flag.NewFlagSet("vulnfrog-migrate falco", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	file := fs.String("file", "", "Falco YAML file (max 1 MiB)")
	shadow := fs.Bool("shadow", false, "run shadow replay against events JSONL")
	eventsPath := fs.String("events", "", "runtime events JSONL for shadow replay")
	outPath := fs.String("out", "", "write native VulnFrog rules YAML to path")
	jsonFlag := fs.Bool("json", false, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog-migrate falco --file path [--shadow --events path] [--out path] [--json]")
	}
	if *shadow && strings.TrimSpace(*eventsPath) == "" {
		return a.usagef("--shadow requires --events <jsonl>")
	}
	raw, err := readBoundedRegularFile(*file, detection.MaxRuleYAMLBytes)
	if err != nil {
		return a.errf("read falco rules: %v", err)
	}
	res, err := detection.ImportFalcoYAML(raw)
	if err != nil {
		return a.errf("import falco rules: %v", err)
	}
	var shadowReport *detection.ShadowReplayReport
	if *shadow {
		eventsFile, err := openRegularFile(*eventsPath)
		if err != nil {
			return a.errf("open events: %v", err)
		}
		defer eventsFile.Close()
		report, err := detection.ShadowReplayJSONL(context.Background(), res.Rules, eventsFile, detection.ShadowReplayOptions{
			StageResolver: ebpf.StageForRule,
		})
		if err != nil {
			return a.errf("falco shadow replay: %v", err)
		}
		shadowReport = &report
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := writeNativeRulesYAML(*outPath, res.Rules); err != nil {
			return a.errf("write %s: %v", *outPath, err)
		}
	}
	if shadowReport != nil {
		out := falcoImportOutput{
			ShadowReplayReport: shadowReport,
			Rules:              res.Rules,
			Diagnostics:        res.Diagnostics,
			MacrosCount:        res.MacrosCount,
			ListsCount:         res.ListsCount,
			Imported:           res.Imported,
			Skipped:            res.Skipped,
		}
		if *jsonFlag {
			return a.emitJSON(out, "encode falco shadow import")
		}
		fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\nmacros: %d\nlists: %d\n", res.Imported, res.Skipped, res.MacrosCount, res.ListsCount)
		a.printRuleDiagnostics(res.Diagnostics)
		fmt.Fprintf(a.stdout, "events_scanned: %d\nfalco_total_hits: %d\nvulnfrog_builtin_hits: %d\nnoise_delta: %d\n",
			shadowReport.EventsScanned, shadowReport.FalcoTotalHits, shadowReport.VulnfrogBuiltinHits, shadowReport.NoiseDelta)
		ag := shadowReport.AttackGraphContext
		fmt.Fprintf(a.stdout, "attack_graph_context: distinct_hosts=%d distinct_containers=%d\n", ag.DistinctHosts, ag.DistinctContainers)
		if strings.TrimSpace(*outPath) != "" {
			fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeLine(*outPath))
		}
		return 0
	}
	if *jsonFlag {
		return a.emitJSON(res, "encode falco import")
	}
	fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\nmacros: %d\nlists: %d\n", res.Imported, res.Skipped, res.MacrosCount, res.ListsCount)
	a.printRuleDiagnostics(res.Diagnostics)
	if strings.TrimSpace(*outPath) != "" {
		fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeLine(*outPath))
	}
	return 0
}

func writeNativeRulesYAML(path string, rules []detection.Rule) error {
	if rules == nil {
		rules = []detection.Rule{}
	}
	data, err := yaml.Marshal(nativeRulesDocument{Rules: rules})
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func (a *migratorApp) printRuleDiagnostics(diags []detection.Diagnostic) {
	for _, d := range diags {
		fmt.Fprintf(a.stdout, "diagnostic: severity=%s code=%s rule_id=%s rule_name=%s detail=%s\n",
			sanitizeLine(d.Severity), sanitizeLine(d.Code), sanitizeLine(d.RuleID),
			sanitizeLine(d.RuleName), sanitizeLine(d.Detail))
	}
}
