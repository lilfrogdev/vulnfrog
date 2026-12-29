package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"gopkg.in/yaml.v3"
)

type falcoImportOutput struct {
	*detection.ShadowReplayReport
	Rules       []detection.Rule       `json:"rules"`
	Diagnostics []detection.Diagnostic `json:"diagnostics,omitempty"`
	MacrosCount int                    `json:"macros_count"`
	ListsCount  int                    `json:"lists_count"`
	Imported    int                    `json:"imported"`
	Skipped     int                    `json:"skipped"`
}

type nativeRulesDocument struct {
	Rules []detection.Rule `yaml:"rules"`
}

func (a *cliApp) cmdRules(args []string, g globalFlags) int {
	if len(args) == 0 {
		return a.usagef("usage: vulnfrog rules <validate|import|backtest|health> [flags]")
	}
	switch args[0] {
	case "validate":
		return a.cmdRulesValidate(args[1:], g)
	case "import":
		if len(args) < 2 {
			return a.usagef("usage: vulnfrog rules import <sigma|falco> [flags]")
		}
		switch args[1] {
		case "sigma":
			return a.cmdRulesImportSigma(args[2:], g)
		case "falco":
			return a.cmdRulesImportFalco(args[2:], g)
		default:
			return a.usagef("usage: vulnfrog rules import <sigma|falco> [flags]")
		}
	case "backtest":
		return a.cmdRulesBacktest(args[1:], g)
	case "health":
		return a.cmdRulesHealth(args[1:], g)
	default:
		return a.usagef("usage: vulnfrog rules <validate|import|backtest|health> [flags]")
	}
}

func normalizeRuleFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yaml":
		return "yaml", nil
	case "sigma":
		return "sigma", nil
	case "falco":
		return "falco", nil
	default:
		return "", fmt.Errorf("unsupported rules format %q (use yaml, sigma, or falco)", raw)
	}
}

func importDetectionRules(format string, raw []byte) ([]detection.Rule, []detection.Diagnostic, int, error) {
	switch format {
	case "yaml":
		rules, err := detection.ParseRulesYAML(raw)
		return rules, nil, 0, err
	case "sigma":
		res, err := detection.ImportSigmaYAML(raw)
		if err != nil {
			return nil, nil, 0, err
		}
		return res.Rules, res.Diagnostics, res.Skipped, nil
	case "falco":
		res, err := detection.ImportFalcoYAML(raw)
		if err != nil {
			return nil, nil, 0, err
		}
		return res.Rules, res.Diagnostics, res.Skipped, nil
	default:
		return nil, nil, 0, fmt.Errorf("unsupported rules format %q", format)
	}
}

func hasErrorDiagnostic(diags []detection.Diagnostic) bool {
	for _, d := range diags {
		if d.Severity == "error" {
			return true
		}
	}
	return false
}

func validateRuleContent(format string, raw []byte) ValidateRulesResponse {
	out := ValidateRulesResponse{
		Format:      format,
		Rules:       []detection.Rule{},
		Diagnostics: []detection.Diagnostic{},
		Errors:      []string{},
	}
	rules, diags, skipped, err := importDetectionRules(format, raw)
	if err != nil {
		out.Errors = []string{err.Error()}
		return out
	}
	if format == "yaml" {
		out.Rules = rules
		out.RuleCount = len(rules)
		engine, cerr := detection.CompileRules(rules)
		if cerr != nil {
			out.Errors = []string{cerr.Error()}
			return out
		}
		out.Rules = engine.Rules()
		out.RuleCount = len(out.Rules)
		out.Valid = true
		return out
	}
	if rules != nil {
		out.Rules = rules
	}
	if diags != nil {
		out.Diagnostics = diags
	}
	out.RuleCount = len(out.Rules)
	out.Valid = len(out.Rules) > 0 && skipped == 0 && !hasErrorDiagnostic(out.Diagnostics)
	return out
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

func (a *cliApp) printRuleDiagnostics(diags []detection.Diagnostic) {
	for _, d := range diags {
		fmt.Fprintf(a.stdout, "diagnostic: severity=%s code=%s rule_id=%s rule_name=%s detail=%s\n",
			sanitizeTerminal(d.Severity), sanitizeTerminal(d.Code), sanitizeTerminal(d.RuleID),
			sanitizeTerminal(d.RuleName), sanitizeTerminal(d.Detail))
	}
}

func (a *cliApp) cmdRulesValidate(args []string, g globalFlags) int {
	p := a.newParser("rules validate", &g)
	file := p.fs.String("file", "", "rule file to validate (max 1 MiB)")
	formatFlag := p.fs.String("format", "yaml", "rule format: yaml, sigma, or falco")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog rules validate --file path [--format yaml|sigma|falco] [--json]")
	}
	format, err := normalizeRuleFormat(*formatFlag)
	if err != nil {
		return a.usagef("%v", err)
	}
	raw, err := readBoundedRegularFile(*file, detection.MaxRuleYAMLBytes)
	var result ValidateRulesResponse
	if err != nil {
		result = ValidateRulesResponse{
			Format:      format,
			Rules:       []detection.Rule{},
			Diagnostics: []detection.Diagnostic{},
			Errors:      []string{err.Error()},
		}
	} else {
		result = validateRuleContent(format, raw)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, result); err != nil {
			return a.errf("encode rules validation: %v", err)
		}
		if result.Valid {
			return 0
		}
		return 1
	}
	fmt.Fprintf(a.stdout, "valid: %t\nformat: %s\nrules: %d\n", result.Valid, result.Format, result.RuleCount)
	for _, e := range result.Errors {
		fmt.Fprintf(a.stdout, "error: %s\n", sanitizeTerminal(e))
	}
	a.printRuleDiagnostics(result.Diagnostics)
	if result.Valid {
		return 0
	}
	return 1
}

func (a *cliApp) cmdRulesImportSigma(args []string, g globalFlags) int {
	p := a.newParser("rules import sigma", &g)
	file := p.fs.String("file", "", "Sigma YAML file (max 1 MiB)")
	outPath := p.fs.String("out", "", "write native VulnFrog rules YAML to path")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog rules import sigma --file path [--out path] [--json]")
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
	if g.JSON {
		return a.emitJSON(res, "encode sigma import")
	}
	fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\n", res.Imported, res.Skipped)
	a.printRuleDiagnostics(res.Diagnostics)
	if strings.TrimSpace(*outPath) != "" {
		fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeTerminal(*outPath))
	}
	return 0
}

func (a *cliApp) cmdRulesImportFalco(args []string, g globalFlags) int {
	p := a.newParser("rules import falco", &g)
	file := p.fs.String("file", "", "Falco YAML file (max 1 MiB)")
	shadow := p.fs.Bool("shadow", false, "run shadow replay against events JSONL")
	eventsPath := p.fs.String("events", "", "runtime events JSONL for shadow replay")
	outPath := p.fs.String("out", "", "write native VulnFrog rules YAML to path")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog rules import falco --file path [--shadow --events path] [--out path] [--json]")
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
		if g.JSON {
			return a.emitJSON(out, "encode falco shadow import")
		}
		fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\nmacros: %d\nlists: %d\n", res.Imported, res.Skipped, res.MacrosCount, res.ListsCount)
		a.printRuleDiagnostics(res.Diagnostics)
		fmt.Fprintf(a.stdout, "events_scanned: %d\nfalco_total_hits: %d\nvulnfrog_builtin_hits: %d\nnoise_delta: %d\n",
			shadowReport.EventsScanned, shadowReport.FalcoTotalHits, shadowReport.VulnfrogBuiltinHits, shadowReport.NoiseDelta)
		ag := shadowReport.AttackGraphContext
		fmt.Fprintf(a.stdout, "attack_graph_context: distinct_hosts=%d distinct_containers=%d\n", ag.DistinctHosts, ag.DistinctContainers)
		if len(ag.StageBreakdown) > 0 {
			stages := make([]string, 0, len(ag.StageBreakdown))
			for stage, count := range ag.StageBreakdown {
				stages = append(stages, fmt.Sprintf("%s=%d", stage, count))
			}
			sortStrings(stages)
			fmt.Fprintf(a.stdout, "stage_breakdown: %s\n", strings.Join(stages, " "))
		}
		if strings.TrimSpace(*outPath) != "" {
			fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeTerminal(*outPath))
		}
		return 0
	}
	if g.JSON {
		return a.emitJSON(res, "encode falco import")
	}
	fmt.Fprintf(a.stdout, "imported: %d\nskipped: %d\nmacros: %d\nlists: %d\n", res.Imported, res.Skipped, res.MacrosCount, res.ListsCount)
	a.printRuleDiagnostics(res.Diagnostics)
	if strings.TrimSpace(*outPath) != "" {
		fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeTerminal(*outPath))
	}
	return 0
}

func (a *cliApp) cmdRulesBacktest(args []string, g globalFlags) int {
	p := a.newParser("rules backtest", &g)
	file := p.fs.String("file", "", "rule file (max 1 MiB)")
	formatFlag := p.fs.String("format", "yaml", "rule format: yaml, sigma, or falco")
	eventsPath := p.fs.String("events", "", "local JSONL events file")
	since := p.fs.String("since", "24h", "server-side lookback window")
	host := p.fs.String("host", "", "filter by host ID")
	source := p.fs.String("source", "", "filter by canonical source")
	maxEvents := p.fs.Int("max-events", 0, "maximum events to evaluate")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog rules backtest --file path [--format yaml|sigma|falco] [--events jsonl | --since 24h] [--host id] [--source src] [--max-events n] [--json]")
	}
	format, err := normalizeRuleFormat(*formatFlag)
	if err != nil {
		return a.usagef("%v", err)
	}
	raw, err := readBoundedRegularFile(*file, detection.MaxRuleYAMLBytes)
	if err != nil {
		return a.errf("read rules: %v", err)
	}
	rules, diags, _, err := importDetectionRules(format, raw)
	if err != nil {
		return a.errf("load rules: %v", err)
	}
	if len(rules) == 0 {
		return a.errf("load rules: no rules imported")
	}
	engine, err := detection.CompileRules(rules)
	if err != nil {
		return a.errf("compile rules: %v", err)
	}
	var resp BacktestRulesResponse
	if strings.TrimSpace(*eventsPath) != "" {
		eventsFile, err := openRegularFile(*eventsPath)
		if err != nil {
			return a.errf("open events: %v", err)
		}
		defer eventsFile.Close()
		report, err := detection.BacktestJSONL(context.Background(), engine, eventsFile, detection.BacktestOptions{
			HostID:             strings.TrimSpace(*host),
			Source:             *source,
			AllowRuntimeEvents: true,
			MaxEvents:          *maxEvents,
		})
		if err != nil {
			return a.errf("rules backtest: %v", err)
		}
		resp.Report = report
		resp.Diagnostics = diags
	} else {
		c, _, err := a.client(g)
		if err != nil {
			return a.errf("%v", err)
		}
		resp, err = c.BacktestRules(context.Background(), BacktestRulesRequest{
			Format:    format,
			Content:   string(raw),
			Since:     strings.TrimSpace(*since),
			HostID:    strings.TrimSpace(*host),
			Source:    strings.TrimSpace(*source),
			MaxEvents: *maxEvents,
		})
		if err != nil {
			return a.errf("backtest rules: %v", err)
		}
	}
	if resp.Diagnostics == nil {
		resp.Diagnostics = []detection.Diagnostic{}
	}
	if g.JSON {
		return a.emitJSON(resp, "encode backtest report")
	}
	r := resp.Report
	fmt.Fprintf(a.stdout, "events_scanned: %d\nparse_errors: %d\nrules_evaluated: %d\ntotal_matches: %d\nduration_ms: %d\ntruncated: %t\n",
		r.EventsScanned, r.ParseErrors, r.RulesEvaluated, r.TotalMatches, r.DurationMS, r.Truncated)
	if r.TruncatedReason != "" {
		fmt.Fprintf(a.stdout, "truncated_reason: %s\n", sanitizeTerminal(r.TruncatedReason))
	}
	if len(r.PerRule) > 0 {
		rows := make([][]string, 0, len(r.PerRule))
		for _, item := range r.PerRule {
			rows = append(rows, []string{item.RuleID, item.Title, string(item.Severity), fmt.Sprintf("%d", item.HitCount), fmt.Sprintf("%d", item.DistinctHosts)})
		}
		writeTable(a.stdout, []string{"RULE ID", "TITLE", "SEVERITY", "HITS", "HOSTS"}, rows)
	}
	a.printRuleDiagnostics(resp.Diagnostics)
	return 0
}

func (a *cliApp) cmdRulesHealth(args []string, g globalFlags) int {
	p := a.newParser("rules health", &g)
	file := p.fs.String("file", "", "rule file (max 1 MiB)")
	formatFlag := p.fs.String("format", "yaml", "rule format: yaml, sigma, or falco")
	eventsPathFlag := p.fs.String("events", "", "local JSONL events file for offline mode")
	since := p.fs.String("since", "24h", "server-side lookback window")
	host := p.fs.String("host", "", "filter by host ID")
	source := p.fs.String("source", "", "filter by canonical source")
	maxEvents := p.fs.Int("max-events", 0, "maximum events to evaluate")
	allowlistFlag := p.fs.String("allowlist", "", "comma-separated runtime allowlist entries for offline mode")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog rules health --file path [--format yaml|sigma|falco] [--events jsonl [--allowlist entries] | --since 24h] [--host id] [--source src] [--max-events n] [--json]")
	}
	format, err := normalizeRuleFormat(*formatFlag)
	if err != nil {
		return a.usagef("%v", err)
	}
	eventsPath := strings.TrimSpace(*eventsPathFlag)
	allowlistRaw := strings.TrimSpace(*allowlistFlag)
	if allowlistRaw != "" && eventsPath == "" {
		return a.usagef("--allowlist requires --events")
	}
	var allowlist []string
	if allowlistRaw != "" {
		allowlist, err = ebpf.ValidateRuntimeAllowlist(splitCSVList(allowlistRaw))
		if err != nil {
			return a.usagef("invalid --allowlist: %v", err)
		}
	}
	raw, err := readBoundedRegularFile(*file, detection.MaxRuleYAMLBytes)
	if err != nil {
		return a.errf("read rules: %v", err)
	}
	rules, diags, _, err := importDetectionRules(format, raw)
	if err != nil {
		return a.errf("load rules: %v", err)
	}
	if len(rules) == 0 {
		return a.errf("load rules: no rules imported")
	}
	engine, err := detection.CompileRules(rules)
	if err != nil {
		return a.errf("compile rules: %v", err)
	}
	var resp RulesHealthResponse
	if eventsPath != "" {
		eventsFile, err := openRegularFile(eventsPath)
		if err != nil {
			return a.errf("open events: %v", err)
		}
		defer eventsFile.Close()
		report, err := detection.EvaluateHealthJSONL(context.Background(), engine, eventsFile, detection.HealthOptions{
			Backtest: detection.BacktestOptions{
				HostID:             strings.TrimSpace(*host),
				Source:             *source,
				AllowRuntimeEvents: true,
				MaxEvents:          *maxEvents,
			},
			RuntimeAllowlist: allowlist,
		})
		if err != nil {
			return a.errf("rules health: %v", err)
		}
		resp.Report = report
		resp.Diagnostics = diags
	} else {
		c, _, err := a.client(g)
		if err != nil {
			return a.errf("%v", err)
		}
		resp, err = c.RulesHealth(context.Background(), RulesHealthRequest{
			Format:    format,
			Content:   string(raw),
			Since:     strings.TrimSpace(*since),
			HostID:    strings.TrimSpace(*host),
			Source:    strings.TrimSpace(*source),
			MaxEvents: *maxEvents,
		})
		if err != nil {
			return a.errf("rules health: %v", err)
		}
	}
	if resp.Diagnostics == nil {
		resp.Diagnostics = []detection.Diagnostic{}
	}
	if g.JSON {
		return a.emitJSON(resp, "encode rules health report")
	}
	a.printRulesHealthReport(resp.Report)
	a.printRuleDiagnostics(resp.Diagnostics)
	return 0
}

func joinListOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func (a *cliApp) printRulesHealthReport(r detection.HealthReport) {
	fmt.Fprintf(a.stdout, "events_scanned: %d\n", r.EventsScanned)
	fmt.Fprintf(a.stdout, "parse_errors: %d\n", r.ParseErrors)
	fmt.Fprintf(a.stdout, "rules_evaluated: %d\n", r.RulesEvaluated)
	fmt.Fprintf(a.stdout, "total_matched_events: %d\n", r.MatchedEvents)
	fmt.Fprintf(a.stdout, "allowlist_suppressed: %d\n", r.AllowlistSuppressedCount)
	fmt.Fprintf(a.stdout, "allowlist_suppression_ratio: %.4f\n", r.AllowlistSuppressionRatio)
	fmt.Fprintf(a.stdout, "risk_acceptance_suppressed: %d\n", r.RiskAcceptanceSuppressedCount)
	fmt.Fprintf(a.stdout, "risk_acceptance_suppression_ratio: %.4f\n", r.RiskAcceptanceSuppressionRatio)
	fmt.Fprintf(a.stdout, "manual_suppressed: %d\n", r.ManualSuppressedCount)
	fmt.Fprintf(a.stdout, "manual_suppression_ratio: %.4f\n", r.ManualSuppressionRatio)
	fmt.Fprintf(a.stdout, "suppression_unknown: %d\n", r.SuppressionUnknownCount)
	fmt.Fprintf(a.stdout, "total_suppressed: %d\n", r.TotalSuppressedCount)
	fmt.Fprintf(a.stdout, "suppression_ratio: %.4f\n", r.SuppressionRatio)
	fmt.Fprintf(a.stdout, "effective_alert_count: %d\n", r.EffectiveAlertCount)
	fmt.Fprintf(a.stdout, "duration_ms: %d\n", r.DurationMS)
	fmt.Fprintf(a.stdout, "truncated: %t\n", r.Truncated)
	if r.TruncatedReason != "" {
		fmt.Fprintf(a.stdout, "truncated_reason: %s\n", sanitizeTerminal(r.TruncatedReason))
	}
	fmt.Fprintf(a.stdout, "zero_hit_stale_rules: %s\n", sanitizeTerminal(joinListOrNone(r.ZeroHitStaleRules)))
	if len(r.PerRule) > 0 {
		rows := make([][]string, 0, len(r.PerRule))
		for _, item := range r.PerRule {
			stale := "no"
			if item.Stale {
				stale = "yes"
			}
			rows = append(rows, []string{
				item.RuleID,
				item.Title,
				string(item.Severity),
				fmt.Sprintf("%d", item.MatchedEvents),
				fmt.Sprintf("%d", item.AllowlistSuppressedCount),
				fmt.Sprintf("%d", item.RiskAcceptanceSuppressedCount),
				fmt.Sprintf("%d", item.ManualSuppressedCount),
				fmt.Sprintf("%d", item.TotalSuppressedCount),
				fmt.Sprintf("%d", item.SuppressionUnknownCount),
				fmt.Sprintf("%d", item.EffectiveAlertCount),
				fmt.Sprintf("%.4f", item.AllowlistSuppressionRatio),
				fmt.Sprintf("%.4f", item.RiskAcceptanceSuppressionRatio),
				fmt.Sprintf("%.4f", item.ManualSuppressionRatio),
				fmt.Sprintf("%.4f", item.SuppressionRatio),
				stale,
			})
		}
		writeTable(a.stdout, []string{"RULE ID", "TITLE", "SEVERITY", "MATCHED", "ALLOWLIST", "RISK_ACCEPTANCE", "MANUAL", "SUPPRESSED", "UNKNOWN", "EFFECTIVE", "ALLOWLIST_RATIO", "RISK_ACCEPTANCE_RATIO", "MANUAL_RATIO", "SUPPRESSION_RATIO", "STALE"}, rows)
	}
	fmt.Fprintf(a.stdout, "observed_signal_kinds: %s\n", sanitizeTerminal(joinListOrNone(r.ObservedSignalKinds)))
	fmt.Fprintf(a.stdout, "uncovered_observed_signals: %s\n", sanitizeTerminal(joinListOrNone(r.UncoveredObservedSignals)))
	fmt.Fprintf(a.stdout, "unobserved_signal_kinds: %s\n", sanitizeTerminal(joinListOrNone(r.UnobservedSignalKinds)))
	fmt.Fprintf(a.stdout, "uncovered_signal_kinds: %s\n", sanitizeTerminal(joinListOrNone(r.UncoveredSignalKinds)))
	fmt.Fprintf(a.stdout, "unauthorized_signal_kinds: %s\n", sanitizeTerminal(joinListOrNone(r.UnauthorizedSignalKinds)))
	for _, warning := range r.Warnings {
		fmt.Fprintf(a.stdout, "warning: %s\n", sanitizeTerminal(warning))
	}
}

func openRegularFile(path string) (*os.File, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("path is required")
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", trimmed)
	}
	return os.Open(trimmed)
}

func sortStrings(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
