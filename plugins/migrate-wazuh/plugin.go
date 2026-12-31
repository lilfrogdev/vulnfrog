package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const (
	PluginName        = "migrate-wazuh"
	PluginVersion     = "v0.1.0"
	PluginAPIVersion  = "vulnfrog.plugin/v1"
	FindingSchemaV1   = "vulnfrog.finding.v1"
	ScannerName       = "wazuh-migration-readiness"
	MCPToolPlanName   = "migrate-wazuh_plan"
	CollectorSchemaV2 = 2
	ObservationSchema = 1
)

type CLICommandSpec struct {
	Name    string `json:"name"`
	Summary string `json:"summary,omitempty"`
	Usage   string `json:"usage,omitempty"`
}

type ScannerSpec struct {
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type MCPToolDecl struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ReadOnly    bool   `json:"read_only"`
	Perm        string `json:"perm,omitempty"`
}

type MCPToolDescriptor struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema"`
	ReadOnly    bool           `json:"read_only"`
}

type Descriptor struct {
	APIVersion  string              `json:"api_version"`
	Name        string              `json:"name"`
	Version     string              `json:"version"`
	Description string              `json:"description,omitempty"`
	CLICommands []CLICommandSpec    `json:"cli_commands,omitempty"`
	Scanners    []ScannerSpec       `json:"scanners,omitempty"`
	MCPTools    []MCPToolDescriptor `json:"mcp_tools,omitempty"`
}

func pluginDescriptor() Descriptor {
	return Descriptor{
		APIVersion:  PluginAPIVersion,
		Name:        PluginName,
		Version:     PluginVersion,
		Description: "Offline and API Wazuh agent migration planner plugin for VulnFrog",
		CLICommands: []CLICommandSpec{
			{
				Name:    "migrate-wazuh",
				Summary: "Plan and assess Wazuh agent migration to VulnFrog",
				Usage:   "vulnfrog plugin run migrate-wazuh -- --export-file agents.json [--json]",
			},
		},
		Scanners: []ScannerSpec{
			{
				Name:         ScannerName,
				Description:  "Assess Wazuh fleet export for Linux VulnFrog migration readiness",
				Capabilities: []string{"wazuh-export", "linux-readiness"},
			},
		},
		MCPTools: []MCPToolDescriptor{
			{
				Name:        MCPToolPlanName,
				Description: "Build a deterministic Wazuh-to-VulnFrog migration readiness plan from an offline Wazuh agents export JSON",
				InputSchema: migrateWazuhPlanSchema(),
				ReadOnly:    true,
			},
		},
	}
}

func migrateWazuhPlanSchema() map[string]any {
	agentProperties := map[string]any{
		"id":         map[string]any{"type": "string", "maxLength": 64},
		"name":       map[string]any{"type": "string", "maxLength": 512},
		"ip":         map[string]any{"type": "string", "maxLength": 512},
		"registerIP": map[string]any{"type": "string", "maxLength": 512},
		"status":     map[string]any{"type": "string", "maxLength": 64},
		"version":    map[string]any{"type": "string", "maxLength": 64},
		"group":      map[string]any{"type": "array", "maxItems": 128, "items": map[string]any{"type": "string", "maxLength": 256}},
		"groups":     map[string]any{"type": "array", "maxItems": 128, "items": map[string]any{"type": "string", "maxLength": 256}},
		"node_name":  map[string]any{"type": "string", "maxLength": 256},
		"os": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":     map[string]any{"type": "string", "maxLength": 256},
				"platform": map[string]any{"type": "string", "maxLength": 256},
				"version":  map[string]any{"type": "string", "maxLength": 256},
				"arch":     map[string]any{"type": "string", "maxLength": 64},
				"uname":    map[string]any{"type": "string", "maxLength": 512},
			},
			"additionalProperties": true,
		},
	}
	return map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"export_file": map[string]any{"type": "string", "minLength": 1, "maxLength": 4096},
			"agents": map[string]any{
				"type":     "array",
				"maxItems": DefaultMaxAgents,
				"items": map[string]any{
					"type":                 "object",
					"properties":           agentProperties,
					"additionalProperties": true,
				},
			},
		},
		"oneOf": []any{
			map[string]any{
				"required": []string{"export_file"},
				"not":      map[string]any{"required": []string{"agents"}},
			},
			map[string]any{
				"required": []string{"agents"},
				"not":      map[string]any{"required": []string{"export_file"}},
			},
		},
	}
}

type Observation struct {
	SchemaVersion int       `json:"schema_version"`
	State         string    `json:"state,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
	Basis         string    `json:"basis"`
	Authoritative bool      `json:"authoritative"`
}

type CollectorReport struct {
	Status          string       `json:"status"`
	Error           string       `json:"error,omitempty"`
	StartedAt       time.Time    `json:"started_at,omitempty"`
	CollectedAt     time.Time    `json:"collected_at,omitempty"`
	Authoritative   bool         `json:"authoritative"`
	CoverageVersion int          `json:"coverage_version,omitempty"`
	Truncated       bool         `json:"truncated,omitempty"`
	SchemaVersion   int          `json:"schema_version"`
	Observation     *Observation `json:"observation,omitempty"`
	Capabilities    []string     `json:"capabilities,omitempty"`
}

type Finding struct {
	SchemaVersion string         `json:"schema_version"`
	Schema        string         `json:"schema,omitempty"`
	ID            string         `json:"id"`
	RuleID        string         `json:"rule_id"`
	TargetID      string         `json:"target_id,omitempty"`
	Category      string         `json:"category,omitempty"`
	Severity      string         `json:"severity"`
	Title         string         `json:"title"`
	Description   string         `json:"description,omitempty"`
	Remediation   string         `json:"remediation,omitempty"`
	Evidence      map[string]any `json:"evidence,omitempty"`
	Fingerprint   string         `json:"fingerprint,omitempty"`
}

type ScanResult struct {
	SchemaVersion    string           `json:"schema_version"`
	Scanner          string           `json:"scanner"`
	TargetID         string           `json:"target_id,omitempty"`
	Findings         []Finding        `json:"findings"`
	CollectorReport  CollectorReport  `json:"collector_report"`
	Report           CollectorReport  `json:"report"`
	Summary          CoverageSummary  `json:"summary"`
	Coverage         CoverageSummary  `json:"coverage"`
	SupportedHosts   []ClassifiedHost `json:"supported_hosts"`
	UnsupportedHosts []ClassifiedHost `json:"unsupported_hosts"`
	Parity           []ParityItem     `json:"parity"`
	ParitySummary    ParitySummary    `json:"parity_summary"`
	Warnings         []string         `json:"warnings,omitempty"`
	Error            string           `json:"error,omitempty"`
}

type ParitySummary struct {
	Total    int `json:"total"`
	Full     int `json:"full"`
	Stronger int `json:"stronger"`
	Partial  int `json:"partial"`
	Gap      int `json:"gap"`
}

type PlanResult struct {
	GeneratedAt      time.Time        `json:"generated_at"`
	Truncated        bool             `json:"truncated,omitempty"`
	Coverage         CoverageSummary  `json:"coverage"`
	SupportedHosts   []ClassifiedHost `json:"supported_hosts"`
	UnsupportedHosts []ClassifiedHost `json:"unsupported_hosts"`
	Parity           []ParityItem     `json:"parity"`
	ParitySummary    ParitySummary    `json:"parity_summary"`
	Warnings         []string         `json:"warnings,omitempty"`
}

func summarizeParity(items []ParityItem) ParitySummary {
	var s ParitySummary
	s.Total = len(items)
	for _, item := range items {
		switch item.Status {
		case "full":
			s.Full++
		case "stronger":
			s.Stronger++
		case "partial":
			s.Partial++
		case "gap":
			s.Gap++
		}
	}
	return s
}

func buildFindings(targetID string, plan MigrationPlan, observedAt time.Time) []Finding {
	findings := make([]Finding, 0)
	addUnsupported := func(host ClassifiedHost) {
		if host.SafeTarget {
			return
		}
		target := classifyTarget(host.IP, host.Hostname)
		_, _, reason := validateSSHTarget(target)
		if reason == "" {
			reason = host.Reason
		}
		findings = append(findings, makeFinding(
			targetID, host, observedAt,
			"WAZUH-MIGRATE-002",
			"Unsafe target address or hostname",
			fmt.Sprintf("Wazuh agent %s target %q is not safe for SSH rollout: %s", safeID(host.AgentID), sanitizeText(target, 256), sanitizeText(reason, 256)),
			"high",
			"exposure",
			"Replace the agent address with a valid IPv4 address or DNS hostname and remove shell metacharacters before onboarding.",
			reason,
		))
	}
	for _, host := range plan.SupportedHosts {
		addUnsupported(host)
		if host.Readiness != "ready" {
			findings = append(findings, makeFinding(
				targetID, host, observedAt,
				"WAZUH-MIGRATE-003",
				"Linux host requires migration preflight",
				fmt.Sprintf("Linux agent %s (%s) requires preflight confirmation: %s", safeID(host.AgentID), sanitizeText(host.Hostname, 256), sanitizeText(host.Reason, 256)),
				"medium",
				"compliance",
				"Confirm a supported amd64/arm64 architecture, systemd, sudo over SSH, and a safe target address before enrollment.",
				host.Reason,
			))
		}
	}
	for _, host := range plan.UnsupportedHosts {
		addUnsupported(host)
		title := "Unsupported non-Linux Wazuh agent"
		desc := fmt.Sprintf("Wazuh agent %s (%s) runs an unsupported operating system (%s/%s); the VulnFrog endpoint agent supports Linux only.", safeID(host.AgentID), sanitizeText(host.Hostname, 256), sanitizeText(host.OSName, 128), sanitizeText(host.OSPlatform, 128))
		findings = append(findings, makeFinding(
			targetID, host, observedAt,
			"WAZUH-MIGRATE-001",
			title,
			desc,
			"medium",
			"compliance",
			"Keep Wazuh or a native endpoint agent on this endpoint; only migrate supported Linux hosts to VulnFrog.",
			host.Reason,
		))
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].ID < findings[j].ID
	})
	return findings
}

func safeID(raw string) string {
	s := sanitizeText(raw, 64)
	if s == "" {
		return "-"
	}
	return s
}

func makeFinding(targetID string, host ClassifiedHost, observedAt time.Time, ruleID, title, description, severity, category, remediation, reason string) Finding {
	hostKey := strings.TrimSpace(host.AgentID)
	if hostKey == "" {
		hostKey = sanitizeText(host.Hostname, 64)
	}
	evidence := map[string]any{
		"agent_id":     sanitizeText(host.AgentID, 128),
		"hostname":     sanitizeText(host.Hostname, 512),
		"ip":           sanitizeText(host.IP, 512),
		"os_name":      sanitizeText(host.OSName, 256),
		"os_platform":  sanitizeText(host.OSPlatform, 256),
		"os_version":   sanitizeText(host.OSVersion, 256),
		"arch":         sanitizeText(host.Arch, 64),
		"status":       sanitizeText(host.Status, 64),
		"readiness":    host.Readiness,
		"supported":    host.Supported,
		"safe_target":  host.SafeTarget,
		"reason":       sanitizeText(reason, 512),
		"target_id":    sanitizeText(targetID, 256),
		"wazuh_groups": sanitizeStrings(host.WazuhGroups),
		"observed_at":  observedAt.UTC().Format(time.RFC3339Nano),
	}
	findingID := ruleID + ":" + hostKey
	return Finding{
		SchemaVersion: FindingSchemaV1,
		Schema:        FindingSchemaV1,
		ID:            findingID,
		RuleID:        ruleID,
		TargetID:      sanitizeText(targetID, 256),
		Category:      category,
		Severity:      severity,
		Title:         title,
		Description:   description,
		Remediation:   remediation,
		Evidence:      evidence,
		Fingerprint:   fingerprintFinding(findingID, targetID, host.AgentID, host.Hostname, host.IP),
	}
}

func sanitizeStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, sanitizeText(item, 256))
	}
	return out
}

type scanTarget struct {
	TargetID string                     `json:"target_id"`
	Options  map[string]json.RawMessage `json:"options"`
}

type scanRunParams struct {
	Scanner        string                     `json:"scanner"`
	HostRoot       string                     `json:"host_root,omitempty"`
	TargetID       string                     `json:"target_id,omitempty"`
	Options        map[string]json.RawMessage `json:"options,omitempty"`
	Target         *scanTarget                `json:"target,omitempty"`
	DeadlineUnixMS int64                      `json:"deadline_unix_ms,omitempty"`
	AirgapMode     bool                       `json:"airgap_mode,omitempty"`
}

func (p scanRunParams) resolvedTarget() (string, map[string]json.RawMessage) {
	targetID := p.TargetID
	options := p.Options
	if p.Target != nil {
		if p.Target.TargetID != "" {
			targetID = p.Target.TargetID
		}
		if p.Target.Options != nil {
			options = p.Target.Options
		}
	}
	return targetID, options
}

func unavailableScanResult(scanner, targetID string, start time.Time, errMsg string) ScanResult {
	now := time.Now().UTC()
	report := CollectorReport{
		Status:        "unavailable",
		Error:         sanitizeText(errMsg, 512),
		StartedAt:     start.UTC(),
		CollectedAt:   now,
		Authoritative: false,
		SchemaVersion: CollectorSchemaV2,
		Observation: &Observation{
			SchemaVersion: ObservationSchema,
			State:         "unknown",
			Reason:        "partial",
			ObservedAt:    now,
			Basis:         "snapshot",
			Authoritative: false,
		},
		Capabilities: []string{"wazuh-export", "linux-readiness"},
	}
	return ScanResult{
		SchemaVersion:    FindingSchemaV1,
		Scanner:          scanner,
		TargetID:         sanitizeText(targetID, 256),
		Findings:         []Finding{},
		CollectorReport:  report,
		Report:           report,
		Summary:          CoverageSummary{},
		Coverage:         CoverageSummary{},
		SupportedHosts:   []ClassifiedHost{},
		UnsupportedHosts: []ClassifiedHost{},
		Parity:           []ParityItem{},
		ParitySummary:    ParitySummary{},
		Error:            sanitizeText(errMsg, 512),
	}
}

func runScan(params scanRunParams) (ScanResult, error) {
	start := time.Now().UTC()
	if strings.TrimSpace(params.Scanner) != ScannerName {
		return ScanResult{}, fmt.Errorf("unknown scanner %q", params.Scanner)
	}
	targetID, options := params.resolvedTarget()
	if params.DeadlineUnixMS > 0 && time.Now().UnixMilli() > params.DeadlineUnixMS {
		return unavailableScanResult(params.Scanner, targetID, start, "scan deadline exceeded"), nil
	}
	optFile, fileSet, err := stringOption(options, "export_file")
	if err != nil {
		return unavailableScanResult(params.Scanner, targetID, start, err.Error()), nil
	}
	optJSON, jsonSet, err := stringOption(options, "export_json")
	if err != nil {
		return unavailableScanResult(params.Scanner, targetID, start, err.Error()), nil
	}
	if fileSet && jsonSet {
		return unavailableScanResult(params.Scanner, targetID, start, "export_file and export_json are mutually exclusive"), nil
	}
	if !fileSet && !jsonSet {
		return unavailableScanResult(params.Scanner, targetID, start, "export_file or export_json option is required"), nil
	}
	var parsed ListAgentsResult
	if fileSet {
		raw, err := readExportFile(strings.TrimSpace(optFile))
		if err != nil {
			return unavailableScanResult(params.Scanner, targetID, start, "read export file: "+err.Error()), nil
		}
		parsed, err = ParseAgentsExportWithMeta(bytes.NewReader(raw))
		if err != nil {
			return unavailableScanResult(params.Scanner, targetID, start, "parse export: "+err.Error()), nil
		}
	} else {
		parsed, err = parseExportJSON(optJSON)
		if err != nil {
			return unavailableScanResult(params.Scanner, targetID, start, "parse export: "+err.Error()), nil
		}
	}
	if params.DeadlineUnixMS > 0 && time.Now().UnixMilli() > params.DeadlineUnixMS {
		return unavailableScanResult(params.Scanner, targetID, start, "scan deadline exceeded"), nil
	}
	opts := DefaultPlanOptions()
	opts.Truncated = parsed.Truncated
	opts.InputWarnings = parsed.Warnings
	plan, err := BuildPlan(parsed.Agents, opts)
	if err != nil {
		return unavailableScanResult(params.Scanner, targetID, start, "build plan: "+err.Error()), nil
	}
	end := time.Now().UTC()
	findings := buildFindings(targetID, plan, end)
	status := "complete"
	authoritative := true
	if plan.Truncated {
		status = "partial"
		authoritative = false
	}
	report := CollectorReport{
		Status:          status,
		StartedAt:       start,
		CollectedAt:     end,
		Authoritative:   authoritative,
		CoverageVersion: 1,
		Truncated:       plan.Truncated,
		SchemaVersion:   CollectorSchemaV2,
		Observation: &Observation{
			SchemaVersion: ObservationSchema,
			State:         "present",
			ObservedAt:    end,
			Basis:         "snapshot",
			Authoritative: authoritative,
		},
		Capabilities: []string{"wazuh-export", "linux-readiness"},
	}
	if findings == nil {
		findings = []Finding{}
	}
	supported := plan.SupportedHosts
	if supported == nil {
		supported = []ClassifiedHost{}
	}
	unsupported := plan.UnsupportedHosts
	if unsupported == nil {
		unsupported = []ClassifiedHost{}
	}
	parity := plan.Parity
	if parity == nil {
		parity = []ParityItem{}
	}
	return ScanResult{
		SchemaVersion:    FindingSchemaV1,
		Scanner:          ScannerName,
		TargetID:         sanitizeText(targetID, 256),
		Findings:         findings,
		CollectorReport:  report,
		Report:           report,
		Summary:          plan.Coverage,
		Coverage:         plan.Coverage,
		SupportedHosts:   supported,
		UnsupportedHosts: unsupported,
		Parity:           parity,
		ParitySummary:    summarizeParity(parity),
		Warnings:         plan.Warnings,
	}, nil
}

func stringOption(opts map[string]json.RawMessage, key string) (string, bool, error) {
	raw, ok := opts[key]
	if !ok {
		return "", false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false, nil
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", true, fmt.Errorf("option %s must be a string", key)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false, nil
	}
	return value, true, nil
}

type planArgs struct {
	ExportFile *string         `json:"export_file"`
	Agents     json.RawMessage `json:"agents"`
}

func decodePlanArgs(data json.RawMessage) (planArgs, error) {
	var args planArgs
	if len(bytes.TrimSpace(data)) == 0 || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return args, errors.New("arguments are required")
	}
	if int64(len(data)) > maxExportBytes+1024 {
		return args, fmt.Errorf("arguments exceed %d byte limit", maxExportBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return args, fmt.Errorf("invalid arguments: %w", err)
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return args, errors.New("invalid arguments: trailing data")
	}
	hasFile := args.ExportFile != nil
	hasAgents := len(bytes.TrimSpace(args.Agents)) > 0 && !bytes.Equal(bytes.TrimSpace(args.Agents), []byte("null"))
	if hasFile == hasAgents {
		return args, errors.New("exactly one of export_file or agents is required")
	}
	if hasFile && strings.TrimSpace(*args.ExportFile) == "" {
		return args, errors.New("export_file must not be empty")
	}
	return args, nil
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func parseAgentsArray(raw json.RawMessage) (ListAgentsResult, error) {
	if len(raw) > int(maxExportBytes) {
		return ListAgentsResult{}, fmt.Errorf("agents input exceeds %d byte limit", maxExportBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return ListAgentsResult{}, errors.New("agents must be a JSON array")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return ListAgentsResult{}, errors.New("agents is not valid JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return ListAgentsResult{}, errors.New("agents must be a JSON array")
	}
	agents, truncated, err := decodeAgentArray(dec, DefaultMaxAgents)
	if err != nil {
		return ListAgentsResult{}, errors.New("agents is not valid JSON")
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return ListAgentsResult{}, errors.New("agents is not valid JSON")
	}
	if agents == nil {
		agents = []Agent{}
	}
	var result ListAgentsResult
	result.Agents = agents
	result.Truncated = truncated
	if truncated {
		result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh agents truncated at max agents limit %d", DefaultMaxAgents))
	}
	return result, nil
}

func runMCPPlan(data json.RawMessage) (PlanResult, error) {
	args, err := decodePlanArgs(data)
	if err != nil {
		return PlanResult{}, err
	}
	var parsed ListAgentsResult
	if args.ExportFile != nil {
		raw, err := readExportFile(strings.TrimSpace(*args.ExportFile))
		if err != nil {
			return PlanResult{}, fmt.Errorf("read export file: %w", err)
		}
		parsed, err = ParseAgentsExportWithMeta(bytes.NewReader(raw))
		if err != nil {
			return PlanResult{}, err
		}
	} else {
		parsed, err = parseAgentsArray(args.Agents)
		if err != nil {
			return PlanResult{}, err
		}
	}
	opts := DefaultPlanOptions()
	opts.Truncated = parsed.Truncated
	opts.InputWarnings = parsed.Warnings
	plan, err := BuildPlan(parsed.Agents, opts)
	if err != nil {
		return PlanResult{}, err
	}
	supported := plan.SupportedHosts
	if supported == nil {
		supported = []ClassifiedHost{}
	}
	unsupported := plan.UnsupportedHosts
	if unsupported == nil {
		unsupported = []ClassifiedHost{}
	}
	parity := plan.Parity
	if parity == nil {
		parity = []ParityItem{}
	}
	return PlanResult{
		GeneratedAt:      plan.GeneratedAt,
		Truncated:        plan.Truncated,
		Coverage:         plan.Coverage,
		SupportedHosts:   supported,
		UnsupportedHosts: unsupported,
		Parity:           parity,
		ParitySummary:    summarizeParity(parity),
		Warnings:         plan.Warnings,
	}, nil
}

func fingerprintFinding(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
