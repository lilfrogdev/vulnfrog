package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode"
)

type cliOutput struct {
	MigrationPlan
	OutDir    string   `json:"out_dir,omitempty"`
	Artifacts []string `json:"artifacts,omitempty"`
}

const cliUsage = "usage: migrate-wazuh --export-file agents.json [--out-dir dir] [--ssh-user root] [--ssh-port 22] [--server-url url] [--json]"

func runPluginCLI(args []string, out, errOut io.Writer) int {
	if len(args) > 0 && args[0] == "migrate-wazuh" {
		args = args[1:]
	}
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Fprintf(out, "migrate-wazuh %s\n", PluginVersion)
			return 0
		case "help", "--help", "-h":
			fmt.Fprintln(out, cliUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("migrate-wazuh", flag.ContinueOnError)
	fs.SetOutput(errOut)
	exportFile := fs.String("export-file", "", "offline Wazuh agents JSON export file")
	outDir := fs.String("out-dir", "", "directory for migration artifacts")
	sshUser := fs.String("ssh-user", "root", "SSH user for rollout commands")
	sshPort := fs.Int("ssh-port", 22, "SSH port for rollout commands")
	serverURL := fs.String("server-url", "", "VulnFrog server URL embedded in rollout artifacts")
	jsonFlag := fs.Bool("json", false, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, cliUsage)
		return 2
	}
	if strings.TrimSpace(*exportFile) == "" {
		fmt.Fprintln(errOut, cliUsage)
		return 2
	}
	raw, err := readExportFile(strings.TrimSpace(*exportFile))
	if err != nil {
		fmt.Fprintf(errOut, "read export file: %v\n", err)
		return 1
	}
	parsed, err := ParseAgentsExportWithMeta(bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintf(errOut, "parse export file: %v\n", err)
		return 1
	}
	opts := DefaultPlanOptions()
	opts.SSHUser = strings.TrimSpace(*sshUser)
	opts.SSHPort = *sshPort
	opts.VulnfrogServerURL = strings.TrimSpace(*serverURL)
	opts.Truncated = parsed.Truncated
	opts.InputWarnings = parsed.Warnings
	plan, err := BuildPlan(parsed.Agents, opts)
	if err != nil {
		fmt.Fprintf(errOut, "build migration plan: %v\n", err)
		return 1
	}
	artifacts, err := RenderArtifacts(plan, opts)
	if err != nil {
		fmt.Fprintf(errOut, "render migration artifacts: %v\n", err)
		return 1
	}
	var artifactPaths []string
	cleanOutDir := strings.TrimSpace(*outDir)
	if cleanOutDir != "" {
		if err := WriteArtifacts(cleanOutDir, artifacts); err != nil {
			fmt.Fprintf(errOut, "write migration artifacts: %v\n", err)
			return 1
		}
		cleanOutDir = filepath.Clean(cleanOutDir)
		artifactPaths = []string{
			filepath.Join(cleanOutDir, "parity-report.json"),
			filepath.Join(cleanOutDir, "parity-report.md"),
			filepath.Join(cleanOutDir, "inventory.ini"),
			filepath.Join(cleanOutDir, "rollout-parallel.sh"),
		}
	}
	if *jsonFlag {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cliOutput{MigrationPlan: plan, OutDir: cleanOutDir, Artifacts: artifactPaths}); err != nil {
			fmt.Fprintf(errOut, "encode migration plan: %v\n", err)
			return 1
		}
		return 0
	}
	writeHumanReport(out, plan, artifactPaths)
	return 0
}

func writeHumanReport(out io.Writer, plan MigrationPlan, artifactPaths []string) {
	cov := plan.Coverage
	fmt.Fprintln(out, "Wazuh migration plan")
	fmt.Fprintln(out, "Coverage:")
	fmt.Fprintf(out, "  total_agents: %d\n", cov.TotalAgents)
	fmt.Fprintf(out, "  supported_linux: %d\n", cov.SupportedLinux)
	fmt.Fprintf(out, "  linux_ready: %d\n", cov.LinuxReady)
	fmt.Fprintf(out, "  linux_preflight_required: %d\n", cov.LinuxPreflightRequired)
	fmt.Fprintf(out, "  unsupported_windows: %d\n", cov.UnsupportedWindows)
	fmt.Fprintf(out, "  unsupported_macos: %d\n", cov.UnsupportedMacOS)
	fmt.Fprintf(out, "  unsupported_other: %d\n", cov.UnsupportedOther)
	fmt.Fprintf(out, "  skipped_manager: %d\n", cov.SkippedManager)
	fmt.Fprintf(out, "  unsafe_targets: %d\n", cov.UnsafeTargets)
	fmt.Fprintf(out, "  linux_coverage_pct: %.1f\n", cov.LinuxCoveragePct)
	fmt.Fprintln(out, "Feature parity:")
	for _, item := range plan.Parity {
		fmt.Fprintf(out, "  %s: %s (%s)\n", truncateCell(item.Capability, 64), truncateCell(item.Status, 32), truncateCell(item.Notes, 80))
	}
	if len(plan.SupportedHosts) > 0 {
		fmt.Fprintln(out, "Supported Linux hosts:")
		for _, h := range plan.SupportedHosts {
			fmt.Fprintf(out, "  %s %s %s %s %s safe=%t %s\n",
				truncateCell(h.AgentID, 64), truncateCell(h.Hostname, 64), truncateCell(h.IP, 64),
				truncateCell(h.Arch, 32), truncateCell(h.Readiness, 64), h.SafeTarget, truncateCell(h.Reason, 80))
		}
	}
	if len(plan.Warnings) > 0 {
		fmt.Fprintln(out, "Warnings:")
		for _, w := range plan.Warnings {
			fmt.Fprintf(out, "  - %s\n", sanitizeText(w, 512))
		}
	}
	if len(artifactPaths) > 0 {
		fmt.Fprintln(out, "Artifacts:")
		for _, path := range artifactPaths {
			fmt.Fprintf(out, "  %s\n", sanitizeText(path, 512))
		}
	}
}

func truncateCell(raw string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, raw)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	return string(runes[:maxRunes]) + "..."
}
