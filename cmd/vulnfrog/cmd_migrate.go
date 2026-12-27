package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/migrate/wazuh"
)

type migrateWazuhOutput struct {
	wazuh.MigrationPlan
	OutDir    string   `json:"out_dir,omitempty"`
	Artifacts []string `json:"artifacts,omitempty"`
}

func (a *cliApp) cmdMigrate(args []string, g globalFlags) int {
	if len(args) == 0 || args[0] != "wazuh" {
		return a.usagef("usage: vulnfrog migrate wazuh [flags]")
	}
	return a.cmdMigrateWazuh(args[1:], g)
}

func (a *cliApp) cmdMigrateWazuh(args []string, g globalFlags) int {
	fs := flag.NewFlagSet("vulnfrog migrate wazuh", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	wazuhURL := fs.String("url", "", "Wazuh Manager API URL")
	user := fs.String("user", "", "Wazuh API username")
	passwordEnv := fs.String("password-env", "WAZUH_API_PASSWORD", "environment variable containing the Wazuh password")
	passwordFile := fs.String("password-file", "", "file containing the Wazuh password")
	caFile := fs.String("ca-file", "", "PEM CA certificate file for the Wazuh API")
	exportFile := fs.String("export-file", "", "offline Wazuh agents JSON export file")
	outDir := fs.String("out-dir", "", "directory for migration artifacts")
	sshUser := fs.String("ssh-user", "root", "SSH user for rollout commands")
	sshPort := fs.Int("ssh-port", 22, "SSH port for rollout commands")
	serverURL := fs.String("server-url", "", "VulnFrog server URL embedded in rollout artifacts")
	jsonFlag := fs.Bool("json", g.JSON, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.usagef("usage: vulnfrog migrate wazuh (--url <wazuh-api> --user <user> [--password-env VAR | --password-file path] [--ca-file pem] | --export-file agents.json) [--out-dir dir] [--ssh-user root] [--ssh-port 22] [--server-url url] [--json]")
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	online := strings.TrimSpace(*wazuhURL) != "" || strings.TrimSpace(*user) != "" || strings.TrimSpace(*passwordFile) != "" || strings.TrimSpace(*caFile) != "" ||
		visited["url"] || visited["user"] || visited["password-file"] || visited["ca-file"] || visited["password-env"]
	offline := strings.TrimSpace(*exportFile) != ""
	if offline && online {
		return a.usagef("cannot combine --export-file with Wazuh API flags")
	}
	if !offline && (strings.TrimSpace(*wazuhURL) == "" || strings.TrimSpace(*user) == "") {
		return a.usagef("online mode requires --url and --user, or use --export-file for offline mode")
	}
	if strings.TrimSpace(*passwordFile) != "" && visited["password-env"] {
		return a.usagef("--password-env and --password-file are mutually exclusive")
	}

	var agents []wazuh.Agent
	var inputWarnings []string
	var truncated bool
	if offline {
		raw, err := readBoundedRegularFile(strings.TrimSpace(*exportFile), 32<<20)
		if err != nil {
			return a.errf("read export file: %v", err)
		}
		exportRes, err := wazuh.ParseAgentsExportWithMeta(bytes.NewReader(raw))
		if err != nil {
			return a.errf("parse export file: %v", err)
		}
		agents = exportRes.Agents
		truncated = exportRes.Truncated
		inputWarnings = exportRes.Warnings
	} else {
		password, err := loadWazuhPassword(*passwordFile, *passwordEnv)
		if err != nil {
			return a.errf("%v", err)
		}
		var caPEM []byte
		if path := strings.TrimSpace(*caFile); path != "" {
			caPEM, err = readBoundedRegularFile(path, 1<<20)
			if err != nil {
				return a.errf("read CA file: %v", err)
			}
		}
		cfg := wazuh.DefaultClientConfig()
		cfg.BaseURL = strings.TrimSpace(*wazuhURL)
		cfg.Username = strings.TrimSpace(*user)
		cfg.Password = password
		cfg.CACertPEM = caPEM
		cfg.AllowLoopback = true
		cfg.AllowPrivate = true
		client, err := wazuh.NewClient(cfg)
		if err != nil {
			return a.errf("wazuh client: %v", err)
		}
		res, err := client.ListAgents(context.Background())
		if err != nil {
			return a.errf("list wazuh agents: %v", err)
		}
		agents = res.Agents
		truncated = res.Truncated
		inputWarnings = res.Warnings
	}

	planOpts := wazuh.DefaultPlanOptions()
	planOpts.SSHUser = strings.TrimSpace(*sshUser)
	planOpts.SSHPort = *sshPort
	planOpts.VulnfrogServerURL = strings.TrimSpace(*serverURL)
	planOpts.Truncated = truncated
	planOpts.InputWarnings = inputWarnings
	plan, err := wazuh.BuildPlan(agents, planOpts)
	if err != nil {
		return a.errf("build migration plan: %v", err)
	}
	artifacts, err := wazuh.RenderArtifacts(plan, planOpts)
	if err != nil {
		return a.errf("render migration artifacts: %v", err)
	}
	var artifactPaths []string
	cleanOutDir := strings.TrimSpace(*outDir)
	if cleanOutDir != "" {
		if err := wazuh.WriteArtifacts(cleanOutDir, artifacts); err != nil {
			return a.errf("write migration artifacts: %v", err)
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
		out := migrateWazuhOutput{MigrationPlan: plan, OutDir: cleanOutDir, Artifacts: artifactPaths}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("encode migration plan: %v", err)
		}
		return 0
	}

	cov := plan.Coverage
	fmt.Fprintf(a.stdout, "Wazuh migration plan\n")
	fmt.Fprintf(a.stdout, "Coverage:\n")
	fmt.Fprintf(a.stdout, "  total_agents: %d\n", cov.TotalAgents)
	fmt.Fprintf(a.stdout, "  supported_linux: %d\n", cov.SupportedLinux)
	fmt.Fprintf(a.stdout, "  linux_ready: %d\n", cov.LinuxReady)
	fmt.Fprintf(a.stdout, "  linux_preflight_required: %d\n", cov.LinuxPreflightRequired)
	fmt.Fprintf(a.stdout, "  unsupported_windows: %d\n", cov.UnsupportedWindows)
	fmt.Fprintf(a.stdout, "  unsupported_macos: %d\n", cov.UnsupportedMacOS)
	fmt.Fprintf(a.stdout, "  unsupported_other: %d\n", cov.UnsupportedOther)
	fmt.Fprintf(a.stdout, "  skipped_manager: %d\n", cov.SkippedManager)
	fmt.Fprintf(a.stdout, "  unsafe_targets: %d\n", cov.UnsafeTargets)
	fmt.Fprintf(a.stdout, "  linux_coverage_pct: %.1f\n", cov.LinuxCoveragePct)
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "Feature parity:")
	parityRows := make([][]string, 0, len(plan.Parity))
	for _, item := range plan.Parity {
		parityRows = append(parityRows, []string{
			truncateTableCell(item.Capability, 64),
			truncateTableCell(item.WazuhFeature, 64),
			truncateTableCell(item.VulnfrogCap, 64),
			truncateTableCell(item.Status, 32),
			truncateTableCell(item.Notes, 80),
		})
	}
	writeTable(a.stdout, []string{"CAPABILITY", "WAZUH FEATURE", "VULNFROG CAPABILITY", "STATUS", "NOTES"}, parityRows)
	if len(plan.SupportedHosts) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Supported Linux hosts:")
		hostRows := make([][]string, 0, len(plan.SupportedHosts))
		for _, h := range plan.SupportedHosts {
			hostRows = append(hostRows, []string{
				truncateTableCell(h.AgentID, 64),
				truncateTableCell(h.Hostname, 64),
				truncateTableCell(h.IP, 64),
				truncateTableCell(h.Arch, 32),
				truncateTableCell(h.Readiness, 64),
				truncateTableCell(fmt.Sprintf("%t", h.SafeTarget), 16),
				truncateTableCell(h.Reason, 80),
			})
		}
		writeTable(a.stdout, []string{"AGENT ID", "HOSTNAME", "IP", "ARCH", "READINESS", "SAFE TARGET", "REASON"}, hostRows)
	}
	if len(plan.Warnings) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Warnings:")
		for _, w := range plan.Warnings {
			fmt.Fprintf(a.stdout, "  - %s\n", sanitizeTerminal(w))
		}
	}
	if len(artifactPaths) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Artifacts:")
		for _, path := range artifactPaths {
			fmt.Fprintf(a.stdout, "  %s\n", sanitizeTerminal(path))
		}
	}
	return 0
}

func truncateTableCell(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	return string(runes[:maxRunes]) + "..."
}

func loadWazuhPassword(passwordFile, passwordEnv string) (string, error) {
	if path := strings.TrimSpace(passwordFile); path != "" {
		raw, err := readBoundedRegularFile(path, 4096)
		if err != nil {
			return "", fmt.Errorf("read --password-file: %w", err)
		}
		password := strings.TrimSpace(string(raw))
		if password == "" {
			return "", errors.New("Wazuh password file is empty")
		}
		if strings.ContainsAny(password, "\r\n") {
			return "", errors.New("Wazuh password file must contain a single line")
		}
		return password, nil
	}
	envName := strings.TrimSpace(passwordEnv)
	if envName == "" {
		return "", errors.New("Wazuh password environment variable name is required")
	}
	password := strings.TrimSpace(os.Getenv(envName))
	if password == "" {
		return "", fmt.Errorf("Wazuh password not set: define %s or pass --password-file", envName)
	}
	return password, nil
}
