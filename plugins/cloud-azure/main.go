package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

func isAirgapEnv(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true":
		return true
	}
	return false
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) > 0 && args[0] == "azure" {
		args = args[1:]
	}
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintf(stdout, "vulnfrog-plugin-azure %s\n", PluginVersion)
		return 0
	}
	fs := flag.NewFlagSet("vulnfrog-plugin-azure", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rpcMode := fs.Bool("vulnfrog-plugin-rpc", false, "run the NDJSON JSON-RPC 2.0 server on stdin/stdout")
	snapshotPath := fs.String("snapshot", "", "path to a SubscriptionSnapshot JSON file")
	live := fs.Bool("live", false, "collect a snapshot using read-only Azure ARM APIs")
	subscription := fs.String("subscription", "", "Azure subscription ID for live collection")
	checks := fs.String("checks", "", "comma-separated list of checks or domains")
	airgap := fs.Bool("airgap", false, "block all live Azure network access")
	jsonOutput := fs.Bool("json", false, "print the scan result as JSON")
	versionFlag := fs.Bool("version", false, "print plugin version")
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText())
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *rpcMode {
		server := NewRPCServer(stdin, stdout)
		server.Getenv = getenv
		if err := server.Serve(); err != nil {
			fmt.Fprintf(stderr, "rpc error: %s\n", redactSecrets(err.Error(), getenv))
			return 1
		}
		return 0
	}
	if *versionFlag {
		fmt.Fprintf(stdout, "vulnfrog-plugin-azure %s\n", PluginVersion)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	snapshot := strings.TrimSpace(*snapshotPath)
	if snapshot == "" && !*live {
		fmt.Fprintln(stderr, "error: provide --snapshot <file.json> or --live")
		fs.Usage()
		return 2
	}
	if snapshot != "" && *live {
		fmt.Fprintln(stderr, "error: --snapshot and --live are mutually exclusive")
		return 2
	}
	var checkList []string
	for _, part := range strings.Split(*checks, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			checkList = append(checkList, trimmed)
		}
	}
	airgapMode := *airgap
	if getenv != nil && isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE")) {
		airgapMode = true
	}
	req := ScanRequest{
		SnapshotFile:   snapshot,
		Live:           *live,
		SubscriptionID: strings.TrimSpace(*subscription),
		Checks:         checkList,
		AirgapMode:     airgapMode,
		Airgap:         airgapMode,
	}
	result, err := performScan(context.Background(), req, getenv, time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", formatErrorForOutput(err, getenv))
		return 1
	}
	if *jsonOutput {
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: encode result: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}
	printHumanResult(stdout, result)
	return 0
}

func printHumanResult(out io.Writer, result *ScanResult) {
	fmt.Fprintf(out, "Azure CSPM posture status: %s (authoritative=%t)\n", result.CollectorReport.Status, result.CollectorReport.Authoritative)
	if result.Summary.SubscriptionID != "" {
		fmt.Fprintf(out, "Subscription: %s\n", result.Summary.SubscriptionID)
	}
	fmt.Fprintf(out, "Findings: %d\n", len(result.Findings))
	for _, finding := range result.Findings {
		fmt.Fprintf(out, "- [%s] %s %s: %s\n", strings.ToUpper(finding.Severity), finding.RuleID, finding.Resource, finding.Title)
	}
	if len(result.Summary.UnknownDomains) > 0 {
		fmt.Fprintf(out, "Unknown domains: %s\n", strings.Join(result.Summary.UnknownDomains, ", "))
	}
	if result.CollectorReport.Error != "" {
		fmt.Fprintf(out, "Coverage detail: %s\n", result.CollectorReport.Error)
	}
}

func usageText() string {
	return `vulnfrog-plugin-azure ` + PluginVersion + `

Usage:
  vulnfrog-plugin-azure --snapshot <file.json> [--checks azure-rbac,azure-storage] [--json]
  vulnfrog-plugin-azure --live --subscription <subscription-id> [--airgap] [--json]
  vulnfrog-plugin-azure --vulnfrog-plugin-rpc
  vulnfrog-plugin-azure version
  vulnfrog-plugin-azure --help

Flags:
  --snapshot <file.json>    Evaluate an offline SubscriptionSnapshot JSON file
  --live                    Collect read-only data from Azure ARM APIs
  --subscription <id>       Azure subscription UUID for live collection
  --checks <csv>            Comma-separated checks or domains to evaluate
  --airgap                  Block all live Azure network access
  --json                    Emit the scan result as JSON
  --vulnfrog-plugin-rpc     Run the NDJSON JSON-RPC 2.0 server
  --version                 Print plugin version
  --help                    Show this help
`
}
