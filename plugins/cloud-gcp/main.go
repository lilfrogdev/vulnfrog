package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) > 0 && args[0] == "gcp" {
		args = args[1:]
	}
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintf(stdout, "vulnfrog-plugin-gcp %s\n", PluginVersion)
		return 0
	}
	fs := flag.NewFlagSet("vulnfrog-plugin-gcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rpcMode := fs.Bool("vulnfrog-plugin-rpc", false, "run the NDJSON JSON-RPC 2.0 server on stdin/stdout")
	snapshotPath := fs.String("snapshot", "", "path to a GCP ProjectSnapshot JSON file")
	live := fs.Bool("live", false, "collect posture using read-only GCP APIs")
	project := fs.String("project", "", "GCP project ID")
	projectIDAlias := fs.String("project-id", "", "GCP project ID (alias for --project)")
	location := fs.String("location", "", "GCP location for GKE and KMS listing (default - for all locations)")
	checks := fs.String("checks", "", "comma-separated list of checks to run (default: all)")
	airgap := fs.Bool("airgap", false, "refuse all live GCP network access")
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
		fmt.Fprintf(stdout, "vulnfrog-plugin-gcp %s\n", PluginVersion)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected arguments: %s\n", redactSecrets(strings.Join(fs.Args(), " "), getenv))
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
	airgapMode := *airgap
	if !airgapMode && getenv != nil {
		airgapMode = isAirgapEnv(getenv("VULNFROG_AIRGAP_MODE"))
	}
	pid := strings.TrimSpace(*project)
	if pid == "" {
		pid = strings.TrimSpace(*projectIDAlias)
	}
	var checkList []string
	if strings.TrimSpace(*checks) != "" {
		checkList = strings.Split(*checks, ",")
	}
	req := ScanRequest{
		SnapshotFile: snapshot,
		Live:         *live,
		ProjectID:    pid,
		Location:     strings.TrimSpace(*location),
		Checks:       checkList,
		AirgapMode:   airgapMode,
		Airgap:       airgapMode,
	}
	result, err := performScan(context.Background(), req, getenv, time.Now)
	if err != nil {
		var msg string
		if airgapMode || errors.Is(err, ErrAirgapBlocked) {
			msg = truncateText(scrubSecrets(err.Error()), 512)
		} else {
			msg = redactSecrets(err.Error(), getenv)
		}
		fmt.Fprintf(stderr, "error: %s\n", msg)
		return 1
	}
	if *jsonOutput {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(stderr, "error: encode result: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(buf.Bytes())
		return 0
	}
	printHumanResult(stdout, result)
	return 0
}

func printHumanResult(out io.Writer, result *ScanResult) {
	report := result.CollectorReport
	fmt.Fprintf(out, "GCP CSPM posture status: %s (authoritative=%t)\n", report.Status, report.Authoritative)
	fmt.Fprintf(out, "Findings: %d\n", len(result.Findings))
	for _, finding := range result.Findings {
		fmt.Fprintf(out, "- [%s] %s %s: %s\n", strings.ToUpper(finding.Severity), finding.RuleID, finding.Resource, finding.Title)
	}
	if len(result.Summary.UnknownDomains) > 0 {
		fmt.Fprintf(out, "Unknown domains: %s\n", strings.Join(result.Summary.UnknownDomains, ", "))
	}
	if report.Error != "" {
		fmt.Fprintf(out, "Coverage detail: %s\n", report.Error)
	}
}

func usageText() string {
	return `vulnfrog-plugin-gcp ` + PluginVersion + `

Usage:
  vulnfrog-plugin-gcp gcp --snapshot <file.json> [--checks gcp-iam,gcp-kms] [--json]
  vulnfrog-plugin-gcp --live --project <PROJECT_ID> [--location global] [--airgap] [--json]
  vulnfrog-plugin-gcp --vulnfrog-plugin-rpc
  vulnfrog-plugin-gcp version

Flags:
  --snapshot <file.json>    Evaluate an offline GCP ProjectSnapshot JSON file
  --live                    Collect read-only data from GCP REST APIs
  --project <PROJECT_ID>    GCP project ID (or GCP_PROJECT / GOOGLE_CLOUD_PROJECT)
  --location <location>     GCP location for GKE and KMS listing (default -)
  --checks <csv>            Checks to run (gcp-iam, gcp-gcs, gcp-vpc-fw, gcp-kms, gcp-gke-imds)
  --airgap                  Block all live GCP network access before credentials
  --json                    Emit the scan result as JSON
  --vulnfrog-plugin-rpc     Run the NDJSON JSON-RPC 2.0 server
  --version                 Print plugin version
  --help                    Show this help
`
}
