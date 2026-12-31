package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const cloudUsage = "usage: vulnfrog cloud <import --file FILE [--provider aws|gcp|azure] [--account-id ID] [--region REGION]|posture [--provider aws|gcp|azure]|snapshots [--provider aws|gcp|azure] [--account-id ID] [--limit N] [--offset N]> [--json]"

type cloudSnapshotResponse struct {
	Snapshot models.CloudPostureSnapshot `json:"snapshot"`
}

type cloudSnapshotListResponse struct {
	Snapshots []models.CloudPostureSnapshot `json:"snapshots"`
	Limit     int                           `json:"limit"`
	Offset    int                           `json:"offset"`
}

type cloudPostureAccount struct {
	SnapshotID   string                        `json:"snapshot_id"`
	Provider     string                        `json:"provider"`
	AccountID    string                        `json:"account_id"`
	Region       string                        `json:"region"`
	CollectedAt  time.Time                     `json:"collected_at"`
	ReceivedAt   time.Time                     `json:"received_at"`
	Coverage     models.CloudCollectorCoverage `json:"coverage"`
	AssetCount   int                           `json:"asset_count"`
	FindingCount int                           `json:"finding_count"`
	ContentHash  string                        `json:"content_hash"`
	Drift        models.CloudPostureDrift      `json:"drift"`
}

type cloudPostureResponse struct {
	WorkspaceID        string                `json:"workspace_id"`
	GeneratedAt        time.Time             `json:"generated_at"`
	AccountCount       int                   `json:"account_count"`
	TotalAssets        int                   `json:"total_assets"`
	TotalFindings      int                   `json:"total_findings"`
	ByProvider         map[string]int        `json:"by_provider"`
	BySeverity         map[string]int        `json:"by_severity"`
	IncompleteCoverage int                   `json:"incomplete_coverage"`
	CoverageCaveats    []string              `json:"coverage_caveats"`
	Accounts           []cloudPostureAccount `json:"accounts"`
	AttackPaths        []models.AttackPath   `json:"attack_paths"`
}

func (a *cliApp) cmdCloud(args []string, g globalFlags) int {
	if len(args) == 0 {
		return a.usagef("%s", cloudUsage)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "import":
		return a.cmdCloudImport(args[1:], g)
	case "posture":
		return a.cmdCloudPosture(args[1:], g)
	case "snapshots":
		return a.cmdCloudSnapshots(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, cloudUsage)
		return 0
	default:
		return a.usagef("%s", cloudUsage)
	}
}

func readCloudImportFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limit := int64(models.MaxCloudPostureJSONBytes)
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("file exceeds 4 MiB cloud posture limit")
	}
	return raw, nil
}

func cloudCoverageLabel(coverage models.CloudCollectorCoverage) string {
	status := models.NormalizeCloudCoverageStatus(coverage.Status, coverage.Truncated)
	if status == models.CloudCoverageComplete && !coverage.IsComplete() {
		status = models.CloudCoveragePartial
	}
	if !coverage.IsComplete() {
		return status + " (incomplete)"
	}
	return status
}

func cloudFormatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func cloudDriftLabel(drift models.CloudPostureDrift) string {
	parts := make([]string, 0, 4)
	if drift.Changed {
		parts = append(parts, "changed")
	}
	if len(drift.AddedFindingFingerprints) > 0 {
		parts = append(parts, fmt.Sprintf("+%d findings", len(drift.AddedFindingFingerprints)))
	}
	if len(drift.ResolvedFindingFingerprints) > 0 {
		parts = append(parts, fmt.Sprintf("-%d findings", len(drift.ResolvedFindingFingerprints)))
	}
	if len(drift.AddedAssetIDs) > 0 {
		parts = append(parts, fmt.Sprintf("+%d assets", len(drift.AddedAssetIDs)))
	}
	if len(drift.RemovedAssetIDs) > 0 {
		parts = append(parts, fmt.Sprintf("-%d assets", len(drift.RemovedAssetIDs)))
	}
	if drift.CoverageRegressed {
		parts = append(parts, "coverage_regressed")
	}
	if len(parts) == 0 {
		if strings.TrimSpace(drift.CoverageCaveat) != "" {
			return "partial"
		}
		return "unchanged"
	}
	return strings.Join(parts, ", ")
}

func (a *cliApp) cmdCloudImport(args []string, g globalFlags) int {
	p := a.newParser("cloud import", &g)
	file := p.fs.String("file", "", "cloud scan JSON file")
	provider := p.fs.String("provider", "", "cloud provider (aws, gcp, azure)")
	accountID := p.fs.String("account-id", "", "cloud account ID")
	region := p.fs.String("region", "", "cloud region")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("%s", cloudUsage)
	}
	prov := strings.ToLower(strings.TrimSpace(*provider))
	if prov != "" && !models.ValidCloudProvider(prov) {
		return a.usagef("invalid --provider %q (use aws, gcp, or azure)", *provider)
	}
	raw, err := readCloudImportFile(strings.TrimSpace(*file))
	if err != nil {
		return a.errf("cloud import: %v", err)
	}
	snap, err := models.ParseCloudPluginScanJSON(raw, prov, strings.TrimSpace(*accountID), strings.TrimSpace(*region))
	if err != nil {
		return a.errf("cloud import: %v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := postInto[cloudSnapshotResponse](c, context.Background(), "/api/v1/cloud/snapshots", snap)
	if err != nil {
		return a.errf("cloud import: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "cloud snapshot"); done {
		return code
	}
	s := resp.Snapshot
	fmt.Fprintf(a.stdout, "Imported cloud posture snapshot %s\n", orDash(s.ID))
	fmt.Fprintf(a.stdout, "  Provider:  %s\n", orDash(s.Provider))
	fmt.Fprintf(a.stdout, "  Account:   %s\n", orDash(s.AccountID))
	fmt.Fprintf(a.stdout, "  Region:    %s\n", orDash(s.Region))
	fmt.Fprintf(a.stdout, "  Coverage:  %s\n", cloudCoverageLabel(s.Coverage))
	fmt.Fprintf(a.stdout, "  Assets:    %d\n", s.AssetCount)
	fmt.Fprintf(a.stdout, "  Findings:  %d\n", s.FindingCount)
	return 0
}

func (a *cliApp) cmdCloudPosture(args []string, g globalFlags) int {
	p := a.newParser("cloud posture", &g)
	provider := p.fs.String("provider", "", "cloud provider (aws, gcp, azure)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		return a.usagef("%s", cloudUsage)
	}
	prov := strings.ToLower(strings.TrimSpace(*provider))
	if prov != "" && !models.ValidCloudProvider(prov) {
		return a.usagef("invalid --provider %q (use aws, gcp, or azure)", *provider)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	params := url.Values{}
	setQueryParam(params, "provider", prov)
	resp, err := getInto[cloudPostureResponse](c, context.Background(), "/api/v1/cloud/posture", params)
	if err != nil {
		return a.errf("cloud posture: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "cloud posture"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Cloud posture (accounts=%d, assets=%d, findings=%d, incomplete_coverage=%d)\n",
		resp.AccountCount, resp.TotalAssets, resp.TotalFindings, resp.IncompleteCoverage)
	rows := make([][]string, 0, len(resp.Accounts))
	for _, account := range resp.Accounts {
		rows = append(rows, []string{
			account.SnapshotID,
			account.Provider,
			account.AccountID,
			orDash(account.Region),
			cloudCoverageLabel(account.Coverage),
			strconv.Itoa(account.AssetCount),
			strconv.Itoa(account.FindingCount),
			cloudFormatTime(account.CollectedAt),
			cloudDriftLabel(account.Drift),
		})
	}
	writeTable(a.stdout, []string{"SNAPSHOT", "PROVIDER", "ACCOUNT", "REGION", "COVERAGE", "ASSETS", "FINDINGS", "COLLECTED", "DRIFT"}, rows)
	if len(resp.CoverageCaveats) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Coverage caveats:")
		for _, caveat := range resp.CoverageCaveats {
			if text := strings.TrimSpace(caveat); text != "" {
				fmt.Fprintf(a.stdout, "  - %s\n", text)
			}
		}
	}
	fmt.Fprintln(a.stdout)
	if len(resp.AttackPaths) == 0 {
		fmt.Fprintln(a.stdout, "Cloud attack paths: none")
		return 0
	}
	fmt.Fprintf(a.stdout, "Cloud attack paths (%d):\n", len(resp.AttackPaths))
	pathRows := make([][]string, 0, len(resp.AttackPaths))
	for _, path := range resp.AttackPaths {
		host := path.Hostname
		if strings.TrimSpace(host) == "" {
			host = path.HostID
		}
		pathRows = append(pathRows, []string{string(path.Severity), host, orDash(path.Kind), path.Title})
	}
	writeTable(a.stdout, []string{"SEVERITY", "HOST", "KIND", "TITLE"}, pathRows)
	return 0
}

func (a *cliApp) cmdCloudSnapshots(args []string, g globalFlags) int {
	p := a.newParser("cloud snapshots", &g)
	provider := p.fs.String("provider", "", "cloud provider (aws, gcp, azure)")
	accountID := p.fs.String("account-id", "", "cloud account ID")
	limit := p.fs.Int("limit", 50, "maximum snapshots to return (1 to 200)")
	offset := p.fs.Int("offset", 0, "snapshot offset")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *limit < 1 || *limit > 200 || *offset < 0 {
		return a.usagef("%s", cloudUsage)
	}
	prov := strings.ToLower(strings.TrimSpace(*provider))
	if prov != "" && !models.ValidCloudProvider(prov) {
		return a.usagef("invalid --provider %q (use aws, gcp, or azure)", *provider)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	params := url.Values{}
	setQueryParam(params, "provider", prov)
	setQueryParam(params, "account_id", *accountID)
	params.Set("limit", strconv.Itoa(*limit))
	if *offset > 0 {
		params.Set("offset", strconv.Itoa(*offset))
	}
	resp, err := getInto[cloudSnapshotListResponse](c, context.Background(), "/api/v1/cloud/snapshots", params)
	if err != nil {
		return a.errf("cloud snapshots: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "cloud snapshots"); done {
		return code
	}
	rows := make([][]string, 0, len(resp.Snapshots))
	for _, snap := range resp.Snapshots {
		rows = append(rows, []string{
			snap.ID,
			snap.Provider,
			snap.AccountID,
			orDash(snap.Region),
			cloudCoverageLabel(snap.Coverage),
			strconv.Itoa(snap.AssetCount),
			strconv.Itoa(snap.FindingCount),
			cloudFormatTime(snap.CollectedAt),
		})
	}
	writeTable(a.stdout, []string{"ID", "PROVIDER", "ACCOUNT", "REGION", "COVERAGE", "ASSETS", "FINDINGS", "COLLECTED"}, rows)
	return 0
}
