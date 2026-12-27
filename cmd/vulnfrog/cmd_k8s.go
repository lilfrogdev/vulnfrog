package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const k8sCLIMaxInputBytes = int64(16 << 20)

func (a *cliApp) cmdK8s(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printK8sUsage(a.stdout)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "help", "-h", "--help":
		a.printK8sUsage(a.stdout)
		return 0
	case "scan":
		return a.cmdK8sScan(args[1:], g)
	case "audit":
		return a.cmdK8sAudit(args[1:], g)
	default:
		fmt.Fprintln(a.stderr, sanitizeTerminal(fmt.Sprintf("vulnfrog k8s: unknown subcommand %q", args[0])))
		a.printK8sUsage(a.stderr)
		return 2
	}
}

func (a *cliApp) printK8sUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog k8s <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  scan    evaluate cluster posture and optional audit logs")
	fmt.Fprintln(w, "  audit   evaluate a Kubernetes audit log")
}

func (a *cliApp) stderrLine(format string, args ...any) {
	fmt.Fprintf(a.stderr, "vulnfrog: %s\n", sanitizeTerminal(fmt.Sprintf(format, args...)))
}

func (a *cliApp) safeUsagef(format string, args ...any) int {
	a.stderrLine(format, args...)
	return 2
}

func (a *cliApp) runtimeErr(format string, args ...any) int {
	a.stderrLine(format, args...)
	return 3
}

func (a *cliApp) errorExit(err error, prefix string, usage bool) int {
	if err == nil {
		return 0
	}
	msg := netutil.RedactURLError(err).Error()
	if prefix != "" {
		msg = prefix + ": " + msg
	}
	code := 3
	if usage || errors.Is(err, k8s.ErrInvalidKubeconfig) {
		code = 2
	}
	a.stderrLine("%s", msg)
	return code
}

func readBoundedReader(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, errors.New("input reader is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func parseFailOnSeverity(raw string) (models.Severity, bool) {
	sev := models.Severity(strings.ToLower(strings.TrimSpace(raw)))
	if !models.ValidAlertSeverity(sev) {
		return "", false
	}
	return sev, true
}

func severityAtLeast(sev, threshold models.Severity) bool {
	return models.SeverityRank(sev) >= models.SeverityRank(threshold)
}

func appendUniqueStrings(dst []string, values ...string) []string {
	for _, value := range values {
		if value == "" {
			continue
		}
		found := false
		for _, existing := range dst {
			if existing == value {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, value)
		}
	}
	return dst
}

func (a *cliApp) finishFailPolicy(violated, complete, failOnUnknown bool) int {
	if violated {
		return 1
	}
	if !complete {
		if failOnUnknown {
			return 4
		}
		fmt.Fprintln(a.stderr, "WARNING: evaluation incomplete")
	}
	return 0
}

func resolveKubeconfigPath(flagPath string) (string, error) {
	if path := strings.TrimSpace(flagPath); path != "" {
		return path, nil
	}
	if env := strings.TrimSpace(os.Getenv("KUBECONFIG")); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kube", "config"), nil
}

func evaluateK8sLocal(ctx context.Context, cluster *k8s.ClusterSnapshot, auditText string) (*api.K8sEvaluateResponse, error) {
	resp := &api.K8sEvaluateResponse{
		Complete:    true,
		AttackPaths: []models.AttackPath{},
	}
	var warnings []string
	complete := true
	if cluster != nil {
		opts := k8s.DefaultPostureOptions()
		report, err := k8s.EvaluatePostureContext(ctx, *cluster, opts)
		if err != nil {
			return nil, err
		}
		resp.Posture = &report
		resp.ClusterName = cluster.ClusterName
		resp.CloudProvider = cluster.CloudProvider
		if !report.Complete {
			complete = false
		}
		warnings = appendUniqueStrings(warnings, report.Warnings...)
	}
	if strings.TrimSpace(auditText) != "" {
		opts := k8s.DefaultAuditParseOptions()
		report, err := k8s.ParseAuditLogContext(ctx, strings.NewReader(auditText), opts)
		if err != nil {
			return nil, err
		}
		if report.Truncated || report.MalformedLines > 0 {
			complete = false
		}
		if report.MalformedLines > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%d malformed audit log line(s) skipped", report.MalformedLines))
		}
		resp.Audit = &report
		warnings = appendUniqueStrings(warnings, report.Warnings...)
	}
	clusterName := ""
	var graphCluster *analyzer.K8sGraphInput
	if cluster != nil {
		clusterName = cluster.ClusterName
		input := api.K8sSnapshotToGraphInput(*cluster)
		graphCluster = &input
	}
	paths, graphTruncated := analyzer.BuildK8sOCIAttackPathsWithStatus(clusterName, graphCluster, nil, nil, analyzer.GraphOptions{Now: time.Now()})
	if graphTruncated {
		complete = false
		warnings = appendUniqueStrings(warnings, "attack graph correlation reached safety bounds; results may be incomplete")
	}
	if paths == nil {
		paths = []models.AttackPath{}
	}
	resp.AttackPaths = paths
	resp.Complete = complete
	resp.Warnings = warnings
	return resp, nil
}

func k8sPolicyViolation(resp *api.K8sEvaluateResponse, failOn models.Severity) bool {
	if resp == nil {
		return false
	}
	if resp.Posture != nil {
		for _, finding := range resp.Posture.Findings {
			if severityAtLeast(finding.Severity, failOn) {
				return true
			}
		}
	}
	if resp.Audit != nil {
		for _, finding := range resp.Audit.Findings {
			if severityAtLeast(finding.Severity, failOn) {
				return true
			}
		}
	}
	for _, path := range resp.AttackPaths {
		if severityAtLeast(path.Severity, failOn) {
			return true
		}
	}
	return false
}

func (a *cliApp) cmdK8sScan(args []string, g globalFlags) int {
	p := a.newParser("k8s scan", &g)
	kubeconfig := p.fs.String("kubeconfig", "", "path to kubeconfig file")
	contextName := p.fs.String("context", "", "kubeconfig context name")
	inCluster := p.fs.Bool("in-cluster", false, "use in-cluster service account credentials")
	snapshotPath := p.fs.String("snapshot", "", "path to a cluster snapshot JSON file")
	auditLogPath := p.fs.String("audit-log", "", "path to a Kubernetes audit log JSONL file")
	useHub := p.fs.Bool("hub", false, "evaluate through the VulnFrog Hub")
	failOn := p.fs.String("fail-on", "high", "minimum severity to fail: critical|high|medium|low")
	failOnUnknown := p.fs.Bool("fail-on-unknown", false, "fail when evaluation is incomplete")

	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.safeUsagef("k8s scan accepts no positional arguments")
	}
	failOnSev, ok := parseFailOnSeverity(*failOn)
	if !ok {
		return a.safeUsagef("invalid --fail-on %q (use critical, high, medium, or low)", *failOn)
	}

	ctx := context.Background()
	var cluster *k8s.ClusterSnapshot
	if path := strings.TrimSpace(*snapshotPath); path != "" {
		data, err := readBoundedRegularFile(path, k8sCLIMaxInputBytes)
		if err != nil {
			return a.safeUsagef("read --snapshot: %v", err)
		}
		var snap k8s.ClusterSnapshot
		if err := json.Unmarshal(data, &snap); err != nil {
			return a.safeUsagef("parse --snapshot: %v", err)
		}
		cluster = &snap
	} else {
		resolved, err := a.resolve(g)
		if err != nil {
			return a.safeUsagef("%v", err)
		}
		minTLS, err := netutil.ParseTLSMinVersion(resolved.TLSMinVersion)
		if err != nil {
			return a.safeUsagef("%v", err)
		}
		var cfg k8s.ClientConfig
		if *inCluster {
			cfg, err = k8s.FromInCluster()
		} else {
			var path string
			path, err = resolveKubeconfigPath(*kubeconfig)
			if err == nil {
				cfg, err = k8s.LoadKubeconfigFile(path, *contextName)
			}
		}
		if err != nil {
			return a.errorExit(err, "", false)
		}
		cfg.TLSMinVersion = minTLS
		client, err := k8s.NewClient(cfg)
		if err != nil {
			if errors.Is(err, k8s.ErrInvalidKubeconfig) {
				return a.errorExit(err, "", true)
			}
			return a.errorExit(err, "", false)
		}
		snap, err := client.Collect(ctx)
		if err != nil {
			return a.errorExit(err, "collect cluster snapshot", false)
		}
		cluster = &snap
	}

	auditText := ""
	if path := strings.TrimSpace(*auditLogPath); path != "" {
		data, err := readBoundedRegularFile(path, k8sCLIMaxInputBytes)
		if err != nil {
			return a.safeUsagef("read --audit-log: %v", err)
		}
		auditText = string(data)
	}

	var resp *api.K8sEvaluateResponse
	if *useHub {
		c, _, err := a.client(g)
		if err != nil {
			return a.errorExit(err, "", false)
		}
		resp, err = c.EvaluateK8s(ctx, api.K8sEvaluateRequest{Cluster: cluster, AuditLog: auditText})
		if err != nil {
			return a.errorExit(err, "kubernetes evaluation failed", false)
		}
		if resp == nil {
			return a.runtimeErr("kubernetes evaluation returned an empty response")
		}
	} else {
		var err error
		resp, err = evaluateK8sLocal(ctx, cluster, auditText)
		if err != nil {
			return a.errorExit(err, "kubernetes evaluation failed", false)
		}
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.runtimeErr("encode output: %v", err)
		}
	} else {
		a.printK8sReport(resp)
	}
	return a.finishFailPolicy(k8sPolicyViolation(resp, failOnSev), resp.Complete, *failOnUnknown)
}

func (a *cliApp) cmdK8sAudit(args []string, g globalFlags) int {
	p := a.newParser("k8s audit", &g)
	filePath := p.fs.String("file", "", "audit log file path, or - for stdin")
	useHub := p.fs.Bool("hub", false, "evaluate through the VulnFrog Hub")
	failOn := p.fs.String("fail-on", "high", "minimum severity to fail: critical|high|medium|low")
	failOnUnknown := p.fs.Bool("fail-on-unknown", false, "fail when evaluation is incomplete")

	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.safeUsagef("k8s audit accepts no positional arguments")
	}
	failOnSev, ok := parseFailOnSeverity(*failOn)
	if !ok {
		return a.safeUsagef("invalid --fail-on %q (use critical, high, medium, or low)", *failOn)
	}
	path := strings.TrimSpace(*filePath)
	if path == "" {
		return a.safeUsagef("--file is required (use - for stdin)")
	}
	var data []byte
	var err error
	if path == "-" {
		data, err = readBoundedReader(a.stdin, k8sCLIMaxInputBytes)
	} else {
		data, err = readBoundedRegularFile(path, k8sCLIMaxInputBytes)
	}
	if err != nil {
		return a.safeUsagef("read audit log: %v", err)
	}
	auditText := string(data)

	ctx := context.Background()
	var resp *api.K8sEvaluateResponse
	if *useHub {
		c, _, err := a.client(g)
		if err != nil {
			return a.errorExit(err, "", false)
		}
		resp, err = c.EvaluateK8s(ctx, api.K8sEvaluateRequest{AuditLog: auditText})
		if err != nil {
			return a.errorExit(err, "kubernetes audit evaluation failed", false)
		}
		if resp == nil {
			return a.runtimeErr("kubernetes audit evaluation returned an empty response")
		}
	} else {
		resp, err = evaluateK8sLocal(ctx, nil, auditText)
		if err != nil {
			return a.errorExit(err, "kubernetes audit evaluation failed", false)
		}
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.runtimeErr("encode output: %v", err)
		}
	} else {
		a.printK8sReport(resp)
	}
	return a.finishFailPolicy(k8sPolicyViolation(resp, failOnSev), resp.Complete, *failOnUnknown)
}

func (a *cliApp) printK8sReport(resp *api.K8sEvaluateResponse) {
	if resp == nil {
		return
	}
	var warnings []string
	if resp.ClusterName != "" {
		fmt.Fprintf(a.stdout, "Cluster: %s\n", sanitizeTerminal(resp.ClusterName))
	}
	if resp.CloudProvider != "" {
		fmt.Fprintf(a.stdout, "Provider: %s\n", sanitizeTerminal(resp.CloudProvider))
	}
	fmt.Fprintf(a.stdout, "Complete: %t\n", resp.Complete)
	if posture := resp.Posture; posture != nil {
		s := posture.Summary
		fmt.Fprintf(a.stdout, "Posture findings: %d (critical=%d high=%d medium=%d low=%d pods=%d nodes=%d)\n",
			s.TotalFindings, s.Critical, s.High, s.Medium, s.Low, s.PodsScanned, s.NodesScanned)
		rows := make([][]string, 0, len(posture.Findings))
		for _, f := range posture.Findings {
			resource := f.Kind + "/" + f.Resource
			if f.Namespace != "" {
				resource = f.Kind + "/" + f.Namespace + "/" + f.Resource
			}
			rows = append(rows, []string{
				string(f.Severity),
				f.RuleID,
				resource,
				f.Title,
			})
		}
		if len(rows) > 0 {
			writeTable(a.stdout, []string{"SEVERITY", "RULE", "RESOURCE", "TITLE"}, rows)
		}
		warnings = appendUniqueStrings(warnings, posture.Warnings...)
	}
	if audit := resp.Audit; audit != nil {
		fmt.Fprintf(a.stdout, "Audit findings: %d (lines=%d malformed=%d truncated=%t)\n",
			len(audit.Findings), audit.LinesScanned, audit.MalformedLines, audit.Truncated)
		rows := make([][]string, 0, len(audit.Findings))
		for _, f := range audit.Findings {
			ts := "-"
			if !f.Timestamp.IsZero() {
				ts = f.Timestamp.UTC().Format(time.RFC3339)
			}
			resource := f.Resource
			if f.Subresource != "" {
				resource += "/" + f.Subresource
			}
			if f.Namespace != "" {
				resource = f.Namespace + "/" + resource
			}
			if f.ResourceName != "" {
				resource += "/" + f.ResourceName
			}
			rows = append(rows, []string{
				string(f.Severity),
				f.RuleID,
				ts,
				f.User,
				f.Verb,
				resource,
				f.Title,
			})
		}
		if len(rows) > 0 {
			writeTable(a.stdout, []string{"SEVERITY", "RULE", "TIME", "USER", "VERB", "RESOURCE", "TITLE"}, rows)
		}
		warnings = appendUniqueStrings(warnings, audit.Warnings...)
	}
	if len(resp.AttackPaths) > 0 {
		fmt.Fprintf(a.stdout, "Attack paths: %d\n", len(resp.AttackPaths))
		rows := make([][]string, 0, len(resp.AttackPaths))
		for _, path := range resp.AttackPaths {
			rows = append(rows, []string{
				string(path.Severity),
				path.Kind,
				path.Title,
			})
		}
		writeTable(a.stdout, []string{"SEVERITY", "KIND", "TITLE"}, rows)
	}
	warnings = appendUniqueStrings(warnings, resp.Warnings...)
	for _, warning := range warnings {
		fmt.Fprintf(a.stdout, "WARNING: %s\n", sanitizeTerminal(warning))
	}
}
