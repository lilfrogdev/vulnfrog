package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdCrypto(args []string, g globalFlags) int {
	if len(args) > 0 && args[0] == "cbom" {
		return a.cmdCryptoCBOM(args[1:], g)
	}
	if len(args) > 0 && args[0] == "graph" {
		return a.cmdCryptoGraph(args[1:], g)
	}
	if len(args) > 0 && args[0] == "plan" {
		return a.cmdCryptoPlan(args[1:], g)
	}
	p := a.newParser("crypto", &g)
	host := p.fs.String("host", "", "filter by host ID or hostname")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog crypto [--host h] [--tag k=v]")
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.CryptoPosture(context.Background(), *host, tagFilters...)
	if err != nil {
		return a.errf("crypto posture: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode crypto posture: %v", err)
		}
		return 0
	}

	fmt.Fprintf(a.stdout, "PQC readiness:  %.1f%%\n", res.PQCReadinessPct)
	fmt.Fprintf(a.stdout, "KEX ready:      %s\n", formatPQCMetric(res.KEXReady))
	fmt.Fprintf(a.stdout, "Signatures:     %s\n", formatPQCMetric(res.SignatureReady))
	fmt.Fprintf(a.stdout, "Libraries:      %s (capability)\n", formatPQCMetric(res.LibraryReady))
	fmt.Fprintf(a.stdout, "TLS endpoints:  %d (%d PQC)\n", res.TLSEndpointsTotal, res.TLSPQCEnabled)
	fmt.Fprintf(a.stdout, "Legacy TLS:     %d\n", res.TLSLegacyCount)
	fmt.Fprintf(a.stdout, "Weak certs:     %d\n", res.WeakCertCount)
	fmt.Fprintf(a.stdout, "SSH PQC hosts:  %d/%d\n", res.SSHPQCHosts, res.SSHTotalHosts)
	fmt.Fprintf(a.stdout, "TLS versions:   %s\n", cryptoVersionSummary(res.TLSVersionCounts))
	fmt.Fprintln(a.stdout)

	if len(res.Hosts) > 0 {
		hostRows := make([][]string, 0, len(res.Hosts))
		for _, h := range res.Hosts {
			hostname := h.Hostname
			if hostname == "" {
				hostname = h.HostID
			}
			hostRows = append(hostRows, []string{
				hostname,
				formatPQCReady(h.KEXReady),
				formatPQCReady(h.SignatureReady),
				formatPQCReady(h.LibraryReady),
				formatHostPQCBasis(h),
			})
		}
		writeTable(a.stdout, []string{"HOST", "KEX", "SIGNATURES", "LIBRARIES", "BASIS"}, hostRows)
		fmt.Fprintln(a.stdout)
	}

	rows := make([][]string, 0, len(res.Endpoints))
	for _, ep := range res.Endpoints {
		hostname := ep.Hostname
		if hostname == "" {
			hostname = ep.HostID
		}
		key := strings.TrimSpace(ep.PublicKeyAlgo)
		if ep.PublicKeyBits > 0 {
			key = strings.TrimSpace(key + " " + strconv.Itoa(ep.PublicKeyBits))
		}
		rows = append(rows, []string{
			hostname,
			ep.Target,
			orDash(ep.TLSVersion),
			orDash(ep.KeyExchange),
			opsYesNo(ep.PQCKeyExchange),
			orDash(key),
			orDash(ep.SignatureAlgo),
			cryptoIssues(ep),
		})
	}
	writeTable(a.stdout, []string{"HOST", "TARGET", "TLS", "KEX", "PQC", "KEY", "SIGNATURE", "ISSUES"}, rows)
	return 0
}

func (a *cliApp) cmdCryptoCBOM(args []string, g globalFlags) int {
	p := a.newParser("crypto cbom", &g)
	host := p.fs.String("host", "", "filter by host ID or hostname")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	output := p.fs.String("output", "", "write CBOM JSON to file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog crypto cbom [--host h] [--tag k=v] [--output path]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	data, err := c.CryptoCBOM(context.Background(), *host, tagFilters...)
	if err != nil {
		return a.errf("crypto cbom: %v", err)
	}
	if strings.TrimSpace(*output) == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write cbom: %v", err)
		}
		return 0
	}
	if err := writeFileAtomic(strings.TrimSpace(*output), data, 0o644); err != nil {
		return a.errf("write %s: %v", *output, err)
	}
	return 0
}

func (a *cliApp) cmdCryptoGraph(args []string, g globalFlags) int {
	p := a.newParser("crypto graph", &g)
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog crypto graph [--tag k=v] [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	graph, err := c.CryptoGraph(context.Background(), tagFilters...)
	if err != nil {
		return a.errf("crypto graph: %v", err)
	}
	if g.JSON {
		return a.emitJSON(graph, "encode crypto graph")
	}
	fmt.Fprintln(a.stdout, "Crypto Asset Graph")
	fmt.Fprintf(a.stdout, "  Hosts:      %d total, %d observed\n", graph.TotalHosts, graph.ObservedHosts)
	fmt.Fprintf(a.stdout, "  Nodes:      %d (%s)\n", len(graph.Nodes), cryptoNodeCounts(graph.NodeCounts))
	fmt.Fprintf(a.stdout, "  Edges:      %d\n", len(graph.Edges))
	fmt.Fprintf(a.stdout, "  KEX ready:        %s\n", formatPQCMetric(graph.KEXReady))
	fmt.Fprintf(a.stdout, "  Signatures:       %s\n", formatPQCMetric(graph.SignatureReady))
	fmt.Fprintf(a.stdout, "  Libraries:        %s\n", formatPQCMetric(graph.LibraryReady))
	fmt.Fprintf(a.stdout, "  Protocol:         %s\n", formatPQCMetric(graph.ProtocolReady))
	fmt.Fprintln(a.stdout)
	rows := make([][]string, 0, len(graph.Hosts))
	for _, h := range graph.Hosts {
		hostname := h.Hostname
		if hostname == "" {
			hostname = h.HostID
		}
		rows = append(rows, []string{
			hostname,
			formatPQCReady(h.KEXReady),
			formatPQCReady(h.SignatureReady),
			formatPQCReady(h.LibraryReady),
			formatPQCReady(h.ProtocolReady),
			opsYesNo(h.FIPSEnabled),
			orDash(h.CryptoPolicy),
			strconv.Itoa(h.LoadedLibCount),
			strconv.Itoa(h.TrustAnchorCount),
		})
	}
	writeTable(a.stdout, []string{"HOST", "KEX", "SIGNATURES", "LIBRARIES", "PROTOCOL", "FIPS", "POLICY", "LIBS", "TRUST CAs"}, rows)
	return 0
}

func cryptoNodeCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ", ")
}

func (a *cliApp) cmdCryptoPlan(args []string, g globalFlags) int {
	p := a.newParser("crypto plan", &g)
	policyFlag := p.fs.String("policy", compliance.CryptoPolicyCNSA20, "migration policy (cnsa_2_0, nist_ir_8547, eu_dora)")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog crypto plan [--policy cnsa_2_0|nist_ir_8547|eu_dora] [--tag k=v] [--json]")
	}
	policyID := strings.TrimSpace(*policyFlag)
	if !compliance.ValidCryptoPolicyID(policyID) {
		return a.usagef("invalid policy %q (want cnsa_2_0, nist_ir_8547, or eu_dora)", policyID)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	plan, err := c.CryptoPlan(context.Background(), policyID, tagFilters...)
	if err != nil {
		return a.errf("crypto plan: %v", err)
	}
	if g.JSON {
		return a.emitJSON(plan, "encode crypto plan")
	}
	info := plan.Policy
	fmt.Fprintf(a.stdout, "Policy:      %s (%s) %s\n", info.Name, info.ID, info.Version)
	if strings.TrimSpace(info.Timeline) != "" {
		fmt.Fprintf(a.stdout, "Timeline:    %s\n", info.Timeline)
	}
	if strings.TrimSpace(info.Description) != "" {
		fmt.Fprintf(a.stdout, "Description: %s\n", info.Description)
	}
	fmt.Fprintln(a.stdout)
	fmt.Fprintf(a.stdout, "Fleet: total=%d compliant=%d non_compliant=%d unknown=%d\n",
		plan.TotalHosts, plan.CompliantHosts, plan.NonCompliant, plan.UnknownHosts)
	fmt.Fprintf(a.stdout, "Gaps:  critical=%d high=%d medium=%d low=%d\n",
		plan.CriticalCount, plan.HighCount, plan.MediumCount, plan.LowCount)
	fmt.Fprintln(a.stdout)
	rows := make([][]string, 0, len(plan.Hosts))
	for _, item := range plan.Hosts {
		hostname := item.Hostname
		if hostname == "" {
			hostname = item.HostID
		}
		top := "-"
		if len(item.RemediationSteps) > 0 {
			top = truncateText(item.RemediationSteps[0], 72)
		}
		rows = append(rows, []string{
			strconv.Itoa(item.Rank),
			hostname,
			item.Urgency,
			strconv.Itoa(item.UrgencyScore),
			orDash(item.ExposureState),
			cryptoPolicyCompliant(item.PolicyCompliant),
			strconv.Itoa(len(item.Gaps)),
			top,
		})
	}
	writeTable(a.stdout, []string{"RANK", "HOST", "URGENCY", "SCORE", "EXPOSURE", "COMPLIANT", "GAPS", "TOP REMEDIATION"}, rows)
	return 0
}

func cryptoPolicyCompliant(v *bool) string {
	if v == nil {
		return "unknown"
	}
	if *v {
		return "yes"
	}
	return "no"
}

func formatPQCReady(v *bool) string {
	if v == nil {
		return "unknown"
	}
	if *v {
		return "yes"
	}
	return "no"
}

func formatHostPQCBasis(h models.HostCryptoSummary) string {
	var parts []string
	if v := strings.TrimSpace(h.KEXBasis); v != "" {
		parts = append(parts, "kex="+v)
	}
	if v := strings.TrimSpace(h.SignatureBasis); v != "" {
		parts = append(parts, "sig="+v)
	}
	if v := strings.TrimSpace(h.LibraryBasis); v != "" {
		parts = append(parts, "lib="+v)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

func formatPQCMetric(m models.PQCMetric) string {
	if m.Pct != nil {
		if m.Unknown > 0 {
			return fmt.Sprintf("%.1f%% (%d/%d hosts, %d unknown)", *m.Pct, m.Ready, m.Assessed, m.Unknown)
		}
		return fmt.Sprintf("%.1f%% (%d/%d hosts)", *m.Pct, m.Ready, m.Assessed)
	}
	if m.Unknown > 0 {
		return fmt.Sprintf("n/a (0 assessed, %d unknown)", m.Unknown)
	}
	return "n/a (0 assessed)"
}

func cryptoVersionSummary(counts map[string]int) string {
	if len(counts) == 0 {
		return "-"
	}
	versions := make([]string, 0, len(counts))
	for version := range counts {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	parts := make([]string, 0, len(versions))
	for _, version := range versions {
		parts = append(parts, fmt.Sprintf("%s=%d", version, counts[version]))
	}
	return strings.Join(parts, ", ")
}

func cryptoIssues(ep models.CryptoEndpointSummary) string {
	var issues []string
	if ep.LegacyTLS {
		issues = append(issues, "legacy TLS")
	}
	if ep.WeakKey {
		issues = append(issues, "weak key")
	}
	if ep.Expired {
		issues = append(issues, "expired")
	}
	if len(issues) == 0 {
		return "-"
	}
	return strings.Join(issues, ", ")
}

func orDash(s string) string {
	if v := strings.TrimSpace(s); v != "" {
		return v
	}
	return "-"
}
