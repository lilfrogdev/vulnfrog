package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdCrypto(args []string, g globalFlags) int {
	if len(args) > 0 && args[0] == "cbom" {
		return a.cmdCryptoCBOM(args[1:], g)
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
