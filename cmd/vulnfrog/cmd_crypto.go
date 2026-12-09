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
	fmt.Fprintf(a.stdout, "TLS endpoints:  %d (%d PQC)\n", res.TLSEndpointsTotal, res.TLSPQCEnabled)
	fmt.Fprintf(a.stdout, "Legacy TLS:     %d\n", res.TLSLegacyCount)
	fmt.Fprintf(a.stdout, "Weak certs:     %d\n", res.WeakCertCount)
	fmt.Fprintf(a.stdout, "SSH PQC hosts:  %d/%d\n", res.SSHPQCHosts, res.SSHTotalHosts)
	fmt.Fprintf(a.stdout, "TLS versions:   %s\n", cryptoVersionSummary(res.TLSVersionCounts))
	fmt.Fprintln(a.stdout)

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
