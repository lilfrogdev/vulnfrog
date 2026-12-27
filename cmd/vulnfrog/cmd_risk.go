package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const entMaxOpenVEXBytes = 2 << 20

func (a *cliApp) cmdRisk(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return a.cmdRiskList(args[1:], g)
		case "accept":
			return a.cmdRiskAccept(args[1:], g)
		case "revoke":
			return a.cmdRiskRevoke(args[1:], g)
		case "vex":
			return a.cmdRiskVEX(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, "usage: vulnfrog risk <list|accept|revoke|vex> [flags]")
			return 0
		}
	}
	fmt.Fprintln(a.stderr, "usage: vulnfrog risk <list|accept|revoke|vex> [flags]")
	return 2
}

func (a *cliApp) cmdRiskList(args []string, g globalFlags) int {
	p := a.newParser("risk list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog risk list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	acceptances, err := c.ListRiskAcceptances(context.Background())
	if err != nil {
		return a.errf("risk list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"risk_acceptances": acceptances}, "risk acceptances"); done {
		return code
	}
	rows := make([][]string, 0, len(acceptances))
	for _, ra := range acceptances {
		rows = append(rows, []string{
			ra.ID,
			string(ra.TargetType),
			ra.TargetValue,
			ra.Owner,
			string(ra.Status),
			ra.VEXStatus,
			opsTime(ra.ExpiresAt),
			truncateText(ra.Justification, 60),
		})
	}
	writeTable(a.stdout, []string{"ID", "TARGET TYPE", "TARGET", "OWNER", "STATUS", "VEX STATUS", "EXPIRES", "JUSTIFICATION"}, rows)
	return 0
}

func (a *cliApp) cmdRiskAccept(args []string, g globalFlags) int {
	p := a.newParser("risk accept", &g)
	targetType := p.fs.String("target-type", "", "target type (finding, cve, fingerprint)")
	target := p.fs.String("target", "", "target value")
	owner := p.fs.String("owner", "", "risk acceptance owner")
	justCode := p.fs.String("justification-code", "", "justification code")
	justification := p.fs.String("justification", "", "justification text")
	expiresAt := p.fs.String("expires-at", "", "expiry timestamp (RFC3339)")
	hostID := p.fs.String("host-id", "", "host ID")
	vexStatus := p.fs.String("vex-status", "not_affected", "OpenVEX status (not_affected, affected, under_investigation)")
	impact := p.fs.String("impact", "", "impact statement")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog risk accept --target-type <finding|cve|fingerprint> --target <value> --owner <owner> [--justification-code <code>] --justification <text> --expires-at <rfc3339> [--host-id <id>] [--vex-status not_affected|affected|under_investigation] [--impact <text>] [--json]")
	}
	tt := models.RiskAcceptanceTargetType(strings.ToLower(strings.TrimSpace(*targetType)))
	switch tt {
	case models.RiskAcceptanceTargetFinding, models.RiskAcceptanceTargetCVE, models.RiskAcceptanceTargetFingerprint:
	default:
		return a.usagef("invalid --target-type %q (valid: finding, cve, fingerprint)", *targetType)
	}
	targetVal := strings.TrimSpace(*target)
	if targetVal == "" {
		return a.usagef("--target is required")
	}
	ownerVal := strings.TrimSpace(*owner)
	if ownerVal == "" {
		return a.usagef("--owner is required")
	}
	statusVal := strings.ToLower(strings.TrimSpace(*vexStatus))
	switch statusVal {
	case "not_affected", "affected", "under_investigation":
	default:
		return a.usagef("invalid --vex-status %q (valid: not_affected, affected, under_investigation)", *vexStatus)
	}
	codeVal := strings.TrimSpace(*justCode)
	impactVal := strings.TrimSpace(*impact)
	if statusVal == "not_affected" && codeVal == "" && impactVal == "" {
		return a.usagef("--vex-status not_affected requires --justification-code or --impact")
	}
	justVal := strings.TrimSpace(*justification)
	if justVal == "" {
		return a.usagef("--justification is required")
	}
	expiresRaw := strings.TrimSpace(*expiresAt)
	if expiresRaw == "" {
		return a.usagef("--expires-at is required")
	}
	expiresTime, err := time.Parse(time.RFC3339, expiresRaw)
	if err != nil {
		return a.usagef("invalid --expires-at %q: must be RFC3339", *expiresAt)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ra, err := c.CreateRiskAcceptance(context.Background(), RiskAcceptanceCreateRequest{
		TargetType:        tt,
		TargetValue:       targetVal,
		HostID:            strings.TrimSpace(*hostID),
		Owner:             ownerVal,
		JustificationCode: codeVal,
		Justification:     justVal,
		VEXStatus:         statusVal,
		ImpactStatement:   impactVal,
		ExpiresAt:         expiresTime.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return a.errf("risk accept: %v", err)
	}
	if code, done := writeJSONField(a, g, ra, "risk acceptance"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "Risk acceptance created")
	fmt.Fprintf(a.stdout, "  ID: %s\n  Target: %s:%s\n  Owner: %s\n  Status: %s\n  Expires: %s\n",
		ra.ID, ra.TargetType, ra.TargetValue, ra.Owner, ra.Status, opsTime(ra.ExpiresAt))
	return 0
}

func (a *cliApp) cmdRiskRevoke(args []string, g globalFlags) int {
	p := a.newParser("risk revoke", &g)
	reason := p.fs.String("reason", "", "revocation reason")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog risk revoke <acceptance-id> --reason <text> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	reasonVal := strings.TrimSpace(*reason)
	if reasonVal == "" {
		return a.usagef("--reason is required")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ra, err := c.RevokeRiskAcceptance(context.Background(), id, reasonVal)
	if err != nil {
		return a.errf("risk revoke: %v", err)
	}
	if code, done := writeJSONField(a, g, ra, "risk acceptance"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Revoked risk acceptance %s\n", id)
	return 0
}

func (a *cliApp) cmdRiskVEX(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog risk vex <export|import> [flags]")
		return 2
	}
	switch args[0] {
	case "export":
		return a.cmdRiskVEXExport(args[1:], g)
	case "import":
		return a.cmdRiskVEXImport(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog risk vex <export|import> [flags]")
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog risk vex <export|import> [flags]")
		return 2
	}
}

func (a *cliApp) cmdRiskVEXExport(args []string, g globalFlags) int {
	p := a.newParser("risk vex export", &g)
	out := p.fs.String("out", "", "write OpenVEX JSON to a file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog risk vex export [--out <file>] [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	data, err := c.ExportOpenVEX(context.Background())
	if err != nil {
		return a.errf("risk vex export: %v", err)
	}
	outPath := strings.TrimSpace(*out)
	if outPath == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := writeFileAtomic(outPath, data, 0o600); err != nil {
		return a.errf("write %s: %v", outPath, err)
	}
	if code, done := writeJSONField(a, g, map[string]any{
		"ok":    true,
		"out":   outPath,
		"bytes": len(data),
	}, "OpenVEX export confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Wrote OpenVEX document to %s (%s)\n", outPath, formatBytes(int64(len(data))))
	return 0
}

func (a *cliApp) cmdRiskVEXImport(args []string, g globalFlags) int {
	p := a.newParser("risk vex import", &g)
	filePath := p.fs.String("file", "", "OpenVEX JSON document file")
	owner := p.fs.String("owner", "", "risk acceptance owner")
	expiresAt := p.fs.String("expires-at", "", "expiry timestamp (RFC3339)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog risk vex import --file <path> --owner <owner> --expires-at <rfc3339> [--json]")
	}
	pathVal := strings.TrimSpace(*filePath)
	if pathVal == "" {
		return a.usagef("--file is required")
	}
	ownerVal := strings.TrimSpace(*owner)
	if ownerVal == "" {
		return a.usagef("--owner is required")
	}
	expiresRaw := strings.TrimSpace(*expiresAt)
	if expiresRaw == "" {
		return a.usagef("--expires-at is required")
	}
	expiresTime, err := time.Parse(time.RFC3339, expiresRaw)
	if err != nil {
		return a.usagef("invalid --expires-at %q: must be RFC3339", *expiresAt)
	}
	raw, err := readBoundedRegularFile(pathVal, entMaxOpenVEXBytes)
	if err != nil {
		return a.errf("read %s: %v", pathVal, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return a.errf("OpenVEX file %s is not a valid JSON object", pathVal)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.ImportOpenVEX(context.Background(), OpenVEXImportRequest{
		Owner:     ownerVal,
		ExpiresAt: expiresTime.UTC().Format(time.RFC3339),
		Document:  json.RawMessage(trimmed),
	})
	if err != nil {
		return a.errf("risk vex import: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "OpenVEX import result"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Imported %d risk acceptance(s)\n", resp.Imported)
	for _, ra := range resp.RiskAcceptances {
		fmt.Fprintf(a.stdout, "  %s %s:%s\n", ra.ID, ra.TargetType, ra.TargetValue)
	}
	return 0
}
