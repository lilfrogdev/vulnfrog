package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
)

func (a *cliApp) cmdCases(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printCasesUsage(a.stdout)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "help", "-h", "--help":
		a.printCasesUsage(a.stdout)
		return 0
	case "list":
		return a.cmdCasesList(args[1:], g)
	case "show":
		return a.cmdCasesShow(args[1:], g)
	case "ack", "acknowledge":
		return a.cmdCasesAck(args[1:], g)
	case "resolve":
		return a.cmdCasesResolve(args[1:], g)
	case "accept-risk":
		return a.cmdCasesAcceptRisk(args[1:], g)
	case "link-change":
		return a.cmdCasesLinkChange(args[1:], g)
	case "proofs", "proof":
		return a.cmdCasesProofs(args[1:], g)
	case "verify-proof":
		return a.cmdCasesVerifyProof(args[1:], g)
	default:
		fmt.Fprintf(a.stderr, "vulnfrog cases: unknown subcommand %q\n", args[0])
		a.printCasesUsage(a.stderr)
		return 2
	}
}

func (a *cliApp) printCasesUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog cases <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  list           list remediation cases")
	fmt.Fprintln(w, "  show <id>      show case metadata, findings, changes, proofs, and attack paths")
	fmt.Fprintln(w, "  ack <id>       acknowledge a case")
	fmt.Fprintln(w, "  resolve <id>   manually resolve a case")
	fmt.Fprintln(w, "  accept-risk    accept case risk until a deadline")
	fmt.Fprintln(w, "  link-change    link a commit, pull request, or deployment to a case")
	fmt.Fprintln(w, "  proofs <id>    list signed verification proofs and offline envelopes")
	fmt.Fprintln(w, "  verify-proof   verify a proof envelope offline against a public key")
}

func (a *cliApp) cmdMaintenance(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printMaintenanceUsage(a.stdout)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "help", "-h", "--help":
		a.printMaintenanceUsage(a.stdout)
		return 0
	case "list":
		return a.cmdMaintenanceList(args[1:], g)
	case "create":
		return a.cmdMaintenanceCreate(args[1:], g)
	case "cancel", "delete":
		return a.cmdMaintenanceCancel(args[1:], g)
	default:
		fmt.Fprintf(a.stderr, "vulnfrog maintenance: unknown subcommand %q\n", args[0])
		a.printMaintenanceUsage(a.stderr)
		return 2
	}
}

func (a *cliApp) printMaintenanceUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog maintenance <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  list           list maintenance windows")
	fmt.Fprintln(w, "  create         create a maintenance window")
	fmt.Fprintln(w, "  cancel <id>    cancel a maintenance window")
	fmt.Fprintln(w, "  delete <id>    alias for cancel")
}

func (a *cliApp) newCommandFlags(name string, g *globalFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("vulnfrog "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	// Empty defaults prevent --help/errors from echoing secret-bearing global flag values.
	fs.String("url", "", "server URL (default: config file or VULNFROG_URL)")
	fs.String("key", "", "API key (default: config file or VULNFROG_API_KEY)")
	fs.String("workspace", "", "workspace ID (default: config file or VULNFROG_WORKSPACE)")
	fs.Bool("json", false, "emit JSON instead of a table")
	return fs
}

func parseCommandFlags(fs *flag.FlagSet, args []string, g *globalFlags) ([]string, int, bool) {
	valueFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if boolFlag, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && boolFlag.IsBoolFlag() {
			return
		}
		valueFlags[f.Name] = true
	})
	flagArgs, positional := splitFlagsAndPositionals(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, 2, false
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			g.URL = f.Value.String()
		case "key":
			g.Key = f.Value.String()
		case "workspace":
			g.Workspace = f.Value.String()
		case "json":
			parsed, err := strconv.ParseBool(f.Value.String())
			if err == nil {
				g.JSON = parsed
			}
		}
	})
	return positional, 0, true
}

type repeatableFlag []string

func (r *repeatableFlag) String() string { return strings.Join(*r, ",") }

func (r *repeatableFlag) Set(value string) error {
	*r = append(*r, value)
	return nil
}

func (a *cliApp) cmdCasesList(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases list", &g)
	host := fs.String("host", "", "filter by host ID")
	state := fs.String("state", "", "filter by case state")
	kind := fs.String("kind", "", "filter by case kind")
	severity := fs.String("severity", "", "filter by severity")
	limit := fs.Int("limit", 50, "maximum cases")
	cursor := fs.String("cursor", "", "continue from a previous page")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog cases list [--host id] [--state state] [--kind kind] [--severity sev] [--limit n] [--cursor token]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hostID := strings.TrimSpace(*host)
	if hostID != "" {
		hostID, err = c.ResolveHostID(ctx, hostID)
		if err != nil {
			return a.errf("%v", err)
		}
	}
	res, err := c.ListCases(ctx, hostID, *state, *kind, *severity, *cursor, *limit)
	if err != nil {
		return a.errf("list cases: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode cases: %v", err)
		}
		return 0
	}
	rows := make([][]string, 0, len(res.Cases))
	for _, item := range res.Cases {
		hostLabel := item.Hostname
		if strings.TrimSpace(hostLabel) == "" {
			hostLabel = item.HostID
		}
		rows = append(rows, []string{
			item.ID,
			orDash(hostLabel),
			string(item.Kind),
			string(item.State),
			colorSev(item.Severity, a.useColor()),
			strconv.FormatInt(item.Version, 10),
			strconv.Itoa(item.ActiveFindingCount),
			opsTime(time.UnixMilli(item.UpdatedMs).UTC()),
		})
	}
	writeTable(a.stdout, []string{"ID", "HOST", "KIND", "STATE", "SEV", "VERSION", "ACTIVE", "UPDATED"}, rows)
	if res.NextCursor != "" {
		fmt.Fprintf(a.stdout, "Next cursor: %s\n", res.NextCursor)
	}
	return 0
}

func (a *cliApp) cmdCasesShow(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases show", &g)
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases show <case-id>")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	detail, err := c.GetCase(context.Background(), pos[0])
	if err != nil {
		return a.errf("show case: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, detail); err != nil {
			return a.errf("encode case: %v", err)
		}
		return 0
	}
	item := detail.Case
	hostLabel := item.Hostname
	if strings.TrimSpace(hostLabel) == "" {
		hostLabel = item.HostID
	}
	fmt.Fprintf(a.stdout, "Case: %s\n", item.ID)
	fmt.Fprintf(a.stdout, "Host: %s (%s)\n", orDash(hostLabel), orDash(item.HostID))
	fmt.Fprintf(a.stdout, "State: %s  Severity: %s  Kind: %s  Version: %d\n",
		item.State, item.Severity, item.Kind, item.Version)
	fmt.Fprintf(a.stdout, "Active findings: %d\n", item.ActiveFindingCount)
	fmt.Fprintf(a.stdout, "Created: %s  Updated: %s\n",
		opsTime(time.UnixMilli(item.CreatedMs).UTC()), opsTime(time.UnixMilli(item.UpdatedMs).UTC()))
	if item.AcknowledgedBy != "" {
		ackAt := "-"
		if item.AcknowledgedMs != nil {
			ackAt = opsTime(time.UnixMilli(*item.AcknowledgedMs).UTC())
		}
		fmt.Fprintf(a.stdout, "Acknowledged: %s at %s\n", item.AcknowledgedBy, ackAt)
	}
	if item.BlockedReason != "" {
		fmt.Fprintf(a.stdout, "Blocked: %s\n", item.BlockedReason)
	}
	if item.ResolutionKind != "" {
		fmt.Fprintf(a.stdout, "Resolution: %s", item.ResolutionKind)
		if item.ResolutionReason != "" {
			fmt.Fprintf(a.stdout, " (%s)", item.ResolutionReason)
		}
		fmt.Fprintln(a.stdout)
	}
	if item.AcceptedUntilMs != nil {
		fmt.Fprintf(a.stdout, "Accepted until: %s\n", opsTime(time.UnixMilli(*item.AcceptedUntilMs).UTC()))
	}
	fmt.Fprintf(a.stdout, "Target: %s\n", formatCaseTarget(item.Target))

	fmt.Fprintf(a.stdout, "\nFindings (%d):\n", len(detail.Findings))
	for _, f := range detail.Findings {
		fmt.Fprintf(a.stdout, "  - %s [%s] %s: %s (%s)\n", f.ID, f.Severity, f.Status, truncateText(f.Title, 80), f.RuleID)
	}
	fmt.Fprintf(a.stdout, "\nChanges (%d):\n", len(detail.Changes))
	for _, ch := range detail.Changes {
		fmt.Fprintf(a.stdout, "  - %s %s %s %s %s %s\n", ch.ID, ch.Phase, ch.Kind, ch.RepositoryRef, ch.ChangeRef, ch.CommitDigest)
	}
	if len(detail.Proofs) > 0 {
		fmt.Fprintf(a.stdout, "\nProofs (%d):\n", len(detail.Proofs))
		for _, pr := range detail.Proofs {
			fmt.Fprintf(a.stdout, "  - %s change=%s key=%s governance_seq=%d\n", pr.ID, pr.ChangeID, pr.SigningKeyID, pr.GovernanceSeq)
		}
	} else if len(detail.ProofIDs) > 0 {
		fmt.Fprintf(a.stdout, "\nProofs (%d):\n", len(detail.ProofIDs))
		for _, id := range detail.ProofIDs {
			fmt.Fprintf(a.stdout, "  - %s\n", id)
		}
	}
	fmt.Fprintf(a.stdout, "\nAttack paths (%d):\n", len(detail.AttackPaths))
	for _, p := range detail.AttackPaths {
		fmt.Fprintf(a.stdout, "  - %s [%s] %s\n", p.ID, p.Severity, truncateText(p.Title, 80))
	}
	return 0
}

func formatCaseTarget(t models.CaseTarget) string {
	parts := make([]string, 0, 6)
	add := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			parts = append(parts, key+"="+value)
		}
	}
	add("kind", string(t.Kind))
	add("ecosystem", t.Ecosystem)
	add("manager", t.Manager)
	add("package", t.PackageName)
	add("arch", t.Arch)
	add("image", t.ImageID)
	add("protocol", t.Protocol)
	if t.Port > 0 {
		add("port", strconv.Itoa(t.Port))
	}
	add("netns", t.NetNamespace)
	add("bind_scope", t.BindScope)
	add("ssh_family", t.SSHFamily)
	add("config_id", t.ConfigID)
	add("tls_source", t.TLSSource)
	add("tls_endpoint", t.TLSEndpoint)
	add("fingerprint", t.Fingerprint)
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func (a *cliApp) cmdCasesAck(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases ack", &g)
	expectedVersion := fs.Int64("expected-version", 0, "expected current case version")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases ack <case-id> [--expected-version n]")
	}
	versionExplicit := expectedVersionExplicit(fs)
	if versionExplicit && *expectedVersion <= 0 {
		return a.usagef("cases ack: --expected-version must be >= 1")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	version, err := resolveCaseExpectedVersion(ctx, c, pos[0], *expectedVersion)
	if err != nil {
		return a.errf("acknowledge case: %v", err)
	}
	updated, err := c.AcknowledgeCase(ctx, pos[0], version)
	if err != nil {
		return a.errf("acknowledge case: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"case": updated}); err != nil {
			return a.errf("encode case: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Acknowledged case %s (state=%s version=%d)\n", updated.ID, updated.State, updated.Version)
	return 0
}

func (a *cliApp) cmdCasesResolve(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases resolve", &g)
	kind := fs.String("kind", "", "resolution kind (manual, false_positive, mitigated, wont_fix)")
	reason := fs.String("reason", "", "resolution reason")
	expectedVersion := fs.Int64("expected-version", 0, "expected current case version")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases resolve <case-id> --kind manual|false_positive|mitigated|wont_fix --reason text [--expected-version n]")
	}
	if expectedVersionExplicit(fs) && *expectedVersion <= 0 {
		return a.usagef("cases resolve: --expected-version must be >= 1")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	version, err := resolveCaseExpectedVersion(ctx, c, pos[0], *expectedVersion)
	if err != nil {
		return a.errf("resolve case: %v", err)
	}
	updated, err := c.ResolveCase(ctx, pos[0], *kind, *reason, version)
	if err != nil {
		return a.errf("resolve case: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"case": updated}); err != nil {
			return a.errf("encode case: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Resolved case %s (resolution=%s state=%s version=%d)\n",
		updated.ID, updated.ResolutionKind, updated.State, updated.Version)
	return 0
}

func (a *cliApp) cmdCasesAcceptRisk(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases accept-risk", &g)
	reason := fs.String("reason", "", "risk acceptance reason")
	until := fs.String("until", "", "accept until RFC3339 time or duration (e.g. 7d, 24h)")
	expectedVersion := fs.Int64("expected-version", 0, "expected current case version")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases accept-risk <case-id> --reason text --until 7d|<RFC3339> [--expected-version n]")
	}
	if expectedVersionExplicit(fs) && *expectedVersion <= 0 {
		return a.usagef("cases accept-risk: --expected-version must be >= 1")
	}
	deadline, err := parseFlexibleTime(*until, time.Now().UTC())
	if err != nil {
		return a.usagef("cases accept-risk: %v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	version, err := resolveCaseExpectedVersion(ctx, c, pos[0], *expectedVersion)
	if err != nil {
		return a.errf("accept case risk: %v", err)
	}
	updated, err := c.AcceptCaseRisk(ctx, pos[0], *reason, deadline, version)
	if err != nil {
		return a.errf("accept case risk: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"case": updated}); err != nil {
			return a.errf("encode case: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Accepted risk for case %s until %s (state=%s version=%d)\n",
		updated.ID, deadline.Format(time.RFC3339), updated.State, updated.Version)
	return 0
}

func expectedVersionExplicit(fs *flag.FlagSet) bool {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expected-version" {
			explicit = true
		}
	})
	return explicit
}

func resolveCaseExpectedVersion(ctx context.Context, c *hubClient, caseID string, expectedVersion int64) (int64, error) {
	if expectedVersion > 0 {
		return expectedVersion, nil
	}
	detail, err := c.GetCase(ctx, caseID)
	if err != nil {
		return 0, fmt.Errorf("fetch current case version: %w", err)
	}
	if detail.Case.Version < 1 {
		return 0, fmt.Errorf("fetch current case version: server returned invalid version %d", detail.Case.Version)
	}
	return detail.Case.Version, nil
}

func (a *cliApp) cmdCasesLinkChange(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases link-change", &g)
	phase := fs.String("phase", "proposed", "change phase (proposed, deployed)")
	kind := fs.String("kind", "", "change kind (commit, pull_request, deployment)")
	repo := fs.String("repo", "", "repository reference")
	changeRef := fs.String("change-ref", "", "change reference")
	commit := fs.String("commit", "", "commit digest (sha1:... or sha256:...)")
	artifact := fs.String("artifact", "", "artifact digest (sha256:..., sha384:..., sha512:...)")
	expectedVersion := fs.Int64("expected-version", 0, "expected current case version")
	idempotencyKey := fs.String("idempotency-key", "", "idempotency key (generated when omitted)")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases link-change <case-id> --phase proposed|deployed --kind commit|pull_request|deployment --repo ref --change-ref ref --commit sha256:... --expected-version n [--idempotency-key key]")
	}
	if *expectedVersion <= 0 {
		return a.usagef("cases link-change: --expected-version must be >= 1")
	}
	key := strings.TrimSpace(*idempotencyKey)
	if key == "" {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return a.errf("generate idempotency key: %v", err)
		}
		key = "cli-" + hex.EncodeToString(buf)
	}
	req := LinkCaseChangeRequest{
		Phase:               *phase,
		Kind:                *kind,
		RepositoryRef:       *repo,
		ChangeRef:           *changeRef,
		CommitDigest:        *commit,
		ArtifactDigest:      *artifact,
		ExpectedCaseVersion: *expectedVersion,
		IdempotencyKey:      key,
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.LinkCaseChange(context.Background(), pos[0], key, req)
	if err != nil {
		return a.errf("link case change: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode link response: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Linked change %s to case %s (phase=%s case_version=%d idempotent=%t)\n",
		res.ChangeID, res.CaseID, res.Phase, res.CaseVersion, res.Idempotent)
	return 0
}

func (a *cliApp) cmdCasesProofs(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases proofs", &g)
	output := fs.String("output", "", "write the first proof envelope JSON to a file")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog cases proofs <case-id> [--output file]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.ListCaseProofs(context.Background(), pos[0])
	if err != nil {
		return a.errf("list case proofs: %v", err)
	}
	if outPath := strings.TrimSpace(*output); outPath != "" {
		if len(res.Envelopes) == 0 {
			return a.errf("list case proofs: case has no proof envelopes to save")
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res.Envelopes[0]); err != nil {
			return a.errf("encode proof envelope: %v", err)
		}
		if err := writeFileAtomic(outPath, buf.Bytes(), 0o600); err != nil {
			return a.errf("write proof envelope: %v", err)
		}
		if !g.JSON {
			fmt.Fprintf(a.stdout, "Wrote proof envelope to %s\n", outPath)
		}
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode proofs: %v", err)
		}
		return 0
	}
	if strings.TrimSpace(*output) != "" {
		return 0
	}
	if len(res.Envelopes) == 0 {
		fmt.Fprintln(a.stdout, "No proofs recorded for this case.")
		return 0
	}
	rows := make([][]string, 0, len(res.Envelopes))
	for i, env := range res.Envelopes {
		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			env.Schema,
			env.Algorithm,
			env.SigningKeyID,
			strconv.FormatInt(env.GovernanceSeq, 10),
			env.PayloadHash,
		})
	}
	writeTable(a.stdout, []string{"#", "SCHEMA", "ALG", "KEY ID", "GOV SEQ", "PAYLOAD HASH"}, rows)
	return 0
}

func (a *cliApp) cmdCasesVerifyProof(args []string, g globalFlags) int {
	fs := a.newCommandFlags("cases verify-proof", &g)
	proofPath := fs.String("proof", "", "proof envelope JSON file, or - for stdin")
	pubKeyPath := fs.String("pubkey", "", "P-256 public key PEM file")
	cpWorkspace := fs.String("checkpoint-workspace", "", "expected governance workspace ID")
	cpSeq := fs.Int64("checkpoint-seq", 0, "expected governance chain sequence")
	cpHash := fs.String("checkpoint-hash", "", "expected governance entry hash")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog cases verify-proof --proof file|- --pubkey pem [--checkpoint-workspace id] [--checkpoint-seq n] [--checkpoint-hash hash]")
	}
	proofFile := strings.TrimSpace(*proofPath)
	pubFile := strings.TrimSpace(*pubKeyPath)
	if proofFile == "" || pubFile == "" {
		return a.usagef("cases verify-proof: --proof and --pubkey are required")
	}
	checkpointFlagsSet := 0
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "checkpoint-workspace", "checkpoint-seq", "checkpoint-hash":
			checkpointFlagsSet++
		}
	})
	if checkpointFlagsSet > 0 {
		if checkpointFlagsSet != 3 || strings.TrimSpace(*cpWorkspace) == "" || *cpSeq < 1 || strings.TrimSpace(*cpHash) == "" {
			return a.usagef("cases verify-proof: --checkpoint-workspace, --checkpoint-seq, and --checkpoint-hash must be provided together (workspace non-empty, seq >= 1, 64-hex hash)")
		}
	}
	data, err := readProofInput(a.stdin, proofFile)
	if err != nil {
		return a.errf("verify proof: %v", err)
	}
	envelopes, err := decodeProofEnvelopes(data)
	if err != nil {
		return a.errf("verify proof: %v", err)
	}
	pub, err := proof.LoadPublicKey(pubFile)
	if err != nil {
		return a.errf("verify proof: load public key: %v", err)
	}
	var checkpoint *proof.GovernanceCheckpoint
	if checkpointFlagsSet == 3 {
		checkpoint = &proof.GovernanceCheckpoint{
			WorkspaceID: strings.TrimSpace(*cpWorkspace),
			Seq:         *cpSeq,
			EntryHash:   canonicalGovernanceHash(*cpHash),
		}
	}
	results := make([]verifyProofEnvelopeResult, 0, len(envelopes))
	for i, env := range envelopes {
		normalizedEnv := env
		normalizedEnv.GovernanceEntryHash = canonicalGovernanceHash(env.GovernanceEntryHash)
		verifyResult, verifyErr := proof.VerifyEnvelopeDetailed(normalizedEnv, pub, checkpoint)
		if verifyErr != nil {
			return a.errf("verify proof: envelope %d: %v", i+1, verifyErr)
		}
		results = append(results, verifyProofEnvelopeResult{
			Index:                     i + 1,
			CaseID:                    verifyResult.Payload.CaseID,
			ChangeID:                  verifyResult.Payload.ChangeID,
			WorkspaceID:               verifyResult.Payload.WorkspaceID,
			Result:                    verifyResult.Payload.Result,
			SigningKeyID:              env.SigningKeyID,
			GovernanceSeq:             env.GovernanceSeq,
			GovernanceEntryHash:       normalizedEnv.GovernanceEntryHash,
			SignatureVerified:         verifyResult.SignatureVerified,
			CheckpointMatched:         verifyResult.CheckpointMatched,
			GovernanceReceiptVerified: verifyResult.GovernanceReceiptVerified,
		})
	}
	signatureVerified := len(results) > 0
	checkpointMatched := checkpoint != nil && len(results) > 0
	governanceReceiptVerified := len(results) > 0
	for _, r := range results {
		signatureVerified = signatureVerified && r.SignatureVerified
		checkpointMatched = checkpointMatched && r.CheckpointMatched
		governanceReceiptVerified = governanceReceiptVerified && r.GovernanceReceiptVerified
	}
	if g.JSON {
		out := struct {
			Status                    string                      `json:"status"`
			Count                     int                         `json:"count"`
			CaseIDs                   []string                    `json:"case_ids"`
			ChangeIDs                 []string                    `json:"change_ids"`
			KeyID                     string                      `json:"signing_key_id"`
			Workspaces                []string                    `json:"workspace_ids"`
			SignatureVerified         bool                        `json:"signature_verified"`
			CheckpointMatched         bool                        `json:"checkpoint_matched"`
			GovernanceReceiptVerified bool                        `json:"governance_receipt_verified"`
			Results                   []verifyProofEnvelopeResult `json:"results"`
		}{
			Status:                    "verified",
			Count:                     len(envelopes),
			KeyID:                     envelopes[0].SigningKeyID,
			SignatureVerified:         signatureVerified,
			CheckpointMatched:         checkpointMatched,
			GovernanceReceiptVerified: governanceReceiptVerified,
			Results:                   results,
		}
		for _, r := range results {
			out.CaseIDs = append(out.CaseIDs, r.CaseID)
			out.ChangeIDs = append(out.ChangeIDs, r.ChangeID)
			out.Workspaces = append(out.Workspaces, r.WorkspaceID)
		}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("encode verify result: %v", err)
		}
		return 0
	}
	fmt.Fprintln(a.stdout, "Status: signature verified (offline)")
	fmt.Fprintf(a.stdout, "Envelopes: %d\n", len(envelopes))
	fmt.Fprintf(a.stdout, "Signature verified: %t\n", signatureVerified)
	fmt.Fprintf(a.stdout, "Checkpoint matched: %t\n", checkpointMatched)
	fmt.Fprintf(a.stdout, "Governance receipt verified: %t\n", governanceReceiptVerified)
	if !governanceReceiptVerified {
		fmt.Fprintln(a.stdout, "Governance chain inclusion: not cryptographically verified (no valid governance_receipt in envelope)")
	}
	for _, r := range results {
		fmt.Fprintf(a.stdout, "  [%d] workspace=%s case=%s change=%s result=%s key_id=%s governance_seq=%d\n",
			r.Index, r.WorkspaceID, r.CaseID, r.ChangeID, r.Result, r.SigningKeyID, r.GovernanceSeq)
		fmt.Fprintf(a.stdout, "      signature_verified=%t checkpoint_matched=%t governance_receipt_verified=%t\n",
			r.SignatureVerified, r.CheckpointMatched, r.GovernanceReceiptVerified)
	}
	return 0
}

type verifyProofEnvelopeResult struct {
	Index                     int    `json:"index"`
	CaseID                    string `json:"case_id"`
	ChangeID                  string `json:"change_id"`
	WorkspaceID               string `json:"workspace_id"`
	Result                    string `json:"result"`
	SigningKeyID              string `json:"signing_key_id"`
	GovernanceSeq             int64  `json:"governance_seq"`
	GovernanceEntryHash       string `json:"governance_entry_hash,omitempty"`
	SignatureVerified         bool   `json:"signature_verified"`
	CheckpointMatched         bool   `json:"checkpoint_matched"`
	GovernanceReceiptVerified bool   `json:"governance_receipt_verified"`
}

func canonicalGovernanceHash(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(trimmed, "sha256:"); ok {
		return rest
	}
	return trimmed
}

const maxProofInputBytes = 16 << 20

func readProofInput(stdin io.Reader, path string) ([]byte, error) {
	if path == "-" {
		if stdin == nil {
			return nil, errors.New("stdin is unavailable")
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxProofInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxProofInputBytes {
			return nil, fmt.Errorf("proof input exceeds %d bytes", maxProofInputBytes)
		}
		return data, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("proof file %s must be a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxProofInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProofInputBytes {
		return nil, fmt.Errorf("proof file %s exceeds %d bytes", path, maxProofInputBytes)
	}
	return data, nil
}

func decodeProofEnvelopes(data []byte) ([]proof.OfflineEnvelope, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("proof input is empty")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("parse proof JSON: %w", err)
	}
	if envRaw, ok := raw["envelopes"]; ok {
		var envelopes []proof.OfflineEnvelope
		if err := json.Unmarshal(envRaw, &envelopes); err != nil {
			return nil, fmt.Errorf("parse proof envelopes: %w", err)
		}
		if len(envelopes) == 0 {
			return nil, errors.New("proof input contains no envelopes")
		}
		return envelopes, nil
	}
	var env proof.OfflineEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("parse proof envelope: %w", err)
	}
	return []proof.OfflineEnvelope{env}, nil
}

func parseFlexibleTime(raw string, now time.Time) (time.Time, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return time.Time{}, errors.New("time value is required")
	}
	if strings.EqualFold(value, "now") {
		return now.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC(), nil
	}
	lower := strings.ToLower(value)
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSpace(lower[:len(lower)-1]))
		if err != nil || days <= 0 {
			return time.Time{}, fmt.Errorf("invalid duration %q", raw)
		}
		return now.UTC().Add(time.Duration(days) * 24 * time.Hour), nil
	}
	d, err := time.ParseDuration(lower)
	if err != nil || d <= 0 {
		return time.Time{}, fmt.Errorf("invalid time %q (use RFC3339, now, or duration like 24h or 7d)", raw)
	}
	return now.UTC().Add(d), nil
}

func parseDayDuration(raw string) (time.Duration, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, errors.New("duration is required")
	}
	lower := strings.ToLower(value)
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSpace(lower[:len(lower)-1]))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(lower)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return d, nil
}

func (a *cliApp) cmdMaintenanceList(args []string, g globalFlags) int {
	fs := a.newCommandFlags("maintenance list", &g)
	all := fs.Bool("all", false, "include cancelled maintenance windows")
	includeCancelled := fs.Bool("include-cancelled", false, "include cancelled maintenance windows")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog maintenance list [--all|--include-cancelled]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	windows, err := c.ListMaintenanceWindows(context.Background(), *all || *includeCancelled)
	if err != nil {
		return a.errf("list maintenance windows: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"maintenance_windows": windows}); err != nil {
			return a.errf("encode maintenance windows: %v", err)
		}
		return 0
	}
	nowMs := time.Now().UTC().UnixMilli()
	rows := make([][]string, 0, len(windows))
	for _, w := range windows {
		target := w.HostID
		if w.Scope == models.MaintenanceScopeTags && len(w.Selector) > 0 {
			parts := make([]string, 0, len(w.Selector))
			for k, v := range w.Selector {
				parts = append(parts, k+"="+v)
			}
			target = strings.Join(parts, ",")
		}
		status := "scheduled"
		switch {
		case w.CancelledMs != nil:
			status = "cancelled"
		case w.StartsMs <= nowMs && nowMs <= w.EndsMs:
			status = "active"
		}
		rows = append(rows, []string{
			w.ID,
			string(w.Scope),
			orDash(target),
			opsTime(time.UnixMilli(w.StartsMs).UTC()),
			opsTime(time.UnixMilli(w.EndsMs).UTC()),
			status,
			truncateText(w.Reason, 60),
		})
	}
	writeTable(a.stdout, []string{"ID", "SCOPE", "TARGET", "STARTS", "ENDS", "STATUS", "REASON"}, rows)
	return 0
}

func (a *cliApp) cmdMaintenanceCreate(args []string, g globalFlags) int {
	fs := a.newCommandFlags("maintenance create", &g)
	scope := fs.String("scope", "workspace", "window scope (workspace, host, tags)")
	host := fs.String("host", "", "host ID for host scope")
	starts := fs.String("starts", "now", "start time (RFC3339 or now)")
	ends := fs.String("ends", "", "end time (RFC3339)")
	duration := fs.String("duration", "", "duration from start (e.g. 2h, 1d)")
	reason := fs.String("reason", "", "maintenance reason")
	var tags repeatableFlag
	fs.Var(&tags, "tag", "tag selector k=v for tags scope (repeatable)")
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog maintenance create --scope workspace|host|tags [--host id] [--tag k=v]... --starts now|<RFC3339> (--ends <RFC3339>|--duration 2h) --reason text")
	}
	startAt, err := parseFlexibleTime(*starts, time.Now().UTC())
	if err != nil {
		return a.usagef("maintenance create: invalid --starts: %v", err)
	}
	var endAt time.Time
	switch {
	case strings.TrimSpace(*ends) != "":
		endAt, err = parseFlexibleTime(*ends, time.Now().UTC())
		if err != nil {
			return a.usagef("maintenance create: invalid --ends: %v", err)
		}
	case strings.TrimSpace(*duration) != "":
		d, derr := parseDayDuration(*duration)
		if derr != nil {
			return a.usagef("maintenance create: invalid --duration: %v", derr)
		}
		endAt = startAt.Add(d)
	default:
		return a.usagef("maintenance create: --ends or --duration is required")
	}
	var selector map[string]string
	if len(tags) > 0 {
		selector = map[string]string{}
		for _, pair := range tags {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(k) == "" {
				return a.usagef("maintenance create: invalid --tag %q (expected k=v)", pair)
			}
			selector[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	req := CreateMaintenanceWindowRequest{
		Scope:    *scope,
		HostID:   *host,
		Selector: selector,
		StartsAt: &startAt,
		EndsAt:   &endAt,
		Reason:   *reason,
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	win, err := c.CreateMaintenanceWindow(context.Background(), req)
	if err != nil {
		return a.errf("create maintenance window: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"maintenance_window": win}); err != nil {
			return a.errf("encode maintenance window: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Created maintenance window %s (%s) from %s to %s\n",
		win.ID, win.Scope, time.UnixMilli(win.StartsMs).UTC().Format(time.RFC3339), time.UnixMilli(win.EndsMs).UTC().Format(time.RFC3339))
	return 0
}

func (a *cliApp) cmdMaintenanceCancel(args []string, g globalFlags) int {
	fs := a.newCommandFlags("maintenance cancel", &g)
	pos, code, ok := parseCommandFlags(fs, args, &g)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog maintenance cancel <window-id>")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.CancelMaintenanceWindow(context.Background(), pos[0]); err != nil {
		return a.errf("cancel maintenance window: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "cancelled": pos[0]}); err != nil {
			return a.errf("encode confirmation: %v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Cancelled maintenance window %s\n", pos[0])
	return 0
}
