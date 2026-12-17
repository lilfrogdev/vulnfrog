package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdAudit(args []string, g globalFlags) int {
	if len(args) > 0 && args[0] == "verify" {
		return a.cmdAuditVerify(args[1:], g)
	}
	p := a.newParser("audit", &g)
	action := p.fs.String("action", "", "filter by audit action")
	actor := p.fs.String("actor", "", "filter by actor")
	q := p.fs.String("q", "", "free-text search")
	since := p.fs.String("since", "", "time window (e.g. 24h, 7d, RFC3339)")
	cursor := p.fs.String("cursor", "", "continue from a previous page")
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog audit [verify] [--action a] [--actor who] [--q text] [--since dur] [--limit n] [--cursor token]")
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.QueryAuditLog(context.Background(), *action, *actor, *q, *since, *limit, *cursor)
	if err != nil {
		return a.errf("query audit log: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode audit log: %v", err)
		}
		return 0
	}

	a.warnLogSearch("log search", res.Partial, res.Truncated, res.Warnings, res.NextCursor)
	rows := make([][]string, 0, len(res.Events))
	for _, ev := range res.Events {
		rows = append(rows, []string{
			opsTime(ev.Timestamp),
			orDash(ev.Category),
			orDash(ev.Actor),
			orDash(ev.Fields["transport"]),
			auditResource(ev),
			orDash(ev.Fields["outcome"]),
			truncateText(ev.Message, 80),
		})
	}
	writeTable(a.stdout, []string{"TIME", "ACTION", "ACTOR", "TRANSPORT", "RESOURCE", "OUTCOME", "MESSAGE"}, rows)
	fmt.Fprintf(a.stdout, "Audit events: %d (total %d)\n", len(res.Events), res.Total)
	return 0
}

func (a *cliApp) cmdAuditVerify(args []string, g globalFlags) int {
	p := a.newParser("audit verify", &g)
	checkpoint := p.fs.String("checkpoint", "", "anchor checkpoint (<seq>:<hash>, <workspace_id>:<seq>:<hash>, or JSON file)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog audit verify [--checkpoint seq:hash|ws:seq:hash|file.json]")
	}
	checkpointSet := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "checkpoint" {
			checkpointSet = true
		}
	})
	if checkpointSet && strings.TrimSpace(*checkpoint) == "" {
		return a.usagef("--checkpoint must not be empty")
	}
	cpArg, err := resolveCheckpointFlag(*checkpoint)
	if err != nil {
		return a.usagef("invalid --checkpoint: %v", err)
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.VerifyAuditLog(context.Background(), cpArg)
	if err != nil {
		return a.errf("verify audit log: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode audit verify: %v", err)
		}
		return auditVerifyExitCode(res, checkpointSet)
	}

	fmt.Fprintf(a.stdout, "Status: %s\n", orDash(res.Status))
	fmt.Fprintf(a.stdout, "Workspace: %s\n", orDash(res.WorkspaceID))
	fmt.Fprintf(a.stdout, "Driver: %s\n", orDash(res.LogDriver))
	fmt.Fprintf(a.stdout, "Head seq: %d\n", res.HeadSeq)
	fmt.Fprintf(a.stdout, "Verified: %d\n", res.VerifiedCount)
	fmt.Fprintf(a.stdout, "Pending delivery: %d\n", res.PendingDeliveryCount)
	fmt.Fprintf(a.stdout, "Dead-letter: %d\n", res.DeadLetterCount)
	fmt.Fprintf(a.stdout, "Pruned: %d\n", res.PrunedCount)
	fmt.Fprintf(a.stdout, "Legacy unverified: %d\n", res.LegacyUnverifiedCount)
	if cp := audit.FormatCheckpoint(res.Checkpoint); cp != "" {
		fmt.Fprintf(a.stdout, "Checkpoint: %s\n", cp)
	}
	if res.CheckpointVerified != nil {
		fmt.Fprintf(a.stdout, "Checkpoint verified: %t\n", *res.CheckpointVerified)
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintln(a.stdout, "Warnings:")
		for _, w := range res.Warnings {
			fmt.Fprintf(a.stdout, "  - %s\n", w)
		}
	}
	if len(res.Issues) > 0 {
		rows := make([][]string, 0, len(res.Issues))
		for _, issue := range res.Issues {
			seq := "-"
			if issue.Seq > 0 {
				seq = fmt.Sprintf("%d", issue.Seq)
			}
			rows = append(rows, []string{
				orDash(issue.Kind),
				seq,
				orDash(issue.EventID),
				issue.Detail,
			})
		}
		writeTable(a.stdout, []string{"ISSUE", "SEQ", "EVENT", "DETAIL"}, rows)
	}
	return auditVerifyExitCode(res, checkpointSet)
}

func auditVerifyExitCode(res models.AuditVerifyResult, checkpointRequired bool) int {
	if !res.Valid {
		return 1
	}
	if checkpointRequired && (res.CheckpointVerified == nil || !*res.CheckpointVerified) {
		return 1
	}
	return 0
}

func resolveCheckpointFlag(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	var data []byte
	if strings.HasPrefix(trimmed, "{") {
		data = []byte(trimmed)
	} else if info, err := os.Stat(trimmed); err == nil && info.Mode().IsRegular() {
		fileData, err := os.ReadFile(trimmed)
		if err != nil {
			return "", err
		}
		data = fileData
	}
	if data != nil {
		var payload struct {
			WorkspaceID string                  `json:"workspace_id"`
			Seq         int64                   `json:"seq"`
			HeadHash    string                  `json:"head_hash"`
			Checkpoint  *models.AuditCheckpoint `json:"checkpoint"`
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			return "", fmt.Errorf("decode checkpoint JSON: %w", err)
		}
		cp := models.AuditCheckpoint{WorkspaceID: payload.WorkspaceID, Seq: payload.Seq, HeadHash: payload.HeadHash}
		if payload.Checkpoint != nil && (payload.Checkpoint.Seq > 0 || payload.Checkpoint.HeadHash != "") {
			cp = *payload.Checkpoint
		}
		formatted := audit.FormatCheckpoint(cp)
		if formatted == "" {
			return "", fmt.Errorf("checkpoint JSON is missing seq or head_hash")
		}
		return formatted, nil
	}
	cp, err := audit.ParseCheckpoint(trimmed)
	if err != nil {
		return "", err
	}
	return audit.FormatCheckpoint(cp), nil
}

func auditResource(ev models.SecurityLogEvent) string {
	resourceType := strings.TrimSpace(ev.Fields["resource_type"])
	resourceID := strings.TrimSpace(ev.Fields["resource_id"])
	switch {
	case resourceType != "" && resourceID != "":
		return resourceType + "/" + resourceID
	case resourceID != "":
		return resourceID
	case resourceType != "":
		return resourceType
	default:
		return "-"
	}
}
