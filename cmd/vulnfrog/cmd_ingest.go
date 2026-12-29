package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	ingestCLIBatchEvents = 500
	ingestCLIBatchBytes  = 1536 * 1024
)

type ingestCLIOutput struct {
	Format      string   `json:"format"`
	DryRun      bool     `json:"dry_run"`
	Parsed      int      `json:"parsed"`
	ParseErrors int      `json:"parse_errors"`
	Warnings    []string `json:"warnings,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	*ingest.DatadogImportStats
	BatchesSucceeded   int    `json:"batches_succeeded"`
	EventsAcknowledged int    `json:"events_acknowledged"`
	FailedBatchIndex   *int   `json:"failed_batch_index,omitempty"`
	FailedBatchStatus  string `json:"failed_batch_status,omitempty"`
}

type ingestUploader struct {
	c                  *hubClient
	hostID             string
	hostname           string
	source             string
	batchesAttempted   int
	batchesSucceeded   int
	eventsAcknowledged int
	failedBatchIndex   int
	hasFailed          bool
	failedBatchStatus  string
}

func newIngestUploader(c *hubClient, hostID, hostname, source string) *ingestUploader {
	return &ingestUploader{c: c, hostID: strings.TrimSpace(hostID), hostname: strings.TrimSpace(hostname), source: strings.TrimSpace(source)}
}

func (u *ingestUploader) send(ctx context.Context, events []models.SecurityLogEvent) error {
	batches, err := splitCanonicalBatches(events, u.hostID, u.hostname, u.source)
	if err != nil {
		return err
	}
	for _, batch := range batches {
		req := IngestLogsRequest{
			Format:   string(ingest.FormatCanonical),
			Events:   batch,
			HostID:   u.hostID,
			Hostname: u.hostname,
			Source:   u.source,
		}
		idx := u.batchesAttempted
		u.batchesAttempted++
		resp, err := u.c.IngestLogs(ctx, req)
		if err != nil {
			u.failedBatchIndex = idx
			u.hasFailed = true
			u.failedBatchStatus = "indeterminate"
			return fmt.Errorf("batch %d (%d events): %w", idx, len(batch), err)
		}
		if resp.Accepted != len(batch) {
			u.failedBatchIndex = idx
			u.hasFailed = true
			u.failedBatchStatus = "indeterminate"
			return fmt.Errorf("batch %d (%d events): server accepted %d of %d events", idx, len(batch), resp.Accepted, len(batch))
		}
		u.batchesSucceeded++
		u.eventsAcknowledged += len(batch)
	}
	return nil
}

func splitCanonicalBatches(events []models.SecurityLogEvent, hostID, hostname, source string) ([][]models.SecurityLogEvent, error) {
	if len(events) == 0 {
		return nil, nil
	}
	base := IngestLogsRequest{
		Format:   string(ingest.FormatCanonical),
		Events:   []models.SecurityLogEvent{},
		HostID:   hostID,
		Hostname: hostname,
		Source:   source,
	}
	baseBytes, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	baseSize := len(baseBytes)
	sizes := make([]int, len(events))
	for i := range events {
		encoded, err := json.Marshal(events[i])
		if err != nil {
			return nil, fmt.Errorf("encode event %d: %w", i, err)
		}
		sizes[i] = len(encoded)
		if baseSize+sizes[i] > ingestCLIBatchBytes {
			return nil, fmt.Errorf("event %d exceeds %d byte ingest batch limit (%d bytes)", i, ingestCLIBatchBytes, baseSize+sizes[i])
		}
	}
	var batches [][]models.SecurityLogEvent
	var current []models.SecurityLogEvent
	currentBytes := 0
	flush := func() {
		if len(current) > 0 {
			batches = append(batches, current)
			current = nil
			currentBytes = 0
		}
	}
	for i := range events {
		newSize := baseSize + currentBytes + sizes[i] + len(current)
		if len(current) > 0 && (len(current) >= ingestCLIBatchEvents || newSize > ingestCLIBatchBytes) {
			flush()
		}
		current = append(current, events[i])
		currentBytes += sizes[i]
	}
	flush()
	return batches, nil
}

func applyUploaderStatus(out *ingestCLIOutput, up *ingestUploader) {
	if up == nil {
		return
	}
	out.BatchesSucceeded = up.batchesSucceeded
	out.EventsAcknowledged = up.eventsAcknowledged
	if up.hasFailed {
		idx := up.failedBatchIndex
		out.FailedBatchIndex = &idx
		out.FailedBatchStatus = up.failedBatchStatus
	}
}

func (a *cliApp) cmdIngest(args []string, g globalFlags) int {
	p := a.newParser("ingest", &g)
	formatFlag := p.fs.String("format", "", "log format: syslog, cef, leef, json, otlp, datadog-s3, dns, or suricata (Alderson and OpenHack presets remain gated on confirmed source-version schemas)")
	input := p.fs.String("input", "", "input file, directory, or - for stdin")
	hostID := p.fs.String("host", "", "host ID to attribute ingested events to")
	hostname := p.fs.String("hostname", "", "hostname to attribute ingested events to")
	source := p.fs.String("source", "", "log source label")
	dryRun := p.fs.Bool("dry-run", false, "parse and validate locally without sending to the server")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*formatFlag) == "" || strings.TrimSpace(*input) == "" {
		return a.usagef("usage: vulnfrog ingest --format syslog|cef|leef|json|otlp|datadog-s3|dns|suricata --input path-or-stdin [--host id] [--hostname name] [--source src] [--dry-run] [--json] (Alderson and OpenHack presets remain gated on confirmed source-version schemas)")
	}
	format, err := ingest.ParseFormat(*formatFlag)
	if err != nil || format == ingest.FormatCanonical {
		return a.usagef("unsupported --format %q (use syslog, cef, leef, json, otlp, datadog-s3, dns, or suricata)", *formatFlag)
	}
	if strings.TrimSpace(*source) != "" && ingest.IsReservedSource(*source) {
		return a.errf("ingest: reserved log source %q", *source)
	}
	if format == ingest.FormatDatadogS3 {
		return a.runDatadogIngest(g, *input, *hostID, *hostname, *source, *dryRun)
	}
	return a.runRawIngest(g, format, *input, *hostID, *hostname, *source, *dryRun)
}

func readBoundedInput(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d byte limit", limit)
	}
	return data, nil
}

func (a *cliApp) runRawIngest(g globalFlags, format ingest.Format, inputPath, hostID, hostname, source string, dryRun bool) int {
	var raw []byte
	var err error
	if inputPath == "-" {
		raw, err = readBoundedInput(a.stdin, ingest.MaxPayloadBytes)
	} else {
		info, statErr := os.Stat(inputPath)
		if statErr != nil {
			return a.errf("%v", statErr)
		}
		if info.IsDir() {
			return a.usagef("directory input requires --format datadog-s3")
		}
		raw, err = readBoundedRegularFile(inputPath, ingest.MaxPayloadBytes)
	}
	if err != nil {
		return a.errf("read input: %v", err)
	}
	res, err := ingest.Parse(format, bytes.NewReader(raw), ingest.ParseOptions{
		Now:           time.Now().UTC(),
		WorkspaceID:   strings.TrimSpace(g.Workspace),
		DefaultHost:   strings.TrimSpace(hostname),
		DefaultSource: strings.TrimSpace(source),
	})
	if err != nil {
		return a.errf("ingest %s: %v", format, err)
	}
	out := ingestCLIOutput{
		Format:      string(format),
		DryRun:      dryRun,
		Parsed:      res.Parsed,
		ParseErrors: res.ParseErrors,
		Warnings:    res.Warnings,
		Truncated:   res.Truncated,
	}
	if dryRun {
		return a.finishIngestRun(g, out, nil)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	up := newIngestUploader(c, hostID, hostname, source)
	uploadErr := up.send(context.Background(), res.Events)
	applyUploaderStatus(&out, up)
	return a.finishIngestRun(g, out, uploadErr)
}

func (a *cliApp) runDatadogIngest(g globalFlags, inputPath, hostID, hostname, source string, dryRun bool) int {
	if inputPath == "-" {
		return a.usagef("--format datadog-s3 requires a file or directory path, not stdin")
	}
	info, err := os.Stat(inputPath)
	if err != nil {
		return a.errf("%v", err)
	}
	var src ingest.ArchiveSource
	switch {
	case info.IsDir():
		src = ingest.LocalDirArchiveSource{Dir: inputPath}
	case info.Mode().IsRegular():
		src = ingest.LocalFileArchiveSource{Path: inputPath}
	default:
		return a.errf("%q must be a regular file or directory", inputPath)
	}
	var uploader *ingestUploader
	if !dryRun {
		c, _, err := a.client(g)
		if err != nil {
			return a.errf("%v", err)
		}
		uploader = newIngestUploader(c, hostID, hostname, source)
	}
	opts := ingest.DatadogImportOptions{
		ParseOptions: ingest.ParseOptions{
			Now:           time.Now().UTC(),
			WorkspaceID:   strings.TrimSpace(g.Workspace),
			DefaultHost:   strings.TrimSpace(hostname),
			DefaultSource: strings.TrimSpace(source),
		},
		DryRun:    dryRun,
		BatchSize: ingestCLIBatchEvents,
	}
	var emit func([]models.SecurityLogEvent) error
	if uploader != nil {
		emit = func(batch []models.SecurityLogEvent) error {
			return uploader.send(context.Background(), batch)
		}
	}
	stats, importErr := ingest.ImportDatadogArchive(context.Background(), src, opts, emit)
	statsCopy := stats
	out := ingestCLIOutput{
		Format:             string(ingest.FormatDatadogS3),
		DryRun:             dryRun,
		Parsed:             stats.EventsParsed,
		ParseErrors:        stats.ParseErrors,
		Warnings:           stats.Warnings,
		Truncated:          stats.Truncated,
		DatadogImportStats: &statsCopy,
	}
	applyUploaderStatus(&out, uploader)
	return a.finishIngestRun(g, out, importErr)
}

func (a *cliApp) finishIngestRun(g globalFlags, out ingestCLIOutput, runErr error) int {
	if g.JSON {
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("encode ingest result: %v", err)
		}
	} else {
		fmt.Fprintf(a.stdout, "format: %s\ndry_run: %t\nparsed: %d\nparse_errors: %d\n", out.Format, out.DryRun, out.Parsed, out.ParseErrors)
		for _, w := range out.Warnings {
			fmt.Fprintf(a.stdout, "warning: %s\n", sanitizeTerminal(w))
		}
		if out.Truncated {
			fmt.Fprintf(a.stdout, "truncated: true\n")
		}
		if out.DatadogImportStats != nil {
			s := out.DatadogImportStats
			fmt.Fprintf(a.stdout, "files_scanned: %d\nfiles_failed: %d\ncompressed_bytes: %d\ndecompressed_bytes: %d\nlines_read: %d\nevents_parsed: %d\nevents_emitted: %d\nduplicates_skipped: %d\ndedupe_capped: %t\ntruncated_reason: %s\n",
				s.FilesScanned, s.FilesFailed, s.CompressedBytes, s.DecompressedBytes, s.LinesRead, s.EventsParsed, s.EventsEmitted,
				s.DuplicatesSkipped, s.DedupeCapped, sanitizeTerminal(s.TruncatedReason))
		}
		fmt.Fprintf(a.stdout, "batches_succeeded: %d\nevents_acknowledged: %d\n", out.BatchesSucceeded, out.EventsAcknowledged)
		if out.FailedBatchIndex != nil {
			fmt.Fprintf(a.stdout, "failed_batch_index: %d\nfailed_batch_status: %s\n", *out.FailedBatchIndex, sanitizeTerminal(out.FailedBatchStatus))
		}
	}
	if runErr != nil {
		return a.errf("ingest failed: %v", runErr)
	}
	return 0
}
