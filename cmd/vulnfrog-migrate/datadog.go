package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type datadogOutput struct {
	Format      string   `json:"format"`
	DryRun      bool     `json:"dry_run"`
	Input       string   `json:"input"`
	Out         string   `json:"out,omitempty"`
	Parsed      int      `json:"parsed"`
	ParseErrors int      `json:"parse_errors"`
	Warnings    []string `json:"warnings,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	*ingest.DatadogImportStats
}

type datadogWriter struct {
	path    string
	tmpName string
	tmp     *os.File
	bw      *bufio.Writer
	enc     *json.Encoder
	done    bool
}

func newDatadogWriter(path string) (*datadogWriter, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("output path is required")
	}
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", clean)
	}
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriterSize(tmp, 64<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	return &datadogWriter{path: clean, tmpName: tmp.Name(), tmp: tmp, bw: bw, enc: enc}, nil
}

func (w *datadogWriter) writeBatch(batch []models.SecurityLogEvent) error {
	for i := range batch {
		if err := w.enc.Encode(batch[i]); err != nil {
			return err
		}
	}
	return nil
}

func (w *datadogWriter) commit() error {
	if w == nil || w.done {
		return nil
	}
	if err := w.bw.Flush(); err != nil {
		w.abort()
		return err
	}
	if err := w.tmp.Chmod(0o600); err != nil {
		w.abort()
		return err
	}
	if err := w.tmp.Close(); err != nil {
		w.done = true
		_ = os.Remove(w.tmpName)
		return err
	}
	w.done = true
	if err := os.Rename(w.tmpName, w.path); err != nil {
		_ = os.Remove(w.tmpName)
		return err
	}
	return nil
}

func (w *datadogWriter) abort() {
	if w == nil || w.done {
		return
	}
	_ = w.tmp.Close()
	_ = os.Remove(w.tmpName)
	w.done = true
}

func resolvePathForCompare(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	cur := abs
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func validateDatadogOutPath(inputPath, outPath string, inputIsDir bool) error {
	inReal, err := resolvePathForCompare(inputPath)
	if err != nil {
		return fmt.Errorf("resolve --input: %w", err)
	}
	outReal, err := resolvePathForCompare(outPath)
	if err != nil {
		return fmt.Errorf("resolve --out: %w", err)
	}
	inInfo, inStatErr := os.Stat(inReal)
	if outReal == inReal {
		return errors.New("--out must not be the same path as --input")
	}
	if inStatErr == nil {
		if outInfo, err := os.Stat(outReal); err == nil && os.SameFile(inInfo, outInfo) {
			return errors.New("--out must not be the same path as --input")
		}
	}
	if inputIsDir {
		if inStatErr == nil {
			var outAncestors []os.FileInfo
			for cur := outReal; ; {
				if curInfo, err := os.Stat(cur); err == nil {
					if os.SameFile(inInfo, curInfo) {
						return errors.New("--out must not be inside --input directory")
					}
					outAncestors = append(outAncestors, curInfo)
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
			if len(outAncestors) > 0 {
				var nestedMatch bool
				if err := filepath.WalkDir(inReal, func(p string, d os.DirEntry, walkErr error) error {
					if walkErr != nil {
						return walkErr
					}
					if !d.IsDir() {
						return nil
					}
					info, err := os.Stat(p)
					if err != nil {
						return err
					}
					for _, anc := range outAncestors {
						if os.SameFile(info, anc) {
							nestedMatch = true
							return filepath.SkipAll
						}
					}
					return nil
				}); err != nil {
					return fmt.Errorf("inspect --input directory: %w", err)
				}
				if nestedMatch {
					return errors.New("--out must not be inside --input directory")
				}
			}
		}
		rel, err := filepath.Rel(inReal, outReal)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("--out must not be inside --input directory")
		}
	}
	return nil
}

func (a *migratorApp) cmdDatadog(args []string) int {
	fs := flag.NewFlagSet("vulnfrog-migrate datadog", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	input := fs.String("input", "", "Datadog S3 log archive file or directory")
	hostID := fs.String("host", "", "host ID to attribute migrated events to")
	hostname := fs.String("hostname", "", "hostname to attribute migrated events to")
	source := fs.String("source", "", "log source label")
	outPath := fs.String("out", "", "write normalized VulnFrog JSONL to path")
	dryRun := fs.Bool("dry-run", false, "parse and validate locally without writing --out")
	jsonFlag := fs.Bool("json", false, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || strings.TrimSpace(*input) == "" {
		return a.usagef("usage: vulnfrog-migrate datadog --input path-or-dir [--host id] [--hostname name] [--source src] [--out path] [--dry-run] [--json]")
	}
	cleanInput := strings.TrimSpace(*input)
	if cleanInput == "-" {
		return a.usagef("--input requires a file or directory path, not stdin")
	}
	cleanOut := strings.TrimSpace(*outPath)
	if cleanOut != "" && *dryRun {
		return a.usagef("--out cannot be combined with --dry-run")
	}
	if strings.TrimSpace(*source) != "" && ingest.IsReservedSource(*source) {
		return a.errf("datadog: reserved log source %q", *source)
	}
	info, err := os.Lstat(cleanInput)
	if err != nil {
		return a.errf("%v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return a.errf("refusing symlink %q", cleanInput)
	}
	if cleanOut != "" && !*dryRun {
		if err := validateDatadogOutPath(cleanInput, cleanOut, info.IsDir()); err != nil {
			return a.usagef("%v", err)
		}
	}
	var src ingest.ArchiveSource
	switch {
	case info.IsDir():
		src = ingest.LocalDirArchiveSource{Dir: cleanInput}
	case info.Mode().IsRegular():
		src = ingest.LocalFileArchiveSource{Path: cleanInput}
	default:
		return a.errf("%q must be a regular file or directory", cleanInput)
	}
	opts := ingest.DatadogImportOptions{
		ParseOptions: ingest.ParseOptions{
			Now:           time.Now().UTC(),
			DefaultHostID: strings.TrimSpace(*hostID),
			DefaultHost:   strings.TrimSpace(*hostname),
			DefaultSource: strings.TrimSpace(*source),
		},
		DryRun:    *dryRun,
		BatchSize: 500,
	}
	var writer *datadogWriter
	var emit func([]models.SecurityLogEvent) error
	if cleanOut != "" && !*dryRun {
		writer, err = newDatadogWriter(cleanOut)
		if err != nil {
			return a.errf("open --out: %v", err)
		}
		emit = writer.writeBatch
	}
	stats, importErr := ingest.ImportDatadogArchive(context.Background(), src, opts, emit)
	var writtenOut string
	if writer != nil {
		if importErr == nil {
			if err := writer.commit(); err != nil {
				importErr = fmt.Errorf("write --out: %w", err)
			} else {
				writtenOut = writer.path
			}
		} else {
			writer.abort()
		}
	}
	statsCopy := stats
	out := datadogOutput{
		Format:             string(ingest.FormatDatadogS3),
		DryRun:             *dryRun,
		Input:              cleanInput,
		Out:                writtenOut,
		Parsed:             stats.EventsParsed,
		ParseErrors:        stats.ParseErrors,
		Warnings:           stats.Warnings,
		Truncated:          stats.Truncated,
		DatadogImportStats: &statsCopy,
	}
	if *jsonFlag {
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("encode datadog import: %v", err)
		}
	} else {
		fmt.Fprintf(a.stdout, "format: %s\ndry_run: %t\nparsed: %d\nparse_errors: %d\n", out.Format, out.DryRun, out.Parsed, out.ParseErrors)
		for _, w := range out.Warnings {
			fmt.Fprintf(a.stdout, "warning: %s\n", sanitizeLine(w))
		}
		if out.Truncated {
			fmt.Fprintln(a.stdout, "truncated: true")
		}
		s := out.DatadogImportStats
		fmt.Fprintf(a.stdout, "files_scanned: %d\nfiles_failed: %d\ncompressed_bytes: %d\ndecompressed_bytes: %d\nlines_read: %d\nevents_parsed: %d\nevents_emitted: %d\nduplicates_skipped: %d\ndedupe_capped: %t\ntruncated_reason: %s\n",
			s.FilesScanned, s.FilesFailed, s.CompressedBytes, s.DecompressedBytes, s.LinesRead, s.EventsParsed, s.EventsEmitted,
			s.DuplicatesSkipped, s.DedupeCapped, sanitizeLine(s.TruncatedReason))
		if writtenOut != "" {
			fmt.Fprintf(a.stdout, "wrote: %s\n", sanitizeLine(writtenOut))
		}
	}
	if importErr != nil {
		return a.errf("datadog import failed: %v", importErr)
	}
	return 0
}
