package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type ArchiveObject struct {
	Key  string
	Size int64
}

type ArchiveSource interface {
	Walk(ctx context.Context, maxFiles int, fn func(ArchiveObject) error) error
	Open(ctx context.Context, key string) (io.ReadCloser, error)
}

type LocalDirArchiveSource struct {
	Dir string
}

type LocalFileArchiveSource struct {
	Path string
}

type pinnedArchiveSource interface {
	pin(ctx context.Context) (ArchiveSource, func() error, error)
}

type pinnedDirArchiveSource struct {
	root *dirRoot
}

func (s LocalDirArchiveSource) pin(ctx context.Context) (ArchiveSource, func() error, error) {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	root, err := openArchiveDirRoot(s.Dir)
	if err != nil {
		return nil, nil, err
	}
	return pinnedDirArchiveSource{root: root}, root.Close, nil
}

func (s pinnedDirArchiveSource) Walk(ctx context.Context, maxFiles int, fn func(ArchiveObject) error) error {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("ingest: nil walk callback")
	}
	if s.root == nil {
		return errors.New("ingest: archive source not pinned")
	}
	count := 0
	return walkArchiveRoot(ctx, s.root, ".", maxFiles, &count, fn)
}

func (s pinnedDirArchiveSource) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("ingest: archive key is required")
	}
	if s.root == nil {
		return nil, errors.New("ingest: archive source not pinned")
	}
	f, _, err := openRegularInRoot(s.root, key)
	if err != nil {
		return nil, err
	}
	return f, nil
}

type DatadogImportOptions struct {
	ParseOptions
	DryRun                    bool
	BatchSize                 int
	MaxFiles                  int
	MaxCompressedFileBytes    int64
	MaxDecompressedFileBytes  int64
	MaxTotalCompressedBytes   int64
	MaxTotalDecompressedBytes int64
	MaxCompressionRatio       int
	MaxTotalEvents            int
	MaxTotalParseErrors       int
	MaxDedupeEntries          int
}

type DatadogImportStats struct {
	FilesScanned      int      `json:"files_scanned"`
	FilesFailed       int      `json:"files_failed"`
	CompressedBytes   int64    `json:"compressed_bytes"`
	DecompressedBytes int64    `json:"decompressed_bytes"`
	LinesRead         int      `json:"lines_read"`
	EventsParsed      int      `json:"events_parsed"`
	EventsEmitted     int      `json:"events_emitted"`
	DuplicatesSkipped int      `json:"duplicates_skipped"`
	DedupeCapped      bool     `json:"dedupe_capped,omitempty"`
	ParseErrors       int      `json:"parse_errors"`
	DryRun            bool     `json:"dry_run"`
	Truncated         bool     `json:"truncated,omitempty"`
	TruncatedReason   string   `json:"truncated_reason,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

const (
	defaultDatadogBatchSize      = 500
	maxDatadogBatchSize          = 2000
	defaultDatadogMaxFiles       = 1000
	maxDatadogMaxFiles           = 5000
	defaultDatadogMaxCompFile    = 64 << 20
	maxDatadogMaxCompFile        = 128 << 20
	defaultDatadogMaxDecompFile  = 256 << 20
	maxDatadogMaxDecompFile      = 512 << 20
	defaultDatadogMaxTotalComp   = 512 << 20
	maxDatadogMaxTotalComp       = 1 << 30
	defaultDatadogMaxTotalDecomp = 1 << 30
	maxDatadogMaxTotalDecomp     = 2 << 30
	defaultDatadogMaxRatio       = 100
	defaultDatadogMaxEvents      = 100000
	maxDatadogMaxEvents          = 500000
	defaultDatadogMaxParseErrors = 10000
	defaultDatadogMaxDedupe      = 100000
	maxDatadogMaxDedupe          = 200000
	ratioCheckThresholdBytes     = 1 << 20
)

var errDatadogStop = errors.New("ingest: stop datadog import")

func contextOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func rejectSymlinkComponents(path string) error {
	cleaned := filepath.Clean(path)
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(cleaned)
	rem := cleaned[len(vol):]
	prefix := vol
	if strings.HasPrefix(rem, sep) {
		prefix += sep
		rem = strings.TrimLeft(rem, sep)
	}
	if rem == "" || rem == "." {
		return nil
	}
	for _, part := range strings.Split(rem, sep) {
		if part == "" || part == "." {
			continue
		}
		if prefix == "" {
			prefix = part
		} else if strings.HasSuffix(prefix, sep) {
			prefix += part
		} else {
			prefix += sep + part
		}
		info, err := os.Lstat(prefix)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("ingest: %s is a symlink", prefix)
		}
	}
	return nil
}

type rootEntryInfo struct {
	mode os.FileMode
	size int64
}

func openArchiveDirRoot(dir string) (*dirRoot, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("ingest: archive directory is required")
	}
	cleaned := filepath.Clean(dir)
	root, err := openDirRoot(cleaned)
	if err != nil {
		return nil, fmt.Errorf("ingest: archive directory %q: %w", dir, err)
	}
	return root, nil
}

func (s LocalDirArchiveSource) Walk(ctx context.Context, maxFiles int, fn func(ArchiveObject) error) error {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("ingest: nil walk callback")
	}
	root, err := openArchiveDirRoot(s.Dir)
	if err != nil {
		return err
	}
	defer root.Close()
	count := 0
	return walkArchiveRoot(ctx, root, ".", maxFiles, &count, fn)
}

func walkArchiveRoot(ctx context.Context, root *dirRoot, relDir string, maxFiles int, count *int, fn func(ArchiveObject) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dirFile, err := openDirInRoot(root, relDir)
	if err != nil {
		return err
	}
	for {
		entries, readErr := dirFile.ReadDir(128)
		if len(entries) > 1 {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				_ = dirFile.Close()
				return err
			}
			rel := entry.Name()
			if relDir != "." {
				rel = filepath.Join(relDir, entry.Name())
			}
			info, lerr := lstatInRoot(root, rel)
			if lerr != nil {
				_ = dirFile.Close()
				return lerr
			}
			if info.mode&os.ModeSymlink != 0 {
				_ = dirFile.Close()
				return fmt.Errorf("ingest: %s is a symlink", rel)
			}
			if info.mode.IsDir() {
				if err := walkArchiveRoot(ctx, root, rel, maxFiles, count, fn); err != nil {
					_ = dirFile.Close()
					return err
				}
				if maxFiles > 0 && *count > maxFiles {
					_ = dirFile.Close()
					return nil
				}
				continue
			}
			*count++
			obj := ArchiveObject{Key: rel}
			if info.mode.IsRegular() {
				obj.Size = info.size
			}
			if err := fn(obj); err != nil {
				_ = dirFile.Close()
				return err
			}
			if maxFiles > 0 && *count > maxFiles {
				_ = dirFile.Close()
				return nil
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			_ = dirFile.Close()
			return readErr
		}
		if len(entries) == 0 {
			break
		}
	}
	_ = dirFile.Close()
	return nil
}

func (s LocalDirArchiveSource) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("ingest: archive key is required")
	}
	root, err := openArchiveDirRoot(s.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, _, err := openRegularInRoot(root, key)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (s LocalFileArchiveSource) Walk(ctx context.Context, maxFiles int, fn func(ArchiveObject) error) error {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("ingest: nil walk callback")
	}
	if strings.TrimSpace(s.Path) == "" {
		return errors.New("ingest: archive path is required")
	}
	cleaned := filepath.Clean(s.Path)
	f, info, err := openRegularPathNonblock(cleaned)
	if err != nil {
		return fmt.Errorf("ingest: archive path %q: %w", s.Path, err)
	}
	_ = f.Close()
	return fn(ArchiveObject{Key: s.Path, Size: info.Size()})
}

func (s LocalFileArchiveSource) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	ctx = contextOrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(s.Path) == "" {
		return nil, errors.New("ingest: archive path is required")
	}
	cleaned := filepath.Clean(s.Path)
	f, _, err := openRegularPathNonblock(cleaned)
	if err != nil {
		return nil, fmt.Errorf("ingest: archive path %q: %w", s.Path, err)
	}
	return f, nil
}

func clampInt(v, def, capValue int) int {
	if v <= 0 {
		return def
	}
	if v > capValue {
		return capValue
	}
	return v
}

func clampInt64(v, def, capValue int64) int64 {
	if v <= 0 {
		return def
	}
	if v > capValue {
		return capValue
	}
	return v
}

func normalizeDatadogOptions(opts DatadogImportOptions) DatadogImportOptions {
	opts.BatchSize = clampInt(opts.BatchSize, defaultDatadogBatchSize, maxDatadogBatchSize)
	opts.MaxFiles = clampInt(opts.MaxFiles, defaultDatadogMaxFiles, maxDatadogMaxFiles)
	opts.MaxCompressedFileBytes = clampInt64(opts.MaxCompressedFileBytes, defaultDatadogMaxCompFile, maxDatadogMaxCompFile)
	opts.MaxDecompressedFileBytes = clampInt64(opts.MaxDecompressedFileBytes, defaultDatadogMaxDecompFile, maxDatadogMaxDecompFile)
	opts.MaxTotalCompressedBytes = clampInt64(opts.MaxTotalCompressedBytes, defaultDatadogMaxTotalComp, maxDatadogMaxTotalComp)
	opts.MaxTotalDecompressedBytes = clampInt64(opts.MaxTotalDecompressedBytes, defaultDatadogMaxTotalDecomp, maxDatadogMaxTotalDecomp)
	if opts.MaxCompressionRatio <= 0 {
		opts.MaxCompressionRatio = defaultDatadogMaxRatio
	}
	opts.MaxTotalEvents = clampInt(opts.MaxTotalEvents, defaultDatadogMaxEvents, maxDatadogMaxEvents)
	if opts.MaxTotalParseErrors <= 0 {
		opts.MaxTotalParseErrors = defaultDatadogMaxParseErrors
	}
	opts.MaxDedupeEntries = clampInt(opts.MaxDedupeEntries, defaultDatadogMaxDedupe, maxDatadogMaxDedupe)
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	opts.Now = now
	if strings.TrimSpace(opts.WorkspaceID) == "" {
		opts.WorkspaceID = models.DefaultWorkspaceID
	}
	opts.DefaultHost = cleanText(opts.DefaultHost, 255)
	opts.DefaultSource = canonicalSource(opts.DefaultSource)
	if opts.DefaultSource == "" {
		opts.DefaultSource = "datadog"
	}
	return opts
}

func ImportDatadogArchive(ctx context.Context, src ArchiveSource, opts DatadogImportOptions, emit func(batch []models.SecurityLogEvent) error) (DatadogImportStats, error) {
	ctx = contextOrBackground(ctx)
	opts = normalizeDatadogOptions(opts)
	stats := DatadogImportStats{DryRun: opts.DryRun}
	if src == nil {
		return stats, errors.New("ingest: nil archive source")
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if IsReservedSource(opts.DefaultSource) && !opts.RemapReservedSources {
		return stats, ErrReservedSource
	}
	source := src
	if pinned, ok := src.(pinnedArchiveSource); ok {
		p, release, err := pinned.pin(ctx)
		if err != nil {
			return stats, err
		}
		if release != nil {
			defer func() { _ = release() }()
		}
		if p != nil {
			source = p
		}
	}
	state := &datadogImportState{
		ctx:             ctx,
		src:             source,
		opts:            opts,
		stats:           &stats,
		emit:            emit,
		dedupe:          make(map[[16]byte]struct{}),
		batch:           make([]models.SecurityLogEvent, 0, opts.BatchSize),
		defaultSource:   canonicalSource(opts.DefaultSource),
		defaultCategory: "datadog",
	}
	filesProcessed := 0
	walkErr := source.Walk(ctx, opts.MaxFiles, func(obj ArchiveObject) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if filesProcessed >= opts.MaxFiles {
			state.markTruncated("max_files")
			return errDatadogStop
		}
		filesProcessed++
		stats.FilesScanned++
		lowerKey := strings.ToLower(obj.Key)
		if strings.HasSuffix(lowerKey, ".zst") || strings.HasSuffix(lowerKey, ".zstd") {
			stats.FilesFailed++
			return fmt.Errorf("%w: %s", ErrUnsupportedCompression, obj.Key)
		}
		if err := state.processArchiveObject(obj); err != nil {
			if errors.Is(err, errDatadogStop) {
				return err
			}
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				stats.FilesFailed++
			}
			return err
		}
		return nil
	})
	if walkErr != nil {
		if errors.Is(walkErr, errDatadogStop) {
			walkErr = nil
		} else {
			return stats, walkErr
		}
	}
	if err := state.flushBatch(); err != nil {
		return stats, err
	}
	return stats, nil
}

type datadogImportState struct {
	ctx             context.Context
	src             ArchiveSource
	opts            DatadogImportOptions
	stats           *DatadogImportStats
	emit            func([]models.SecurityLogEvent) error
	dedupe          map[[16]byte]struct{}
	batch           []models.SecurityLogEvent
	defaultSource   string
	defaultCategory string
}

func (s *datadogImportState) addWarning(msg string) {
	if msg == "" || len(s.stats.Warnings) >= MaxWarnings {
		return
	}
	for _, existing := range s.stats.Warnings {
		if existing == msg {
			return
		}
	}
	s.stats.Warnings = append(s.stats.Warnings, msg)
}

func (s *datadogImportState) markTruncated(reason string) {
	if !s.stats.Truncated {
		s.stats.Truncated = true
		s.stats.TruncatedReason = reason
		s.addWarning("truncated: " + reason)
	}
}

func (s *datadogImportState) parseErrorLimitReached() bool {
	if s.stats.ParseErrors > s.opts.MaxTotalParseErrors {
		s.markTruncated("parse_error_limit")
		return true
	}
	return false
}

func (s *datadogImportState) flushBatch() error {
	if len(s.batch) == 0 {
		return nil
	}
	if s.opts.DryRun {
		s.batch = make([]models.SecurityLogEvent, 0, s.opts.BatchSize)
		return nil
	}
	batch := s.batch
	s.batch = make([]models.SecurityLogEvent, 0, s.opts.BatchSize)
	if s.emit == nil {
		return nil
	}
	if err := s.emit(batch); err != nil {
		return err
	}
	s.stats.EventsEmitted += len(batch)
	return nil
}

func (s *datadogImportState) processArchiveObject(obj ArchiveObject) error {
	if obj.Size > 0 {
		if obj.Size > s.opts.MaxCompressedFileBytes {
			return fmt.Errorf("%w: %s", ErrCompressedLimitExceeded, obj.Key)
		}
		remaining := s.opts.MaxTotalCompressedBytes - s.stats.CompressedBytes
		if remaining < 0 || obj.Size > remaining {
			return fmt.Errorf("%w: aggregate compressed limit for %s", ErrCompressedLimitExceeded, obj.Key)
		}
	}
	if s.stats.CompressedBytes >= s.opts.MaxTotalCompressedBytes {
		return fmt.Errorf("%w: aggregate compressed limit", ErrCompressedLimitExceeded)
	}
	rc, err := s.src.Open(s.ctx, obj.Key)
	if err != nil {
		return err
	}
	defer rc.Close()

	remainingTotal := s.opts.MaxTotalCompressedBytes - s.stats.CompressedBytes
	fileLimit := s.opts.MaxCompressedFileBytes
	if remainingTotal < fileLimit {
		fileLimit = remainingTotal
	}
	if fileLimit <= 0 {
		return fmt.Errorf("%w: aggregate compressed limit", ErrCompressedLimitExceeded)
	}
	raw := &limitedCountingReader{
		r:        rc,
		limit:    fileLimit,
		ctx:      s.ctx,
		limitErr: fmt.Errorf("%w: %s", ErrCompressedLimitExceeded, obj.Key),
	}
	defer func() {
		s.stats.CompressedBytes += raw.read
	}()

	var source io.Reader = raw
	lowerKey := strings.ToLower(obj.Key)
	if strings.HasSuffix(lowerKey, ".gz") {
		gz, gerr := gzip.NewReader(raw)
		if gerr != nil {
			return gerr
		}
		gz.Multistream(true)
		defer gz.Close()
		source = gz
	}

	decompressed := &decompressedLimiterReader{
		r:              source,
		perFileLimit:   s.opts.MaxDecompressedFileBytes,
		totalRead:      &s.stats.DecompressedBytes,
		totalLimit:     s.opts.MaxTotalDecompressedBytes,
		compressedRead: &raw.read,
		maxRatio:       int64(s.opts.MaxCompressionRatio),
		ctx:            s.ctx,
	}
	br := bufio.NewReaderSize(decompressed, 32*1024)
	if err := s.readLines(obj.Key, br); err != nil {
		if errors.Is(err, errDatadogStop) {
			if ferr := s.flushBatch(); ferr != nil {
				return ferr
			}
			return errDatadogStop
		}
		return err
	}
	return nil
}

func (s *datadogImportState) readLines(key string, br *bufio.Reader) error {
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		line, tooLong, err := readBoundedLine(br, MaxLineBytes)
		if err != nil && err != io.EOF {
			return err
		}
		if tooLong {
			s.stats.ParseErrors++
			s.addWarning("datadog: line exceeds maximum length")
			if s.parseErrorLimitReached() {
				return errDatadogStop
			}
		} else if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				s.stats.LinesRead++
				if s.stats.EventsParsed >= s.opts.MaxTotalEvents {
					s.markTruncated("max_events")
					return errDatadogStop
				}
				ev, derr := decodeJSONRecord(trimmed, s.opts.Now, s.defaultSource, s.defaultCategory)
				if derr != nil {
					s.stats.ParseErrors++
					s.addWarning("datadog: malformed JSONL record")
					if s.parseErrorLimitReached() {
						return errDatadogStop
					}
				} else {
					if serr := sanitizeEvent(&ev, s.opts.ParseOptions, s.opts.DefaultSource, s.opts.DefaultHost); serr != nil {
						return serr
					}
					s.stats.EventsParsed++
					hash := datadogDedupeKey(ev)
					if _, exists := s.dedupe[hash]; exists {
						s.stats.DuplicatesSkipped++
					} else {
						if len(s.dedupe) < s.opts.MaxDedupeEntries {
							s.dedupe[hash] = struct{}{}
						} else {
							s.stats.DedupeCapped = true
						}
						s.batch = append(s.batch, ev)
						if len(s.batch) >= s.opts.BatchSize {
							if ferr := s.flushBatch(); ferr != nil {
								return ferr
							}
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	return s.flushBatch()
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		frag, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(frag) > maxBytes {
				keep := maxBytes - len(buf)
				if keep < 0 {
					keep = 0
				}
				if keep > len(frag) {
					keep = len(frag)
				}
				buf = append(buf, frag[:keep]...)
				tooLong = true
			} else {
				buf = append(buf, frag...)
			}
		}
		if err == nil {
			return buf, tooLong, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf, tooLong, io.EOF
		}
		return buf, tooLong, err
	}
}

type limitedCountingReader struct {
	r        io.Reader
	limit    int64
	read     int64
	ctx      context.Context
	limitErr error
}

func (l *limitedCountingReader) Read(p []byte) (int, error) {
	if l.ctx != nil {
		if err := l.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if l.read >= l.limit {
		var one [1]byte
		for i := 0; i < 8; i++ {
			n, err := l.r.Read(one[:])
			if n > 0 {
				return 0, l.limitErr
			}
			if err != nil {
				return 0, err
			}
		}
		return 0, io.ErrNoProgress
	}
	remaining := l.limit - l.read
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

type decompressedLimiterReader struct {
	r              io.Reader
	perFileLimit   int64
	perFileRead    int64
	totalRead      *int64
	totalLimit     int64
	compressedRead *int64
	maxRatio       int64
	ctx            context.Context
}

func (d *decompressedLimiterReader) Read(p []byte) (int, error) {
	if d.ctx != nil {
		if err := d.ctx.Err(); err != nil {
			return 0, err
		}
	}
	perRemaining := d.perFileLimit - d.perFileRead
	if perRemaining < 0 {
		perRemaining = 0
	}
	totalRemaining := d.totalLimit - *d.totalRead
	if totalRemaining < 0 {
		totalRemaining = 0
	}
	allowed := perRemaining
	if totalRemaining < allowed {
		allowed = totalRemaining
	}
	if allowed <= 0 {
		var one [1]byte
		for i := 0; i < 8; i++ {
			n, err := d.r.Read(one[:])
			if n > 0 {
				return 0, ErrDecompressionLimitExceeded
			}
			if err != nil {
				return 0, err
			}
		}
		return 0, io.ErrNoProgress
	}
	if int64(len(p)) > allowed {
		p = p[:allowed]
	}
	n, err := d.r.Read(p)
	if n > 0 {
		d.perFileRead += int64(n)
		*d.totalRead += int64(n)
		if d.compressedRead != nil && d.perFileRead > ratioCheckThresholdBytes && d.maxRatio > 0 {
			compressed := *d.compressedRead
			ratio := d.maxRatio
			if compressed == 0 || (compressed <= math.MaxInt64/ratio && d.perFileRead > compressed*ratio) {
				return 0, ErrCompressionRatioExceeded
			}
		}
	}
	return n, err
}

func datadogDedupeKey(ev models.SecurityLogEvent) [16]byte {
	h := sha256.New()
	var lenBuf [8]byte
	write := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	write(ev.WorkspaceID)
	write(ev.HostID)
	write(ev.Hostname)
	write(ev.Timestamp.UTC().Format(time.RFC3339Nano))
	write(strconv.FormatInt(ev.Timestamp.Unix(), 10))
	write(strconv.Itoa(ev.Timestamp.Nanosecond()))
	write(ev.Source)
	write(ev.Category)
	write(string(ev.Severity))
	write(ev.Actor)
	write(ev.SrcIP)
	write(ev.Process)
	write(ev.Message)
	keys := make([]string, 0, len(ev.Fields))
	for k := range ev.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	write(strconv.Itoa(len(keys)))
	for _, k := range keys {
		write(k)
		write(ev.Fields[k])
	}
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}
