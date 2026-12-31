package logstore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	defaultCompactionMinFiles   = 16
	defaultAutoCompactMinFiles  = 32
	defaultCompactionBatchBytes = int64(16 << 20)
	maxCompactionBatchBytes     = defaultCompactionBatchBytes
	defaultQueryLimit           = 200
	maxQueryLimit               = 2000
	partitionDateFmt            = "2006-01-02"
)

var parquetMaxScanRows = 50_000

type parquetRow struct {
	ID          string `parquet:"id"`
	WorkspaceID string `parquet:"workspace_id"`
	HostID      string `parquet:"host_id"`
	Hostname    string `parquet:"hostname"`
	Timestamp   int64  `parquet:"timestamp"`
	Source      string `parquet:"source"`
	Category    string `parquet:"category"`
	Severity    string `parquet:"severity"`
	Actor       string `parquet:"actor"`
	SrcIP       string `parquet:"src_ip"`
	Process     string `parquet:"process"`
	Message     string `parquet:"message"`
	FieldsJSON  string `parquet:"fields_json"`
}

type filterRow struct {
	ID        string `parquet:"id"`
	HostID    string `parquet:"host_id"`
	Timestamp int64  `parquet:"timestamp"`
	Source    string `parquet:"source"`
	Category  string `parquet:"category"`
	Severity  string `parquet:"severity"`
}

type PageQuerier interface {
	QueryPage(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error)
}

const parquetMetaCacheLimit = 4096

type parquetMetaKey struct {
	path          string
	size, modTime int64
}
type parquetMetaEntry struct {
	rows, minTS, maxTS int64
	ok                 bool
	info               os.FileInfo
	host               parquetStringBounds
	source             parquetStringBounds
	category           parquetStringBounds
	severity           parquetStringBounds
	rowGroups          []parquetRowGroupSummary
	lastUsed           uint64
}
type ParquetStore struct {
	statsMu             sync.Mutex
	statsCache          map[string]models.LogStoreStats
	metaMu              sync.Mutex
	metaCache           map[parquetMetaKey]parquetMetaEntry
	metaPathKey         map[string]parquetMetaKey
	metaSeq             uint64
	footerReads         atomic.Int64
	prunedRowGroups     atomic.Int64
	lastRuntimeScanned  atomic.Int64
	baseDir             string
	wsLocksMu           sync.Mutex
	wsLocks             map[string]*sync.RWMutex
	disableAutoCompact  bool
	compactMinFiles     int
	autoCompactMinFiles int
	compactBatchBytes   int64
	compactSem          chan struct{}
	closeMu             sync.Mutex
	closeCtx            context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	metaEpoch           uint64
	onRuntimeBeforeMeta func(attempt int)
	onRuntimeBeforeScan func(attempt int)
}

type writtenPartitionFile struct {
	WorkspaceID string
	Date        string
	Path        string
	Data        []byte
}

type partition struct {
	date time.Time
	dir  string
}

type ParquetOptions struct {
	CompactMinFiles     int
	AutoCompactMinFiles int
	CompactBatchBytes   int64
}

func NewParquetStore(baseDir string) (*ParquetStore, error) {
	return NewParquetStoreWithOptions(baseDir, ParquetOptions{})
}

func NewParquetStoreWithOptions(baseDir string, opts ParquetOptions) (*ParquetStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("logstore: parquet base directory is required")
	}
	compactMinFiles := cmp.Or(opts.CompactMinFiles, defaultCompactionMinFiles)
	if compactMinFiles < 4 || compactMinFiles > 4096 {
		return nil, fmt.Errorf("logstore: parquet compact_min_files must be in 4..4096, got %d", compactMinFiles)
	}
	autoCompact := cmp.Or(opts.AutoCompactMinFiles, max(defaultAutoCompactMinFiles, compactMinFiles))
	if autoCompact < 4 || autoCompact > 4096 {
		return nil, fmt.Errorf("logstore: parquet auto_compact_min_files must be in 4..4096, got %d", autoCompact)
	}
	if autoCompact < compactMinFiles {
		return nil, fmt.Errorf("logstore: parquet auto_compact_min_files (%d) must be >= compact_min_files (%d)", autoCompact, compactMinFiles)
	}
	batchBytes := cmp.Or(opts.CompactBatchBytes, defaultCompactionBatchBytes)
	if batchBytes < 1<<20 || batchBytes > 128<<20 {
		return nil, fmt.Errorf("logstore: parquet compact_batch_bytes must be in %d..%d, got %d", int64(1<<20), int64(128<<20), batchBytes)
	}
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return nil, fmt.Errorf("logstore: create base directory: %w", err)
	}
	sweepStaleTempFiles(baseDir, time.Now().UTC().Add(-time.Hour))
	recoverAllCompactions(baseDir)
	ctx, cancel := context.WithCancel(context.Background())
	return &ParquetStore{baseDir: baseDir, wsLocks: make(map[string]*sync.RWMutex), closeCtx: ctx, cancel: cancel, compactSem: make(chan struct{}, 1),
		compactMinFiles: compactMinFiles, autoCompactMinFiles: autoCompact, compactBatchBytes: batchBytes,
		statsCache:  make(map[string]models.LogStoreStats),
		metaCache:   make(map[parquetMetaKey]parquetMetaEntry),
		metaPathKey: make(map[string]parquetMetaKey),
	}, nil
}

func (s *ParquetStore) wsMu(ws string) *sync.RWMutex {
	s.wsLocksMu.Lock()
	defer s.wsLocksMu.Unlock()
	if s.wsLocks[ws] == nil {
		s.wsLocks[ws] = new(sync.RWMutex)
	}
	return s.wsLocks[ws]
}

func sweepStaleTempFiles(dir string, before time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".tmp-") || !strings.HasSuffix(entry.Name(), ".parquet") {
			continue
		}
		if info, err := entry.Info(); err == nil && info.ModTime().Before(before) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func (s *ParquetStore) Driver() string { return DriverParquet }

func (s *ParquetStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	_, err := s.appendAndListFiles(ctx, workspaceID, events)
	return err
}

func (s *ParquetStore) appendAndListFiles(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) ([]writtenPartitionFile, error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	grouped := make(map[string][]parquetRow)
	for _, evt := range events {
		if evt.Timestamp.IsZero() {
			evt.Timestamp = now
		}
		evt.Timestamp = evt.Timestamp.UTC()
		evt.WorkspaceID = workspaceID
		if evt.ID == "" {
			evt.ID = id.New("log")
		}
		date := evt.Timestamp.Format(partitionDateFmt)
		grouped[date] = append(grouped[date], rowFromEvent(evt))
	}

	dates := make([]string, 0, len(grouped))
	for date := range grouped {
		dates = append(dates, date)
	}
	sort.Strings(dates)

	staged := make([]writtenPartitionFile, 0, len(dates))
	committed := 0
	defer func() {
		for _, file := range staged[committed:] {
			os.Remove(file.Path)
		}
	}()
	for _, date := range dates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := encodePartitionBytes(grouped[date])
		if err != nil {
			return nil, err
		}
		tmp, err := os.CreateTemp(s.baseDir, ".tmp-*.parquet")
		if err != nil {
			return nil, fmt.Errorf("logstore: create temp partition: %w", err)
		}
		staged = append(staged, writtenPartitionFile{WorkspaceID: workspaceID, Date: date, Path: tmp.Name(), Data: data})
		if _, err := tmp.Write(data); err != nil {
			tmp.Close()
			return nil, fmt.Errorf("logstore: write partition: %w", err)
		}
		if err := tmp.Close(); err != nil {
			return nil, fmt.Errorf("logstore: close temp partition: %w", err)
		}
	}

	wsDir := filepath.Join(s.baseDir, workspaceID)
	var compactDirs []string
	lock := s.wsMu(workspaceID)
	lock.Lock()
	var commitErr error
	for i := range staged {
		if err := ctx.Err(); err != nil {
			commitErr = err
			break
		}
		file := &staged[i]
		dir := filepath.Join(wsDir, "dt="+file.Date)
		s.statsMu.Lock()
		stats, cached := s.statsCache[workspaceID]
		s.statsMu.Unlock()
		if cached {
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				stats.PartitionCount++
			} else if err != nil {
				s.invalidateStats(workspaceID)
				cached = false
			}
		}
		if err := os.MkdirAll(dir, 0750); err != nil {
			commitErr = fmt.Errorf("logstore: create partition: %w", err)
			break
		}
		path := filepath.Join(dir, fmt.Sprintf("%019d-%s.parquet", now.UnixNano(), randomHex(4)))
		if err := os.Rename(file.Path, path); err != nil {
			s.invalidateStats(workspaceID)
			commitErr = fmt.Errorf("logstore: commit partition: %w", err)
			break
		}
		if cached {
			rows := grouped[file.Date]
			stats.DiskBytes += int64(len(file.Data))
			stats.TotalEvents += int64(len(rows))
			extendBounds(&stats, rows[len(rows)-1].Timestamp, rows[0].Timestamp)
			s.statsMu.Lock()
			s.statsCache[workspaceID] = stats
			s.statsMu.Unlock()
		}
		file.Path = path
		committed++
		if !s.disableAutoCompact {
			compactDirs = append(compactDirs, dir)
		}
	}
	lock.Unlock()
	for _, dir := range compactDirs {
		s.maybeCompact(workspaceID, dir)
	}
	if commitErr != nil {
		return staged[:committed], commitErr
	}
	return staged, nil
}

func encodePartitionBytes(rows []parquetRow) ([]byte, error) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Timestamp == rows[j].Timestamp {
			return rows[i].ID > rows[j].ID
		}
		return rows[i].Timestamp > rows[j].Timestamp
	})
	var buf bytes.Buffer
	writer := parquet.NewGenericWriter[parquetRow](&buf, parquet.Compression(&parquet.Zstd), parquet.MaxRowsPerRowGroup(4096))
	if _, err := writer.Write(rows); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("logstore: write partition: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("logstore: write partition: %w", err)
	}
	return buf.Bytes(), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func rowFromEvent(evt models.SecurityLogEvent) parquetRow {
	fieldsJSON := "{}"
	if len(evt.Fields) > 0 {
		if b, err := json.Marshal(evt.Fields); err == nil {
			fieldsJSON = string(b)
		}
	}
	return parquetRow{
		ID:          evt.ID,
		WorkspaceID: evt.WorkspaceID,
		HostID:      evt.HostID,
		Hostname:    evt.Hostname,
		Timestamp:   evt.Timestamp.UnixNano(),
		Source:      evt.Source,
		Category:    evt.Category,
		Severity:    string(evt.Severity),
		Actor:       evt.Actor,
		SrcIP:       evt.SrcIP,
		Process:     evt.Process,
		Message:     evt.Message,
		FieldsJSON:  fieldsJSON,
	}
}

func eventFromRow(row parquetRow) models.SecurityLogEvent {
	return eventFromRowWithFields(row, nil, false)
}

func eventFromRowWithFields(row parquetRow, fields map[string]string, decoded bool) models.SecurityLogEvent {
	evt := models.SecurityLogEvent{
		ID:          row.ID,
		WorkspaceID: row.WorkspaceID,
		HostID:      row.HostID,
		Hostname:    row.Hostname,
		Timestamp:   time.Unix(0, row.Timestamp).UTC(),
		Source:      row.Source,
		Category:    row.Category,
		Severity:    models.Severity(row.Severity),
		Actor:       row.Actor,
		SrcIP:       row.SrcIP,
		Process:     row.Process,
		Message:     row.Message,
	}
	if !hasFields(row.FieldsJSON) {
		return evt
	}
	if !decoded {
		fields = nil
		if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err != nil {
			return evt
		}
	}
	if len(fields) > 0 {
		evt.Fields = fields
	}
	return evt
}

type partitionSnapshot struct {
	dir   string
	files []string
}

func (s *ParquetStore) snapshotPartitions(workspaceID string, sinceDate, untilDate, cursorDate time.Time) ([]partitionSnapshot, error) {
	lock := s.wsMu(workspaceID)
	lock.RLock()
	defer lock.RUnlock()
	partitions, err := s.listPartitions(workspaceID)
	if err != nil {
		return nil, err
	}
	snapshot := make([]partitionSnapshot, 0, len(partitions))
	for _, part := range partitions {
		if !cursorDate.IsZero() && part.date.After(cursorDate) {
			continue
		}
		if !sinceDate.IsZero() && part.date.Before(sinceDate) {
			continue
		}
		if !untilDate.IsZero() && part.date.After(untilDate) {
			continue
		}
		files, err := partitionFiles(part.dir)
		if err != nil {
			return nil, err
		}
		snapshot = append(snapshot, partitionSnapshot{dir: part.dir, files: files})
	}
	return snapshot, nil
}

func (s *ParquetStore) partitionFilesLocked(workspaceID, dir string) ([]string, error) {
	lock := s.wsMu(workspaceID)
	lock.RLock()
	defer lock.RUnlock()
	return partitionFiles(dir)
}

func (s *ParquetStore) eligiblePartitionFiles(ctx context.Context, files []string, bounds scanBounds, recordSkip func(string, error)) ([]partitionFileMeta, error) {
	eligible := make([]partitionFileMeta, 0, len(files))
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key, entry, statErr := s.cachedParquetFileEntry(path)
		if statErr != nil {
			recordSkip(path, statErr)
			continue
		}
		if !entry.ok {
			continue
		}
		minTS, maxTS := entry.minTS, entry.maxTS
		if bounds.hasSince && maxTS < bounds.sinceNS {
			continue
		}
		if bounds.hasUntil && minTS > bounds.untilNS {
			continue
		}
		if bounds.hasCursor {
			if bounds.cursorID == "" && minTS >= bounds.cursorNS {
				continue
			}
			if bounds.cursorID != "" && minTS > bounds.cursorNS {
				continue
			}
		}
		if bounds.prunesFileBounds(entry.host, entry.source, entry.category, entry.severity) {
			n := int64(len(entry.rowGroups))
			if n < 1 {
				n = 1
			}
			s.prunedRowGroups.Add(n)
			continue
		}
		eligible = append(eligible, partitionFileMetaFromEntry(key, entry))
	}
	// Order by max event timestamp so scan-cap cursors never skip newer unvisited files.
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].maxTS == eligible[j].maxTS {
			return eligible[i].path > eligible[j].path
		}
		return eligible[i].maxTS > eligible[j].maxTS
	})
	return eligible, nil
}

func (s *ParquetStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	return s.query(ctx, workspaceID, q, false)
}

// QueryPage returns up to limit events with exact (timestamp, id) cursor parity to Query, stopping at limit+1 matches.
func (s *ParquetStore) QueryPage(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	return s.query(ctx, workspaceID, q, true)
}

func (s *ParquetStore) query(ctx context.Context, workspaceID string, q models.LogQuery, page bool) (models.LogQueryResult, error) {
	result := models.LogQueryResult{Events: []models.SecurityLogEvent{}}
	if err := validateWorkspaceID(workspaceID); err != nil {
		return result, err
	}

	cursorTS, cursorID, err := ParseCursor(q.Cursor)
	if err != nil {
		return result, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	var sinceDate, untilDate, cursorDate time.Time
	if !q.Since.IsZero() {
		sinceDate = utcDate(q.Since)
	}
	if !q.Until.IsZero() {
		untilDate = utcDate(q.Until)
	}
	if !cursorTS.IsZero() {
		cursorDate = utcDate(cursorTS)
	}

	prepared := preparedQuery{LogQuery: q, severity: string(q.Severity)}
	prepared.Query = strings.ToLower(q.Query)
	prepared.Actor = strings.ToLower(strings.TrimSpace(q.Actor))
	narrow := prepared.Actor == "" && prepared.Query == ""
	bounds := scanBounds{
		hasCursor:     !cursorTS.IsZero(),
		cursorNS:      cursorTS.UnixNano(),
		cursorID:      cursorID,
		hostID:        q.HostID,
		source:        q.Source,
		excludeSource: q.ExcludeSource,
		category:      q.Category,
		severity:      string(q.Severity),
		narrow:        narrow,
	}
	if !q.Since.IsZero() {
		prepared.hasSince, prepared.sinceNS = true, q.Since.UTC().UnixNano()
		bounds.hasSince, bounds.sinceNS = true, prepared.sinceNS
	}
	if !q.Until.IsZero() {
		prepared.hasUntil, prepared.untilNS = true, q.Until.UTC().UnixNano()
		bounds.hasUntil, bounds.untilNS = true, prepared.untilNS
	}
	matched := make([]models.SecurityLogEvent, 0, 64)
	total, scanned, skipped := 0, 0, 0
	var lastScannedTS int64
	var lastScannedID string
	scanCapHit := false
	missingFile := false
	recordSkip := func(path string, err error) {
		if errors.Is(err, os.ErrNotExist) {
			s.evictPathMeta(path)
			missingFile = true
			return
		}
		result.Partial = true
		skipped++
		if skipped <= 5 {
			result.Warnings = append(result.Warnings, "skipped unreadable partition file "+filepath.Base(path))
		}
	}

	snapshot, err := s.snapshotPartitions(workspaceID, sinceDate, untilDate, cursorDate)
	if err != nil {
		return result, err
	}
scan:
	for _, ps := range snapshot {
		files := ps.files
		for attempt := 0; attempt < 2; attempt++ {
			beforeMatched, beforeTotal, beforeScanned := len(matched), total, scanned
			beforeTS, beforeID := lastScannedTS, lastScannedID
			beforePartial, beforeSkipped, beforeWarnings := result.Partial, skipped, len(result.Warnings)
			missingFile = false

			eligible, err := s.eligiblePartitionFiles(ctx, files, bounds, recordSkip)
			if err != nil {
				return result, err
			}

			if err := scanPartitionMerged(ctx, eligible, bounds, &s.prunedRowGroups, recordSkip, func(row *scanRow) (bool, error) {
				if scanned >= parquetMaxScanRows {
					scanCapHit = true
					return false, nil
				}
				if narrow {
					if !matchFilterRow(row.filterRow, &prepared) {
						scanned++
						if scanned == 1 || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
							lastScannedTS = row.Timestamp
							lastScannedID = row.ID
						}
						return true, nil
					}
					full, err := row.materialize()
					if err != nil {
						return false, err
					}
					scanned++
					if scanned == 1 || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
						lastScannedTS = row.Timestamp
						lastScannedID = row.ID
					}
					total++
					if total <= limit {
						matched = append(matched, eventFromRowWithFields(full, nil, false))
					}
					if page && total > limit {
						return false, nil
					}
					return true, nil
				}
				full, err := row.materialize()
				if err != nil {
					return false, err
				}
				scanned++
				if scanned == 1 || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
					lastScannedTS = row.Timestamp
					lastScannedID = row.ID
				}
				if ok, fields, decoded := matchRow(full, &prepared); ok {
					total++
					if total <= limit {
						matched = append(matched, eventFromRowWithFields(full, fields, decoded))
					}
					if page && total > limit {
						return false, nil
					}
				}
				return true, nil
			}); err != nil {
				return result, err
			}
			if !missingFile {
				break
			}
			if attempt == 0 {
				matched = matched[:beforeMatched]
				total, scanned = beforeTotal, beforeScanned
				lastScannedTS, lastScannedID = beforeTS, beforeID
				scanCapHit = false
				result.Partial, skipped = beforePartial, beforeSkipped
				result.Warnings = result.Warnings[:beforeWarnings]
				refreshed, listErr := s.partitionFilesLocked(workspaceID, ps.dir)
				if listErr != nil {
					return result, listErr
				}
				files = refreshed
				continue
			}
			// Partition still exists after retry: concurrent compaction raced again, so avoid silent omission.
			if _, statErr := os.Stat(ps.dir); statErr == nil {
				result.Partial = true
				skipped++
				if skipped <= 5 {
					result.Warnings = append(result.Warnings, "partition compacted during scan "+filepath.Base(ps.dir))
				}
			}
		}
		if scanCapHit || (page && total > limit) {
			break scan
		}
	}
	if skipped > 5 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("skipped %d additional unreadable partition files", skipped-5))
	}
	limitTruncated := len(matched) == limit && total > limit
	stats, err := s.Stats(ctx, workspaceID)
	if err != nil {
		return result, err
	}
	result.ScannedCount = scanned
	result.MatchedCount = total
	result.ReturnedCount = len(matched)
	result.Truncated = scanCapHit || total > limit
	if scanCapHit {
		result.Warnings = append(result.Warnings, fmt.Sprintf("log scan reached %d-row scan limit; refine filters or use cursor pagination for remaining events", parquetMaxScanRows))
	}
	if result.Truncated {
		if limitTruncated && len(matched) > 0 {
			last := matched[len(matched)-1]
			result.NextCursor = EncodeCursor(last.Timestamp, last.ID)
		} else if scanCapHit && scanned > 0 {
			result.NextCursor = EncodeCursor(time.Unix(0, lastScannedTS).UTC(), lastScannedID)
		} else if len(matched) > 0 {
			last := matched[len(matched)-1]
			result.NextCursor = EncodeCursor(last.Timestamp, last.ID)
		}
	}
	result.Events = matched
	result.Total = total
	result.Stats = stats
	return result, nil
}

func (s *ParquetStore) ScanAuditEvents(ctx context.Context, workspaceID string, visit func(models.SecurityLogEvent) error) (partial bool, warnings []string, err error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return false, nil, err
	}
	skipped := 0
	missingFile := false
	recordSkip := func(path string, err error) {
		if errors.Is(err, os.ErrNotExist) {
			s.evictPathMeta(path)
			missingFile = true
			return
		}
		partial = true
		skipped++
		if skipped <= 5 {
			warnings = append(warnings, "skipped unreadable partition file "+filepath.Base(path))
		}
	}

	snapshot, err := s.snapshotPartitions(workspaceID, time.Time{}, time.Time{}, time.Time{})
	if err != nil {
		return partial, warnings, err
	}

	var visitErr error
	for _, ps := range snapshot {
		files := ps.files
		for attempt := 0; attempt < 2; attempt++ {
			if err := ctx.Err(); err != nil {
				return partial, warnings, err
			}
			beforePartial, beforeSkipped, beforeWarnings := partial, skipped, len(warnings)
			missingFile = false

			auditBounds := scanBounds{source: "audit"}
			eligible, err := s.eligiblePartitionFiles(ctx, files, auditBounds, recordSkip)
			if err != nil {
				return partial, warnings, err
			}

			if err := scanPartitionMerged(ctx, eligible, auditBounds, nil, recordSkip, func(row *scanRow) (bool, error) {
				full, err := row.materialize()
				if err != nil {
					return false, err
				}
				if !strings.EqualFold(full.Source, "audit") {
					return true, nil
				}
				if err := visit(eventFromRow(full)); err != nil {
					visitErr = err
					return false, nil
				}
				return true, nil
			}); err != nil {
				return partial, warnings, err
			}
			if visitErr != nil {
				return partial, warnings, visitErr
			}
			if !missingFile {
				break
			}
			if attempt == 0 {
				partial, skipped = beforePartial, beforeSkipped
				warnings = warnings[:beforeWarnings]
				refreshed, listErr := s.partitionFilesLocked(workspaceID, ps.dir)
				if listErr != nil {
					return partial, warnings, listErr
				}
				files = refreshed
				continue
			}
			if _, statErr := os.Stat(ps.dir); statErr == nil {
				partial = true
				skipped++
				if skipped <= 5 {
					warnings = append(warnings, "partition compacted during scan "+filepath.Base(ps.dir))
				}
			}
		}
	}
	if skipped > 5 {
		warnings = append(warnings, fmt.Sprintf("skipped %d additional unreadable partition files", skipped-5))
	}
	return partial, warnings, nil
}

func (s *ParquetStore) QueryRuntimeByHosts(ctx context.Context, workspaceID string, q MultiHostRuntimeQuery) (MultiHostRuntimeResult, error) {
	res := MultiHostRuntimeResult{Events: map[string][]models.SecurityLogEvent{}}
	if err := validateWorkspaceID(workspaceID); err != nil {
		return res, err
	}
	cursorTS, cursorID, err := ParseCursor(q.Cursor)
	if err != nil {
		return res, err
	}
	want := make(map[string]struct{}, len(q.HostIDs))
	for _, hostID := range q.HostIDs {
		if hostID != "" {
			want[hostID] = struct{}{}
		}
	}
	if len(want) == 0 || (!q.Since.IsZero() && !q.Until.IsZero() && q.Since.After(q.Until)) {
		s.lastRuntimeScanned.Store(0)
		return res, nil
	}
	perHostLimit := q.PerHostLimit
	if perHostLimit <= 0 {
		perHostLimit = defaultQueryLimit
	}
	perHostLimit = min(perHostLimit, maxQueryLimit)
	maxScan := q.MaxScanRows
	if maxScan <= 0 {
		maxScan = parquetMaxScanRows
	}

	var sinceDate, untilDate, cursorDate time.Time
	if !q.Since.IsZero() {
		sinceDate = utcDate(q.Since)
	}
	if !q.Until.IsZero() {
		untilDate = utcDate(q.Until)
	}
	if !cursorTS.IsZero() {
		cursorDate = utcDate(cursorTS)
	}
	snapshot, err := s.snapshotPartitions(workspaceID, sinceDate, untilDate, cursorDate)
	if err != nil {
		return res, err
	}

	wantHosts := make([]string, 0, len(want))
	for hostID := range want {
		wantHosts = append(wantHosts, hostID)
	}
	sort.Strings(wantHosts)
	bounds := scanBounds{hasCursor: !cursorTS.IsZero(), cursorNS: cursorTS.UnixNano(), cursorID: cursorID, wantHosts: wantHosts, source: "ebpf", narrow: true}
	if !q.Since.IsZero() {
		bounds.hasSince, bounds.sinceNS = true, q.Since.UTC().UnixNano()
	}
	if !q.Until.IsZero() {
		bounds.hasUntil, bounds.untilNS = true, q.Until.UTC().UnixNano()
	}
	scanned, fullHosts := 0, 0
	var hasLastScanned bool
	var lastScannedTS int64
	var lastScannedID string
	defer func() { s.lastRuntimeScanned.Store(int64(scanned)) }()
	scanCapHit, allFull, missingFile := false, false, false
	recordSkip := func(path string, err error) {
		if errors.Is(err, os.ErrNotExist) {
			s.evictPathMeta(path)
			missingFile = true
		}
	}
	for _, ps := range snapshot {
		files := ps.files
		for attempt := 0; attempt < 2; attempt++ {
			beforeScanned, beforeFullHosts, beforeScanCapHit, beforeAllFull := scanned, fullHosts, scanCapHit, allFull
			beforeHasLast, beforeTS, beforeID := hasLastScanned, lastScannedTS, lastScannedID
			beforeLens := make(map[string]int, len(res.Events))
			for hostID, events := range res.Events {
				beforeLens[hostID] = len(events)
			}
			missingFile = false
			if s.onRuntimeBeforeMeta != nil {
				s.onRuntimeBeforeMeta(attempt)
			}

			eligible, err := s.eligiblePartitionFiles(ctx, files, bounds, recordSkip)
			if err != nil {
				return res, err
			}
			if missingFile && attempt == 0 {
				refreshed, listErr := s.partitionFilesLocked(workspaceID, ps.dir)
				if listErr != nil {
					return res, listErr
				}
				files = refreshed
				continue
			}
			if s.onRuntimeBeforeScan != nil {
				s.onRuntimeBeforeScan(attempt)
			}
			if err := scanPartitionMerged(ctx, eligible, bounds, &s.prunedRowGroups, recordSkip, func(row *scanRow) (bool, error) {
				if missingFile && attempt == 0 {
					return false, nil
				}
				if scanned >= maxScan {
					scanCapHit = true
					return false, nil
				}
				if (bounds.hasSince && row.Timestamp < bounds.sinceNS) || (bounds.hasUntil && row.Timestamp > bounds.untilNS) || !strings.EqualFold(row.Source, "ebpf") {
					scanned++
					if !hasLastScanned || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
						hasLastScanned = true
						lastScannedTS = row.Timestamp
						lastScannedID = row.ID
					}
					return true, nil
				}
				if _, ok := want[row.HostID]; !ok {
					scanned++
					if !hasLastScanned || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
						hasLastScanned = true
						lastScannedTS = row.Timestamp
						lastScannedID = row.ID
					}
					return true, nil
				}
				cur := res.Events[row.HostID]
				if len(cur) >= perHostLimit {
					scanned++
					if !hasLastScanned || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
						hasLastScanned = true
						lastScannedTS = row.Timestamp
						lastScannedID = row.ID
					}
					return true, nil
				}
				full, err := row.materialize()
				if err != nil {
					return false, err
				}
				scanned++
				if !hasLastScanned || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
					hasLastScanned = true
					lastScannedTS = row.Timestamp
					lastScannedID = row.ID
				}
				cur = append(cur, eventFromRow(full))
				res.Events[row.HostID] = cur
				if len(cur) == perHostLimit {
					fullHosts++
					if fullHosts >= len(want) {
						allFull = true
						return false, nil
					}
				}
				return true, nil
			}); err != nil {
				return res, err
			}
			if !missingFile {
				break
			}
			if attempt == 0 {
				if scanned > beforeScanned && scanned >= maxScan {
					scanCapHit = true
					break
				}
				// Keep scanned monotonic across retries so total visited rows stay within maxScan.
				fullHosts, scanCapHit, allFull = beforeFullHosts, beforeScanCapHit, beforeAllFull
				hasLastScanned, lastScannedTS, lastScannedID = beforeHasLast, beforeTS, beforeID
				for hostID := range res.Events {
					n := beforeLens[hostID]
					if n == 0 {
						delete(res.Events, hostID)
					} else {
						res.Events[hostID] = res.Events[hostID][:n]
					}
				}
				refreshed, listErr := s.partitionFilesLocked(workspaceID, ps.dir)
				if listErr != nil {
					return res, listErr
				}
				files = refreshed
				continue
			}
		}
		if allFull || scanCapHit {
			break
		}
	}
	res.Truncated = scanCapHit
	if scanCapHit && hasLastScanned {
		res.NextCursor = EncodeCursor(time.Unix(0, lastScannedTS).UTC(), lastScannedID)
	}
	return res, nil
}

type partitionFileMeta struct {
	path      string
	minTS     int64
	maxTS     int64
	metaKey   parquetMetaKey
	metaInfo  os.FileInfo
	trusted   bool
	rowGroups []parquetRowGroupSummary
	host      parquetStringBounds
	source    parquetStringBounds
	category  parquetStringBounds
	severity  parquetStringBounds
}

type scanBounds struct {
	hasSince      bool
	sinceNS       int64
	hasUntil      bool
	untilNS       int64
	hasCursor     bool
	cursorNS      int64
	cursorID      string
	hostID        string
	wantHosts     []string
	source        string
	excludeSource string
	category      string
	severity      string
	narrow        bool
}

func (b scanBounds) overlaps(minTS, maxTS int64) bool {
	if b.hasSince && maxTS < b.sinceNS {
		return false
	}
	if b.hasUntil && minTS > b.untilNS {
		return false
	}
	if b.hasCursor && ((b.cursorID == "" && minTS >= b.cursorNS) || (b.cursorID != "" && minTS > b.cursorNS)) {
		return false
	}
	return true
}

type parquetFileScanner struct {
	path      string
	f         *os.File
	rowGroups []parquet.RowGroup
	rgIdx     int
	reader    *parquet.GenericReader[parquetRow]
	buf       []parquetRow
	idx       int
	n         int
	eof       bool
	cur       parquetRow
}

func openParquetFileScanner(path string, bounds scanBounds, prunedCounter *atomic.Int64) (*parquetFileScanner, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	file, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := validateParquetRowGroups(file); err != nil {
		f.Close()
		return nil, err
	}
	allRGs := file.RowGroups()
	metaRGs := file.Metadata().RowGroups
	var rowGroups []parquet.RowGroup
	if len(allRGs) == len(metaRGs) {
		rowGroups = make([]parquet.RowGroup, 0, len(allRGs))
		for i, rg := range metaRGs {
			s := summarizeRowGroup(rg)
			if s.rows <= 0 {
				rowGroups = append(rowGroups, allRGs[i])
				continue
			}
			if (s.tsOK && !bounds.overlaps(s.minTS, s.maxTS)) || bounds.prunesSummary(s) {
				if prunedCounter != nil {
					prunedCounter.Add(1)
				}
				continue
			}
			rowGroups = append(rowGroups, allRGs[i])
		}
	} else {
		rowGroups = allRGs
	}
	if len(rowGroups) == 0 {
		_ = f.Close()
		return &parquetFileScanner{path: path, eof: true}, nil
	}
	return &parquetFileScanner{
		path:      path,
		f:         f,
		rowGroups: rowGroups,
		buf:       make([]parquetRow, 256),
	}, nil
}

func (sc *parquetFileScanner) close() {
	if sc.reader != nil {
		_ = sc.reader.Close()
		sc.reader = nil
	}
	if sc.f != nil {
		_ = sc.f.Close()
		sc.f = nil
	}
}

func (sc *parquetFileScanner) nextEligible(bounds scanBounds) (bool, error) {
	for {
		if sc.idx >= sc.n {
			if sc.eof {
				return false, nil
			}
			if sc.reader == nil {
				if sc.rgIdx >= len(sc.rowGroups) {
					sc.eof = true
					return false, nil
				}
				sc.reader = parquet.NewGenericRowGroupReader[parquetRow](sc.rowGroups[sc.rgIdx])
				sc.rgIdx++
			}
			n, err := sc.reader.Read(sc.buf)
			if err != nil && err != io.EOF {
				return false, err
			}
			if err == io.EOF {
				_ = sc.reader.Close()
				sc.reader = nil
			}
			if n == 0 {
				if err == io.EOF {
					continue
				}
				return false, io.ErrNoProgress
			}
			sc.n = n
			sc.idx = 0
		}
		row := sc.buf[sc.idx]
		sc.idx++
		if bounds.hasCursor {
			if bounds.cursorID == "" && row.Timestamp >= bounds.cursorNS {
				continue
			}
			if bounds.cursorID != "" && (row.Timestamp > bounds.cursorNS || (row.Timestamp == bounds.cursorNS && row.ID >= bounds.cursorID)) {
				continue
			}
		}
		sc.cur = row
		return true, nil
	}
}

func hasFields(v string) bool { return v != "" && v != "{}" && v != "null" }

type preparedQuery struct {
	models.LogQuery
	hasSince bool
	sinceNS  int64
	hasUntil bool
	untilNS  int64
	severity string
}

func containsFoldLower(s, lowerNeedle string) bool {
	for _, v := range [...]string{s, lowerNeedle} {
		for i := 0; i < len(v); i++ {
			if v[i] >= 128 {
				return strings.Contains(strings.ToLower(s), lowerNeedle)
			}
		}
	}
outer:
	for i := 0; i+len(lowerNeedle) <= len(s); i++ {
		for j := 0; j < len(lowerNeedle); j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				continue outer
			}
		}
		return true
	}
	return false
}

func matchFilterRow(row filterRow, q *preparedQuery) bool {
	if (q.hasSince && row.Timestamp < q.sinceNS) || (q.hasUntil && row.Timestamp > q.untilNS) {
		return false
	}
	if (q.HostID != "" && row.HostID != q.HostID) || (q.Source != "" && !strings.EqualFold(row.Source, q.Source)) || (q.ExcludeSource != "" && strings.EqualFold(row.Source, q.ExcludeSource)) || (q.Category != "" && !strings.EqualFold(row.Category, q.Category)) || (q.Severity != "" && !strings.EqualFold(row.Severity, q.severity)) {
		return false
	}
	return true
}

func matchRow(row parquetRow, q *preparedQuery) (bool, map[string]string, bool) {
	if !matchFilterRow(filterRow{HostID: row.HostID, Timestamp: row.Timestamp, Source: row.Source, Category: row.Category, Severity: row.Severity}, q) {
		return false, nil, false
	}
	var fields map[string]string
	decoded := false
	if actor := q.Actor; actor != "" {
		if !containsFoldLower(row.Actor, actor) {
			if !hasFields(row.FieldsJSON) || (!strings.Contains(row.FieldsJSON, `"client_id"`) && !strings.Contains(row.FieldsJSON, `"actor_id"`) && !strings.Contains(row.FieldsJSON, `\u`)) {
				return false, nil, false
			}
			var f map[string]string
			if err := json.Unmarshal([]byte(row.FieldsJSON), &f); err != nil {
				return false, nil, false
			}
			fields, decoded = f, true
			if !containsFoldLower(fields["client_id"], actor) && !containsFoldLower(fields["actor_id"], actor) {
				return false, fields, decoded
			}
		}
	}
	if needle := q.Query; needle != "" {
		scalar := false
		for _, v := range [...]string{row.Message, row.Actor, row.SrcIP, row.Process, row.Hostname, row.Category, row.Source} {
			if containsFoldLower(v, needle) {
				scalar = true
				break
			}
		}
		if !scalar {
			if !hasFields(row.FieldsJSON) || (!decoded && !containsFoldLower(row.FieldsJSON, needle) && !strings.Contains(row.FieldsJSON, `\`)) {
				return false, fields, decoded
			}
			if !decoded {
				var f map[string]string
				if err := json.Unmarshal([]byte(row.FieldsJSON), &f); err != nil {
					return false, fields, decoded
				}
				fields, decoded = f, true
			}
			found := false
			for _, value := range fields {
				if containsFoldLower(value, needle) {
					found = true
					break
				}
			}
			if !found {
				return false, fields, decoded
			}
		}
	}
	return true, fields, decoded
}

func (s *ParquetStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return models.LogStoreStats{}, err
	}
	lock := s.wsMu(workspaceID)
	lock.RLock()
	defer lock.RUnlock()
	return s.statsLocked(ctx, workspaceID)
}

func cloneStats(stats models.LogStoreStats) models.LogStoreStats {
	if stats.OldestTimestamp != nil {
		v := *stats.OldestTimestamp
		stats.OldestTimestamp = &v
	}
	if stats.NewestTimestamp != nil {
		v := *stats.NewestTimestamp
		stats.NewestTimestamp = &v
	}
	return stats
}

func extendBounds(stats *models.LogStoreStats, minTS, maxTS int64) {
	oldest := time.Unix(0, minTS).UTC()
	newest := time.Unix(0, maxTS).UTC()
	if stats.OldestTimestamp == nil || oldest.Before(*stats.OldestTimestamp) {
		stats.OldestTimestamp = &oldest
	}
	if stats.NewestTimestamp == nil || newest.After(*stats.NewestTimestamp) {
		stats.NewestTimestamp = &newest
	}
}

func (s *ParquetStore) invalidateStats(workspaceID string) {
	s.statsMu.Lock()
	if workspaceID == "" {
		clear(s.statsCache)
	} else {
		delete(s.statsCache, workspaceID)
	}
	s.statsMu.Unlock()
}

func (s *ParquetStore) statsLocked(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	s.statsMu.Lock()
	stats, ok := s.statsCache[workspaceID]
	s.statsMu.Unlock()
	if ok {
		return cloneStats(stats), nil
	}
	stats = models.LogStoreStats{Driver: DriverParquet}
	partitions, err := s.listPartitions(workspaceID)
	if err != nil {
		return stats, err
	}
	stats.PartitionCount = len(partitions)

	for _, part := range partitions {
		files, err := partitionFiles(part.dir)
		if err != nil {
			return stats, err
		}
		for _, path := range files {
			rows, minTS, maxTS, size, ok, err := s.cachedParquetFileStats(path)
			if size < 0 {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return stats, err
			}
			stats.DiskBytes += size
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return stats, ctxErr
				}
				continue // skip corrupt partition files
			}
			stats.TotalEvents += rows
			if !ok {
				continue
			}
			extendBounds(&stats, minTS, maxTS)
		}
	}
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if len(s.statsCache) >= 256 {
		clear(s.statsCache)
	}
	s.statsCache[workspaceID] = cloneStats(stats)
	return stats, nil
}

func (s *ParquetStore) cachedParquetFileStats(path string) (rows, minTS, maxTS, size int64, ok bool, err error) {
	key, entry, err := s.cachedParquetFileEntry(path)
	return entry.rows, entry.minTS, entry.maxTS, key.size, entry.ok, err
}

func (s *ParquetStore) removeMetaLocked(path string) {
	delete(s.metaCache, s.metaPathKey[path])
	delete(s.metaPathKey, path)
}

func (s *ParquetStore) evictPathMeta(path string) {
	s.metaMu.Lock()
	s.metaEpoch++
	s.removeMetaLocked(path)
	s.metaMu.Unlock()
}
func (s *ParquetStore) cacheMetaLocked(key parquetMetaKey, entry parquetMetaEntry) {
	if s.metaCache == nil || s.metaPathKey == nil {
		s.metaCache = make(map[parquetMetaKey]parquetMetaEntry)
		s.metaPathKey = make(map[string]parquetMetaKey)
	}
	s.removeMetaLocked(key.path)
	if len(s.metaCache) >= parquetMetaCacheLimit {
		keys := make([]parquetMetaKey, 0, len(s.metaCache))
		for k := range s.metaCache {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return s.metaCache[keys[i]].lastUsed < s.metaCache[keys[j]].lastUsed })
		for _, k := range keys[:len(keys)/4] {
			s.removeMetaLocked(k.path)
		}
	}
	s.metaSeq++
	entry.lastUsed = s.metaSeq
	s.metaCache[key] = entry
	s.metaPathKey[key.path] = key
}

func parquetFileStats(path string) (rows, minTS, maxTS int64, ok bool, err error) {
	_, entry, err := readParquetMetaEntry(path)
	return entry.rows, entry.minTS, entry.maxTS, entry.ok, err
}

func validateParquetRowGroups(pf *parquet.File) error {
	var total int64
	for _, rg := range pf.Metadata().RowGroups {
		if rg.NumRows < 0 {
			return fmt.Errorf("logstore: invalid parquet row group row count %d", rg.NumRows)
		}
		total += rg.NumRows
		foundTS := false
		for _, col := range rg.Columns {
			colPath := col.MetaData.PathInSchema
			if len(colPath) > 0 && colPath[len(colPath)-1] == "timestamp" {
				foundTS = true
				if col.MetaData.NumValues != rg.NumRows {
					return fmt.Errorf("logstore: parquet timestamp values %d != row group rows %d", col.MetaData.NumValues, rg.NumRows)
				}
			}
			if rg.NumRows == 0 && col.MetaData.NumValues != 0 {
				return fmt.Errorf("logstore: zero-row parquet group has %d values", col.MetaData.NumValues)
			}
		}
		if rg.NumRows > 0 && !foundTS {
			return errors.New("logstore: parquet row group missing timestamp column")
		}
	}
	if total != pf.NumRows() {
		return fmt.Errorf("logstore: parquet row group sum %d != file rows %d", total, pf.NumRows())
	}
	return nil
}

func rowGroupTimestampBounds(rg format.RowGroup) (int64, int64, bool) {
	if rg.NumRows <= 0 {
		return 0, 0, false
	}
	for _, col := range rg.Columns {
		colPath := col.MetaData.PathInSchema
		if len(colPath) == 0 || colPath[len(colPath)-1] != "timestamp" {
			continue
		}
		if col.MetaData.Type != format.Int64 || col.MetaData.Statistics.NullCount != 0 || col.MetaData.NumValues != rg.NumRows {
			return 0, 0, false
		}
		lo, hi, ok := columnTimestampBounds(col.MetaData.Statistics)
		if !ok || lo > hi {
			return 0, 0, false
		}
		return lo, hi, true
	}
	return 0, 0, false
}

func columnTimestampBounds(stats format.Statistics) (int64, int64, bool) {
	for _, b := range [][2][]byte{{stats.MinValue, stats.MaxValue}, {stats.Min, stats.Max}} {
		if len(b[0]) == 8 && len(b[1]) == 8 {
			lo, hi := int64(binary.LittleEndian.Uint64(b[0])), int64(binary.LittleEndian.Uint64(b[1]))
			if lo <= hi {
				return lo, hi, true
			}
		}
	}
	return 0, 0, false
}

func (s *ParquetStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := retentionCutoffDay(time.Now().UTC(), retentionDays)
	res, err := s.PruneBefore(ctx, cutoff)
	return res.Deleted, err
}

func (s *ParquetStore) PruneBefore(ctx context.Context, cutoff time.Time) (PruneBeforeResult, error) {
	cutoffDate := time.Date(cutoff.UTC().Year(), cutoff.UTC().Month(), cutoff.UTC().Day(), 0, 0, 0, 0, time.UTC)
	result := PruneBeforeResult{Cutoff: cutoffDate, WorkspaceCutoffs: map[string]time.Time{}}

	budget := 4
	now := time.Now().UTC()
	workspaces, err := os.ReadDir(s.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return result, fmt.Errorf("logstore: list workspaces: %w", err)
	}

	deleted := 0
	for _, wsEntry := range workspaces {
		if err := ctx.Err(); err != nil {
			result.Deleted = deleted
			return result, err
		}
		if !wsEntry.IsDir() || validateWorkspaceID(wsEntry.Name()) != nil {
			continue
		}
		ws := wsEntry.Name()
		lock := s.wsMu(ws)
		lock.Lock()
		n, partialCutoff, err := s.pruneLocked(ctx, ws, cutoffDate, nil)
		lock.Unlock()
		deleted += n
		if err != nil {
			if n > 0 && !partialCutoff.IsZero() {
				result.WorkspaceCutoffs[ws] = partialCutoff
			}
			result.Deleted = deleted
			return result, err
		}
		result.WorkspaceCutoffs[ws] = cutoffDate
		if budget > 0 && !s.disableAutoCompact {
			attempted, _, err := s.compactWorkspace(ctx, ws, s.compactMinFiles)
			if attempted {
				budget--
			}
			if err != nil {
				result.Deleted = deleted
				return result, err
			}
		}
	}
	sweepStaleTempFiles(s.baseDir, now.Add(-time.Hour))
	result.Deleted = deleted
	return result, nil
}

func (s *ParquetStore) pruneLocked(ctx context.Context, ws string, cutoff time.Time, protected map[string]bool) (int, time.Time, error) {
	parts, err := s.listPartitions(ws)
	if err != nil {
		return 0, time.Time{}, err
	}
	// Delete oldest partitions first so partial failures leave a contiguous pruned prefix.
	sort.Slice(parts, func(i, j int) bool { return parts[i].date.Before(parts[j].date) })
	n := 0
	var lastDeleted time.Time
	for _, part := range parts {
		if err := ctx.Err(); err != nil {
			if n > 0 {
				return n, lastDeleted.AddDate(0, 0, 1), err
			}
			return 0, time.Time{}, err
		}
		if protected[part.dir] || !part.date.Before(cutoff) {
			continue
		}
		s.invalidateStats(ws)
		if err := os.RemoveAll(part.dir); err != nil {
			if n > 0 {
				return n, lastDeleted.AddDate(0, 0, 1), err
			}
			return 0, time.Time{}, err
		}
		s.evictDirMeta(part.dir)
		lastDeleted = part.date
		n++
	}
	if n > 0 {
		return n, lastDeleted.AddDate(0, 0, 1), nil
	}
	return 0, time.Time{}, nil
}

func (s *ParquetStore) evictDirMeta(partDir string) {
	prefix := partDir + string(filepath.Separator)
	s.metaMu.Lock()
	s.metaEpoch++
	for path := range s.metaPathKey {
		if strings.HasPrefix(path, prefix) {
			s.removeMetaLocked(path)
		}
	}
	s.metaMu.Unlock()
}

func (s *ParquetStore) maybeCompact(ws, dir string) {
	select {
	case s.compactSem <- struct{}{}:
	default:
		return
	}
	s.closeMu.Lock()
	if s.closeCtx.Err() != nil {
		s.closeMu.Unlock()
		<-s.compactSem
		return
	}
	s.wg.Add(1)
	s.closeMu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() { <-s.compactSem }()
		lock := s.wsMu(ws)
		lock.RLock()
		totalFiles, candidates, pendingJournal, err := s.listCompactionCandidates(dir)
		lock.RUnlock()
		if err != nil || pendingJournal || totalFiles < s.autoCompactMinFiles || len(candidates) < 4 {
			return
		}
		_, _ = s.mergeCandidatesWithMin(s.closeCtx, ws, dir, candidates, 4)
	}()
}

func partitionBatch(dir string, limit int) ([]string, error) {
	f, err := os.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var paths []string
	for len(paths) < limit {
		entries, err := f.ReadDir(32)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && strings.HasSuffix(e.Name(), ".parquet") {
				paths = append(paths, filepath.Join(dir, e.Name()))
				if len(paths) == limit {
					break
				}
			}
		}
	}
	return paths, nil
}

func (s *ParquetStore) CompactWorkspace(ctx context.Context, ws string, minFiles int) (int, error) {
	_, n, err := s.compactWorkspace(ctx, ws, minFiles)
	return n, err
}

func (s *ParquetStore) compactWorkspace(ctx context.Context, ws string, minFiles int) (bool, int, error) {
	if err := validateWorkspaceID(ws); err != nil {
		return false, 0, err
	}
	if s.disableAutoCompact {
		return false, 0, nil
	}
	if minFiles <= 0 {
		minFiles = s.compactMinFiles
	}
	lock := s.wsMu(ws)
	lock.RLock()
	parts, err := s.listPartitions(ws)
	lock.RUnlock()
	if err != nil {
		return false, 0, err
	}
	for _, p := range parts {
		if err := ctx.Err(); err != nil {
			return false, 0, err
		}
		lock.RLock()
		files, err := partitionBatch(p.dir, minFiles)
		lock.RUnlock()
		if err != nil {
			return false, 0, err
		}
		if len(files) >= minFiles {
			n, err := s.CompactPartition(ctx, ws, p.date.Format(partitionDateFmt))
			if err != nil || n > 0 {
				return true, n, err
			}
		}
	}
	return false, 0, nil
}

func (s *ParquetStore) CompactPartition(ctx context.Context, ws, date string) (int, error) {
	if err := validateWorkspaceID(ws); err != nil {
		return 0, err
	}
	if _, err := time.Parse(partitionDateFmt, date); err != nil {
		return 0, err
	}
	if s.disableAutoCompact {
		return 0, nil
	}
	select {
	case s.compactSem <- struct{}{}:
		defer func() { <-s.compactSem }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	dir := filepath.Join(s.baseDir, ws, "dt="+date)
	lock := s.wsMu(ws)
	lock.RLock()
	_, candidates, pendingJournal, err := s.listCompactionCandidates(dir)
	lock.RUnlock()
	if err != nil || pendingJournal {
		return 0, err
	}
	return s.mergeCandidatesWithMin(ctx, ws, dir, candidates, 2)
}

type compactionCandidate struct {
	path string
	size int64
}

func listCompactionCandidates(dir string) (totalParquet int, candidates []compactionCandidate, pendingJournal bool, err error) {
	return listCompactionCandidatesWithLimit(dir, maxCompactionBatchBytes/2)
}

func (s *ParquetStore) listCompactionCandidates(dir string) (totalParquet int, candidates []compactionCandidate, pendingJournal bool, err error) {
	return listCompactionCandidatesWithLimit(dir, s.compactBatchBytes/2)
}

func listCompactionCandidatesWithLimit(dir string, maxCandidate int64) (totalParquet int, candidates []compactionCandidate, pendingJournal bool, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	present := make(map[string]struct{}, len(entries))
	var journals []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".compact-") && strings.HasSuffix(name, ".json") {
			journals = append(journals, name)
			continue
		}
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".parquet") {
			continue
		}
		present[name] = struct{}{}
		totalParquet++
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() || info.Size() >= maxCandidate {
			continue
		}
		candidates = append(candidates, compactionCandidate{path: filepath.Join(dir, name), size: info.Size()})
	}
	// Skip compaction while an unresolved committed journal exists to avoid resurrecting superseded sources.
	for _, jname := range journals {
		raw, readErr := os.ReadFile(filepath.Join(dir, jname))
		if readErr != nil {
			if !errors.Is(readErr, os.ErrNotExist) {
				return totalParquet, nil, true, nil
			}
			continue
		}
		var rec compactionRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.Output == "" {
			return totalParquet, nil, true, nil
		}
		if _, ok := present[rec.Output]; ok {
			return totalParquet, nil, true, nil
		}
	}
	return totalParquet, candidates, false, nil
}

func (s *ParquetStore) mergeCandidatesWithMin(ctx context.Context, ws, dir string, candidates []compactionCandidate, minGroup int) (int, error) {
	files, err := s.selectCompactionFiles(ctx, candidates, minGroup)
	if err != nil || len(files) < 2 {
		return 0, err
	}
	return s.mergeFiles(ctx, ws, dir, files)
}

func (s *ParquetStore) selectCompactionFiles(ctx context.Context, candidates []compactionCandidate, minGroup int) ([]partitionFileMeta, error) {
	maxCandidate := s.compactBatchBytes / 2
	limits := [...]int64{min(int64(256<<10), maxCandidate), min(int64(2<<20), maxCandidate), maxCandidate}
	var tiers [3][]compactionCandidate
	for _, c := range candidates {
		if c.size >= limits[2] {
			continue
		}
		tier := 0
		for tier < 2 && c.size >= limits[tier] {
			tier++
		}
		tiers[tier] = append(tiers[tier], c)
	}
	for _, tier := range tiers {
		if len(tier) < minGroup {
			continue
		}
		sort.Slice(tier, func(i, j int) bool {
			if tier[i].size == tier[j].size {
				return tier[i].path < tier[j].path
			}
			return tier[i].size < tier[j].size
		})
		var packed []partitionFileMeta
		bytesLeft := s.compactBatchBytes
		byteLimited := false
		for _, c := range tier {
			if len(packed) >= 32 {
				break
			}
			if c.size > bytesLeft {
				byteLimited = true
				break
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if key, entry, err := s.cachedParquetFileEntry(c.path); err == nil && entry.ok {
				if key.size > bytesLeft {
					byteLimited = true
					break
				}
				packed = append(packed, partitionFileMetaFromEntry(key, entry))
				bytesLeft -= key.size
			}
		}
		if len(packed) >= minGroup || (byteLimited && len(packed) >= 2) {
			return packed, nil
		}
	}
	return nil, nil
}

func (s *ParquetStore) mergeFiles(ctx context.Context, ws, dir string, files []partitionFileMeta) (int, error) {
	if len(files) < 2 {
		return 0, nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].maxTS > files[j].maxTS })
	tmp, err := os.CreateTemp(s.baseDir, ".tmp-*.parquet")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	w := parquet.NewGenericWriter[parquetRow](tmp,
		parquet.Compression(&parquet.Zstd),
		parquet.PageBufferSize(32<<10),
		parquet.MaxRowsPerRowGroup(4096),
		parquet.ColumnPageBuffers(parquet.NewFileBufferPool(s.baseDir, ".tmp-*.parquet")),
	)
	var meta parquetMetaEntry
	var haveWritten bool
	var lastTS int64
	var lastID string
	var sameKeyRows []parquetRow
	var sameKeyHasNonAudit bool
	var writeErr error
	var skipped bool
	var curBucketKey int64
	haveBucket := false
	curBucket := make([]parquetRow, 0, 256)
	flushBucket := func() error {
		if len(curBucket) == 0 {
			return nil
		}
		rows := curBucket
		slices.SortFunc(rows, func(a, b parquetRow) int {
			if c := strings.Compare(a.Source, b.Source); c != 0 {
				return c
			}
			if c := strings.Compare(a.HostID, b.HostID); c != 0 {
				return c
			}
			if a.Timestamp != b.Timestamp {
				if a.Timestamp > b.Timestamp {
					return -1
				}
				return 1
			}
			return strings.Compare(b.ID, a.ID)
		})
		for start := 0; start < len(rows); {
			end := start + 1
			for end < len(rows) && end-start < 4096 && rows[end].Source == rows[start].Source {
				end++
			}
			chunk := rows[start:end]
			slices.SortStableFunc(chunk, func(a, b parquetRow) int {
				if a.Timestamp != b.Timestamp {
					if a.Timestamp > b.Timestamp {
						return -1
					}
					return 1
				}
				return strings.Compare(b.ID, a.ID)
			})
			s := parquetRowGroupSummary{
				rows:     int64(len(chunk)),
				minTS:    chunk[len(chunk)-1].Timestamp,
				maxTS:    chunk[0].Timestamp,
				tsOK:     true,
				host:     summarizeRowStringBounds(chunk, func(r parquetRow) string { return r.HostID }),
				source:   summarizeRowStringBounds(chunk, func(r parquetRow) string { return r.Source }),
				category: summarizeRowStringBounds(chunk, func(r parquetRow) string { return r.Category }),
				severity: summarizeRowStringBounds(chunk, func(r parquetRow) string { return r.Severity }),
			}
			for off := 0; off < len(chunk); off += 256 {
				batch := chunk[off:min(off+256, len(chunk))]
				if _, err := w.Write(batch); err != nil {
					return err
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
			meta.rowGroups = append(meta.rowGroups, s)
			start = end
		}
		curBucket = curBucket[:0]
		return nil
	}
	scanErr := scanPartitionMerged(ctx, files, scanBounds{}, nil, func(string, error) { skipped = true }, func(row *scanRow) (bool, error) {
		if skipped {
			return false, nil
		}
		full, err := row.materialize()
		if err != nil {
			return false, err
		}
		sameKey := haveWritten && full.Timestamp == lastTS && full.ID == lastID
		isAudit := strings.EqualFold(full.Source, "audit")
		if !sameKey {
			sameKeyRows = sameKeyRows[:0]
			sameKeyHasNonAudit = false
		} else if isAudit {
			if slices.Contains(sameKeyRows, full) {
				return true, nil
			}
		} else if sameKeyHasNonAudit {
			return true, nil
		}
		haveWritten = true
		lastTS = full.Timestamp
		lastID = full.ID
		sameKeyRows = append(sameKeyRows, full)
		if !isAudit {
			sameKeyHasNonAudit = true
		}
		if !meta.ok {
			meta.minTS, meta.maxTS, meta.ok = full.Timestamp, full.Timestamp, true
		} else {
			if full.Timestamp < meta.minTS {
				meta.minTS = full.Timestamp
			}
			if full.Timestamp > meta.maxTS {
				meta.maxTS = full.Timestamp
			}
		}
		meta.rows++
		bucketKey := full.Timestamp / int64(time.Hour)
		if haveBucket && bucketKey != curBucketKey {
			if err := flushBucket(); err != nil {
				writeErr = err
				return false, nil
			}
		}
		haveBucket = true
		curBucketKey = bucketKey
		curBucket = append(curBucket, full)
		return true, nil
	})
	if scanErr == nil && writeErr == nil && !skipped && haveBucket {
		writeErr = flushBucket()
	}
	if writeErr == nil && !skipped && meta.ok {
		meta.host, meta.source, meta.category, meta.severity = summarizeFileStringBounds(meta.rowGroups)
	}
	if err := errors.Join(scanErr, writeErr, w.Close(), tmp.Close()); err != nil {
		return 0, err
	}
	if skipped || !meta.ok {
		return 0, nil
	}
	info, err := os.Stat(tmp.Name())
	if err != nil {
		return 0, err
	}
	lock := s.wsMu(ws)
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	for _, f := range files {
		if _, err := os.Stat(f.path); errors.Is(err, os.ErrNotExist) {
			return 0, nil
		} else if err != nil {
			return 0, err
		}
	}
	h := sha256.New()
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = filepath.Base(f.path)
	}
	sort.Strings(names)
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte{0})
	}
	tag := hex.EncodeToString(h.Sum(nil))[:8]
	outBase := fmt.Sprintf("%019d-cmp-%s.parquet", meta.maxTS, tag)
	path := filepath.Join(dir, outBase)
	journalPath := filepath.Join(dir, ".compact-"+tag+".json")
	if err := writeCompactionRecord(dir, journalPath, compactionRecord{Output: outBase, Sources: names}); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(journalPath)
		return 0, err
	}
	s.invalidateStats(ws)
	meta.info = info
	s.metaMu.Lock()
	s.cacheMetaLocked(parquetMetaKey{path, info.Size(), info.ModTime().UnixNano()}, meta)
	s.metaMu.Unlock()
	removed := 0
	var removeErr error
	for _, f := range files {
		if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErr = errors.Join(removeErr, err)
			continue
		}
		s.evictPathMeta(f.path)
		removed++
	}
	if removeErr == nil {
		_ = os.Remove(journalPath)
	}
	return removed, removeErr
}

type compactionRecord struct {
	Output  string   `json:"output"`
	Sources []string `json:"sources"`
}

func writeCompactionRecord(dir, dst string, rec compactionRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-compact-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func recoverAllCompactions(baseDir string) {
	wsEntries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	for _, ws := range wsEntries {
		if !ws.IsDir() || strings.HasPrefix(ws.Name(), ".") {
			continue
		}
		wsDir := filepath.Join(baseDir, ws.Name())
		parts, err := os.ReadDir(wsDir)
		if err != nil {
			continue
		}
		for _, part := range parts {
			if !part.IsDir() || !strings.HasPrefix(part.Name(), "dt=") {
				continue
			}
			recoverPartitionCompactions(filepath.Join(wsDir, part.Name()))
		}
	}
}

func recoverPartitionCompactions(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	present := make(map[string]struct{}, len(entries))
	var journals []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".compact-") && strings.HasSuffix(name, ".json") {
			journals = append(journals, name)
		} else if !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".parquet") {
			present[name] = struct{}{}
		}
	}
	for _, jname := range journals {
		jpath := filepath.Join(dir, jname)
		raw, err := os.ReadFile(jpath)
		if err != nil {
			continue
		}
		var rec compactionRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.Output == "" {
			_ = os.Remove(jpath)
			continue
		}
		if _, ok := present[rec.Output]; !ok {
			_ = os.Remove(jpath)
			continue
		}
		allRemoved := true
		for _, src := range rec.Sources {
			if _, exists := present[src]; exists {
				if err := os.Remove(filepath.Join(dir, src)); err != nil && !errors.Is(err, os.ErrNotExist) {
					allRemoved = false
				}
			}
		}
		if allRemoved {
			_ = os.Remove(jpath)
		}
	}
}

func (s *ParquetStore) Close() error {
	s.closeMu.Lock()
	s.cancel()
	s.closeMu.Unlock()
	s.wg.Wait()
	return nil
}

func (s *ParquetStore) listPartitions(workspaceID string) ([]partition, error) {
	wsDir := filepath.Join(s.baseDir, workspaceID)
	entries, err := os.ReadDir(wsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("logstore: list partitions: %w", err)
	}
	partitions := make([]partition, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "dt=") {
			continue
		}
		date, err := time.Parse(partitionDateFmt, strings.TrimPrefix(entry.Name(), "dt="))
		if err != nil {
			continue
		}
		partitions = append(partitions, partition{date: date, dir: filepath.Join(wsDir, entry.Name())})
	}
	sort.Slice(partitions, func(i, j int) bool {
		return partitions[i].date.After(partitions[j].date)
	})
	return partitions, nil
}

func partitionFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("logstore: list partition files: %w", err)
	}
	present := make(map[string]struct{}, len(entries))
	var journals []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".compact-") && strings.HasSuffix(name, ".json") {
			journals = append(journals, name)
			continue
		}
		if !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".parquet") {
			present[name] = struct{}{}
		}
	}
	// Exclude superseded source files whenever a committed compaction journal is present.
	superseded := make(map[string]struct{})
	for _, jname := range journals {
		raw, err := os.ReadFile(filepath.Join(dir, jname))
		if err != nil {
			continue
		}
		var rec compactionRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.Output == "" {
			continue
		}
		if _, ok := present[rec.Output]; !ok {
			continue
		}
		for _, src := range rec.Sources {
			superseded[src] = struct{}{}
		}
	}
	files := make([]string, 0, len(present))
	for name := range present {
		if _, skip := superseded[name]; skip {
			continue
		}
		files = append(files, filepath.Join(dir, name))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	return files, nil
}

func utcDate(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}
