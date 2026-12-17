package logstore

import (
	"bytes"
	"container/heap"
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
	defaultCompactionMinFiles = 16
	autoCompactMinFiles       = 32
	maxCompactionBatchBytes   = 16 << 20
	defaultQueryLimit         = 200
	maxQueryLimit             = 2000
	partitionDateFmt          = "2006-01-02"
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

const parquetMetaCacheLimit = 4096

type parquetMetaKey struct {
	path          string
	size, modTime int64
}
type parquetMetaEntry struct {
	rows, minTS, maxTS int64
	ok                 bool
	lastUsed           uint64
}
type ParquetStore struct {
	statsMu            sync.Mutex
	statsCache         map[string]models.LogStoreStats
	metaMu             sync.Mutex
	metaCache          map[parquetMetaKey]parquetMetaEntry
	metaPathKey        map[string]parquetMetaKey
	metaSeq            uint64
	footerReads        atomic.Int64
	baseDir            string
	wsLocksMu          sync.Mutex
	wsLocks            map[string]*sync.RWMutex
	disableAutoCompact bool
	compactSem         chan struct{}
	closeMu            sync.Mutex
	closeCtx           context.Context
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	metaEpoch          uint64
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

func NewParquetStore(baseDir string) (*ParquetStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("logstore: parquet base directory is required")
	}
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return nil, fmt.Errorf("logstore: create base directory: %w", err)
	}
	sweepStaleTempFiles(baseDir, time.Now().UTC().Add(-time.Hour))
	recoverAllCompactions(baseDir)
	ctx, cancel := context.WithCancel(context.Background())
	return &ParquetStore{baseDir: baseDir, wsLocks: make(map[string]*sync.RWMutex), closeCtx: ctx, cancel: cancel, compactSem: make(chan struct{}, 1),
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
	writer := parquet.NewGenericWriter[parquetRow](&buf, parquet.Compression(&parquet.Zstd))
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
	if hasFields(row.FieldsJSON) {
		fields := make(map[string]string)
		if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err == nil && len(fields) > 0 {
			evt.Fields = fields
		}
	}
	return evt
}

func (s *ParquetStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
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

	var sinceDate, untilDate time.Time
	if !q.Since.IsZero() {
		sinceDate = utcDate(q.Since)
	}
	if !q.Until.IsZero() {
		untilDate = utcDate(q.Until)
	}

	prepared := preparedQuery{LogQuery: q}
	prepared.Query = strings.ToLower(q.Query)
	prepared.Actor = strings.ToLower(strings.TrimSpace(q.Actor))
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

	type partitionSnapshot struct {
		dir   string
		files []string
	}
	lock := s.wsMu(workspaceID)
	lock.RLock()
	partitions, err := s.listPartitions(workspaceID)
	var snapshot []partitionSnapshot
	for _, part := range partitions {
		if !cursorTS.IsZero() && part.date.After(utcDate(cursorTS)) {
			continue
		}
		if !sinceDate.IsZero() && part.date.Before(sinceDate) {
			continue
		}
		if !untilDate.IsZero() && part.date.After(untilDate) {
			continue
		}
		var files []string
		files, err = partitionFiles(part.dir)
		if err != nil {
			break
		}
		snapshot = append(snapshot, partitionSnapshot{dir: part.dir, files: files})
	}
	lock.RUnlock()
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

			eligible := make([]partitionFileMeta, 0, len(files))
			for _, path := range files {
				if err := ctx.Err(); err != nil {
					return result, err
				}
				_, minTS, maxTS, _, ok, statErr := s.cachedParquetFileStats(path)
				if statErr != nil {
					recordSkip(path, statErr)
					continue
				}
				if !ok {
					continue
				}
				if !q.Since.IsZero() && maxTS < q.Since.UTC().UnixNano() {
					continue
				}
				if !q.Until.IsZero() && minTS > q.Until.UTC().UnixNano() {
					continue
				}
				if !cursorTS.IsZero() {
					if cursorID == "" && minTS >= cursorTS.UnixNano() {
						continue
					}
					if cursorID != "" && minTS > cursorTS.UnixNano() {
						continue
					}
				}
				eligible = append(eligible, partitionFileMeta{path: path, minTS: minTS, maxTS: maxTS})
			}
			// Order by max event timestamp so scan-cap cursors never skip newer unvisited files.
			sort.Slice(eligible, func(i, j int) bool {
				if eligible[i].maxTS == eligible[j].maxTS {
					return eligible[i].path > eligible[j].path
				}
				return eligible[i].maxTS > eligible[j].maxTS
			})

			if err := scanPartitionMerged(ctx, eligible, cursorTS, cursorID, recordSkip, func(row parquetRow) bool {
				if scanned >= parquetMaxScanRows {
					scanCapHit = true
					return false
				}
				scanned++
				if scanned == 1 || row.Timestamp < lastScannedTS || (row.Timestamp == lastScannedTS && row.ID < lastScannedID) {
					lastScannedTS = row.Timestamp
					lastScannedID = row.ID
				}
				if matchesQuery(row, &prepared) {
					total++
					if total <= limit {
						matched = append(matched, eventFromRow(row))
					}
				}
				return true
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
				lock.RLock()
				refreshed, listErr := partitionFiles(ps.dir)
				lock.RUnlock()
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
		if scanCapHit {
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

	type partitionSnapshot struct {
		dir   string
		files []string
	}
	lock := s.wsMu(workspaceID)
	lock.RLock()
	partitions, listErr := s.listPartitions(workspaceID)
	var snapshot []partitionSnapshot
	for _, part := range partitions {
		var files []string
		files, listErr = partitionFiles(part.dir)
		if listErr != nil {
			break
		}
		snapshot = append(snapshot, partitionSnapshot{dir: part.dir, files: files})
	}
	lock.RUnlock()
	if listErr != nil {
		return partial, warnings, listErr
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

			eligible := make([]partitionFileMeta, 0, len(files))
			for _, path := range files {
				if err := ctx.Err(); err != nil {
					return partial, warnings, err
				}
				_, minTS, maxTS, _, ok, statErr := s.cachedParquetFileStats(path)
				if statErr != nil {
					recordSkip(path, statErr)
					continue
				}
				if !ok {
					continue
				}
				eligible = append(eligible, partitionFileMeta{path: path, minTS: minTS, maxTS: maxTS})
			}
			sort.Slice(eligible, func(i, j int) bool {
				if eligible[i].maxTS == eligible[j].maxTS {
					return eligible[i].path > eligible[j].path
				}
				return eligible[i].maxTS > eligible[j].maxTS
			})

			if err := scanPartitionMerged(ctx, eligible, time.Time{}, "", recordSkip, func(row parquetRow) bool {
				if !strings.EqualFold(row.Source, "audit") {
					return true
				}
				if err := visit(eventFromRow(row)); err != nil {
					visitErr = err
					return false
				}
				return true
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
				lock.RLock()
				refreshed, listErr := partitionFiles(ps.dir)
				lock.RUnlock()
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

type partitionFileMeta struct {
	path  string
	minTS int64
	maxTS int64
}

type parquetFileScanner struct {
	path   string
	f      *os.File
	reader *parquet.GenericReader[parquetRow]
	buf    []parquetRow
	idx    int
	n      int
	eof    bool
	cur    parquetRow
}

func openParquetFileScanner(path string) (*parquetFileScanner, error) {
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
	return &parquetFileScanner{
		path:   path,
		f:      f,
		reader: parquet.NewGenericReader[parquetRow](file),
		buf:    make([]parquetRow, 256),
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

func (sc *parquetFileScanner) nextEligible(cursorTS time.Time, cursorID string) (bool, error) {
	cns := cursorTS.UnixNano()
	hasCursor := !cursorTS.IsZero()
	for {
		if sc.idx >= sc.n {
			if sc.eof {
				return false, nil
			}
			n, err := sc.reader.Read(sc.buf)
			if err != nil && err != io.EOF {
				return false, err
			}
			if err == io.EOF {
				sc.eof = true
			}
			if n == 0 {
				if sc.eof {
					return false, nil
				}
				return false, io.ErrNoProgress
			}
			sc.n = n
			sc.idx = 0
		}
		row := sc.buf[sc.idx]
		sc.idx++
		if hasCursor {
			if cursorID == "" && row.Timestamp >= cns {
				continue
			}
			if cursorID != "" && (row.Timestamp > cns || (row.Timestamp == cns && row.ID >= cursorID)) {
				continue
			}
		}
		sc.cur = row
		return true, nil
	}
}

type parquetScannerHeap []*parquetFileScanner

func (h parquetScannerHeap) Len() int { return len(h) }

func (h parquetScannerHeap) Less(i, j int) bool {
	if h[i].cur.Timestamp == h[j].cur.Timestamp {
		return h[i].cur.ID > h[j].cur.ID
	}
	return h[i].cur.Timestamp > h[j].cur.Timestamp
}

func (h parquetScannerHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *parquetScannerHeap) Push(x any) { *h = append(*h, x.(*parquetFileScanner)) }

func (h *parquetScannerHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func scanPartitionMerged(ctx context.Context, files []partitionFileMeta, cursorTS time.Time, cursorID string, onSkip func(string, error), visit func(parquetRow) bool) error {
	var h parquetScannerHeap
	defer func() {
		for _, sc := range h {
			sc.close()
		}
	}()

	nextIdx := 0
	openNext := func() error {
		for nextIdx < len(files) && (len(h) == 0 || files[nextIdx].maxTS >= h[0].cur.Timestamp) {
			if err := ctx.Err(); err != nil {
				return err
			}
			meta := files[nextIdx]
			nextIdx++
			sc, err := openParquetFileScanner(meta.path)
			if err != nil {
				onSkip(meta.path, err)
				continue
			}
			ok, err := sc.nextEligible(cursorTS, cursorID)
			if err != nil {
				sc.close()
				onSkip(meta.path, err)
				continue
			}
			if !ok {
				sc.close()
				continue
			}
			heap.Push(&h, sc)
		}
		return nil
	}

	if err := openNext(); err != nil {
		return err
	}
	for len(h) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		top := h[0]
		if !visit(top.cur) {
			return nil
		}
		ok, err := top.nextEligible(cursorTS, cursorID)
		if err != nil {
			heap.Pop(&h)
			top.close()
			onSkip(top.path, err)
		} else if !ok {
			heap.Pop(&h)
			top.close()
		} else {
			heap.Fix(&h, 0)
		}
		if err := openNext(); err != nil {
			return err
		}
	}
	return nil
}

func hasFields(v string) bool { return v != "" && v != "{}" && v != "null" }

type preparedQuery struct{ models.LogQuery }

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

func matchesQuery(row parquetRow, q *preparedQuery) bool {
	needle := q.Query
	if q.HostID != "" && row.HostID != q.HostID {
		return false
	}
	if q.Source != "" && !strings.EqualFold(row.Source, q.Source) {
		return false
	}
	if q.ExcludeSource != "" && strings.EqualFold(row.Source, q.ExcludeSource) {
		return false
	}
	if q.Category != "" && !strings.EqualFold(row.Category, q.Category) {
		return false
	}
	if q.Severity != "" && !strings.EqualFold(row.Severity, string(q.Severity)) {
		return false
	}
	if actor := q.Actor; actor != "" && !rowActorMatches(row, actor) {
		return false
	}
	if !q.Since.IsZero() && row.Timestamp < q.Since.UTC().UnixNano() {
		return false
	}
	if !q.Until.IsZero() && row.Timestamp > q.Until.UTC().UnixNano() {
		return false
	}
	if needle == "" {
		return true
	}
	for _, v := range [...]string{row.Message, row.Actor, row.SrcIP, row.Process, row.Hostname, row.Category, row.Source} {
		if containsFoldLower(v, needle) {
			return true
		}
	}
	if !hasFields(row.FieldsJSON) || (!containsFoldLower(row.FieldsJSON, needle) && !strings.Contains(row.FieldsJSON, `\`)) {
		return false
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err != nil {
		return false
	}
	for _, value := range fields {
		if containsFoldLower(value, needle) {
			return true
		}
	}
	return false
}

func rowActorMatches(row parquetRow, needle string) bool {
	if containsFoldLower(row.Actor, needle) {
		return true
	}
	if !hasFields(row.FieldsJSON) || (!strings.Contains(row.FieldsJSON, `"client_id"`) && !strings.Contains(row.FieldsJSON, `"actor_id"`)) {
		return false
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err != nil {
		return false
	}
	for _, key := range []string{"client_id", "actor_id"} {
		if containsFoldLower(fields[key], needle) {
			return true
		}
	}
	return false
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
	s.metaMu.Lock()
	epoch := s.metaEpoch
	key := s.metaPathKey[path]
	if entry, hit := s.metaCache[key]; hit {
		s.metaSeq++
		entry.lastUsed = s.metaSeq
		s.metaCache[key] = entry
		s.metaMu.Unlock()
		return entry.rows, entry.minTS, entry.maxTS, key.size, entry.ok, nil
	}
	s.metaMu.Unlock()

	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, 0, -1, false, err
	}
	key = parquetMetaKey{path: path, size: info.Size(), modTime: info.ModTime().UnixNano()}
	s.footerReads.Add(1)
	rows, minTS, maxTS, ok, err = parquetFileStats(path)
	if err == nil {
		s.metaMu.Lock()
		if epoch == s.metaEpoch {
			s.cacheMetaLocked(key, parquetMetaEntry{rows: rows, minTS: minTS, maxTS: maxTS, ok: ok})
		}
		s.metaMu.Unlock()
	}
	return rows, minTS, maxTS, key.size, ok, err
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
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, false, fmt.Errorf("logstore: open partition: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return 0, 0, 0, false, fmt.Errorf("logstore: stat partition: %w", err)
	}
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		return 0, 0, 0, false, fmt.Errorf("logstore: open parquet metadata: %w", err)
	}
	rows = pf.NumRows()
	for _, rg := range pf.Metadata().RowGroups {
		for _, col := range rg.Columns {
			colPath := col.MetaData.PathInSchema
			if len(colPath) == 0 || colPath[len(colPath)-1] != "timestamp" {
				continue
			}
			lo, hi, found := columnTimestampBounds(col.MetaData.Statistics)
			if !found {
				continue
			}
			if !ok || lo < minTS {
				minTS = lo
			}
			if !ok || hi > maxTS {
				maxTS = hi
			}
			ok = true
		}
	}
	if !ok && rows > 0 {
		type timestampRow struct {
			Timestamp int64 `parquet:"timestamp"`
		}
		reader := parquet.NewGenericReader[timestampRow](pf)
		defer reader.Close()
		var batch [256]timestampRow
		for {
			n, err := reader.Read(batch[:])
			for _, row := range batch[:n] {
				if !ok || row.Timestamp < minTS {
					minTS = row.Timestamp
				}
				if !ok || row.Timestamp > maxTS {
					maxTS = row.Timestamp
				}
				ok = true
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return 0, 0, 0, false, fmt.Errorf("logstore: read timestamps: %w", err)
			}
			if n == 0 {
				return 0, 0, 0, false, io.ErrNoProgress
			}
		}
	}
	return rows, minTS, maxTS, ok, nil
}

func columnTimestampBounds(stats format.Statistics) (int64, int64, bool) {
	for _, b := range [][2][]byte{{stats.MinValue, stats.MaxValue}, {stats.Min, stats.Max}} {
		if len(b[0]) >= 8 && len(b[1]) >= 8 {
			return int64(binary.LittleEndian.Uint64(b[0][:8])), int64(binary.LittleEndian.Uint64(b[1][:8])), true
		}
	}
	return 0, 0, false
}

func (s *ParquetStore) Prune(ctx context.Context, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -retentionDays)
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
			attempted, _, err := s.compactWorkspace(ctx, ws, defaultCompactionMinFiles)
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
		files, err := partitionBatch(dir, autoCompactMinFiles)
		lock.RUnlock()
		if err != nil || len(files) < autoCompactMinFiles {
			return
		}
		_, _ = s.mergeFiles(s.closeCtx, ws, dir, files)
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
		minFiles = defaultCompactionMinFiles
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
			return true, n, err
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
	paths, err := partitionBatch(dir, 256)
	lock.RUnlock()
	if err != nil {
		return 0, err
	}
	return s.mergeFiles(ctx, ws, dir, paths)
}

func (s *ParquetStore) mergeFiles(ctx context.Context, ws, dir string, paths []string) (int, error) {
	if len(paths) < 2 {
		return 0, nil
	}
	var files []partitionFileMeta
	var bytesLeft int64 = maxCompactionBatchBytes
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > bytesLeft {
			continue
		}
		_, lo, hi, size, ok, err := s.cachedParquetFileStats(path)
		if err != nil || !ok || size > bytesLeft {
			continue
		}
		files = append(files, partitionFileMeta{path, lo, hi})
		bytesLeft -= size
		if len(files) == 32 {
			break
		}
	}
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
	var lastID string
	var sameKeyRows []parquetRow
	var writeErr error
	var skipped bool
	var buf [1]parquetRow
	scanErr := scanPartitionMerged(ctx, files, time.Time{}, "", func(string, error) { skipped = true }, func(row parquetRow) bool {
		if skipped {
			return false
		}
		sameKey := meta.ok && row.Timestamp == meta.minTS && row.ID == lastID
		if !sameKey {
			sameKeyRows = sameKeyRows[:0]
		} else if strings.EqualFold(row.Source, "audit") {
			if slices.Contains(sameKeyRows, row) {
				return true
			}
		} else {
			return true
		}
		if !meta.ok {
			meta.maxTS = row.Timestamp
			meta.ok = true
		}
		meta.minTS = row.Timestamp
		meta.rows++
		lastID = row.ID
		sameKeyRows = append(sameKeyRows, row)
		buf[0] = row
		_, writeErr = w.Write(buf[:])
		return writeErr == nil
	})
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
