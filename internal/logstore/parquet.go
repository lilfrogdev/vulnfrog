package logstore

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	defaultQueryLimit = 200
	maxQueryLimit     = 2000
	partitionDateFmt  = "2006-01-02"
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
	statsMu     sync.Mutex
	statsCache  map[string]models.LogStoreStats
	metaMu      sync.Mutex
	metaCache   map[parquetMetaKey]parquetMetaEntry
	metaPathKey map[string]parquetMetaKey
	metaSeq     uint64
	footerReads atomic.Int64
	baseDir     string
	mu          sync.RWMutex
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
	return &ParquetStore{baseDir: baseDir,
		statsCache:  make(map[string]models.LogStoreStats),
		metaCache:   make(map[parquetMetaKey]parquetMetaEntry),
		metaPathKey: make(map[string]parquetMetaKey),
	}, nil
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
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range staged {
		if err := ctx.Err(); err != nil {
			return staged[:committed], err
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
			return staged[:committed], fmt.Errorf("logstore: create partition: %w", err)
		}
		path := filepath.Join(dir, fmt.Sprintf("%019d-%s.parquet", now.UnixNano(), randomHex(4)))
		if err := os.Rename(file.Path, path); err != nil {
			s.invalidateStats(workspaceID)
			return staged[:committed], fmt.Errorf("logstore: commit partition: %w", err)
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

	s.mu.RLock()
	defer s.mu.RUnlock()

	partitions, err := s.listPartitions(workspaceID)
	if err != nil {
		return result, err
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
	recordSkip := func(path string) {
		result.Partial = true
		skipped++
		if skipped <= 5 {
			result.Warnings = append(result.Warnings, "skipped unreadable partition file "+filepath.Base(path))
		}
	}

scan:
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
		files, err := partitionFiles(part.dir)
		if err != nil {
			return result, err
		}
		eligible := make([]partitionFileMeta, 0, len(files))
		for _, path := range files {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			_, minTS, maxTS, _, ok, statErr := s.cachedParquetFileStats(path)
			if statErr != nil {
				recordSkip(path)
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
				matched = append(matched, eventFromRow(row))
			}
			return true
		}); err != nil {
			return result, err
		}
		if scanCapHit {
			break scan
		}
	}
	if skipped > 5 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("skipped %d additional unreadable partition files", skipped-5))
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Timestamp.Equal(matched[j].Timestamp) {
			return matched[i].ID > matched[j].ID
		}
		return matched[i].Timestamp.After(matched[j].Timestamp)
	})
	limitTruncated := len(matched) > limit
	if limitTruncated {
		matched = matched[:limit]
	}

	stats, err := s.statsLocked(ctx, workspaceID)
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

func scanPartitionMerged(ctx context.Context, files []partitionFileMeta, cursorTS time.Time, cursorID string, onSkip func(string), visit func(parquetRow) bool) error {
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
				onSkip(meta.path)
				continue
			}
			ok, err := sc.nextEligible(cursorTS, cursorID)
			if err != nil {
				sc.close()
				onSkip(meta.path)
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
			onSkip(top.path)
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
	ts := time.Unix(0, row.Timestamp).UTC()
	if !q.Since.IsZero() && ts.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && ts.After(q.Until) {
		return false
	}
	if needle == "" {
		return true
	}
	for _, v := range [...]string{row.Message, row.Actor, row.SrcIP, row.Process, row.Hostname, row.Category, row.Source} {
		if strings.Contains(strings.ToLower(v), needle) {
			return true
		}
	}
	if !hasFields(row.FieldsJSON) {
		return false
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err != nil {
		return false
	}
	for _, value := range fields {
		if strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func rowActorMatches(row parquetRow, needle string) bool {
	if strings.Contains(strings.ToLower(row.Actor), needle) {
		return true
	}
	if !hasFields(row.FieldsJSON) {
		return false
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(row.FieldsJSON), &fields); err != nil {
		return false
	}
	for _, key := range []string{"client_id", "actor_id"} {
		if strings.Contains(strings.ToLower(fields[key]), needle) {
			return true
		}
	}
	return false
}

func (s *ParquetStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return models.LogStoreStats{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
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
	defer s.statsMu.Unlock()
	if stats, ok := s.statsCache[workspaceID]; ok {
		return cloneStats(stats), nil
	}
	stats := models.LogStoreStats{Driver: DriverParquet}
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
				if os.IsNotExist(err) {
					continue
				}
				return stats, fmt.Errorf("logstore: stat partition: %w", err)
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
	if len(s.statsCache) >= 256 {
		clear(s.statsCache)
	}
	s.statsCache[workspaceID] = cloneStats(stats)
	return stats, nil
}

func (s *ParquetStore) cachedParquetFileStats(path string) (rows, minTS, maxTS, size int64, ok bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.metaMu.Lock()
			s.removeMetaLocked(path)
			s.metaMu.Unlock()
		}
		return 0, 0, 0, -1, false, err
	}
	key := parquetMetaKey{path: path, size: info.Size(), modTime: info.ModTime().UnixNano()}
	s.metaMu.Lock()
	if entry, hit := s.metaCache[key]; hit {
		s.metaSeq++
		entry.lastUsed = s.metaSeq
		s.metaCache[key] = entry
		s.metaMu.Unlock()
		return entry.rows, entry.minTS, entry.maxTS, key.size, entry.ok, nil
	}
	s.metaMu.Unlock()

	s.footerReads.Add(1)
	rows, minTS, maxTS, ok, err = parquetFileStats(path)
	if err == nil {
		s.cacheMeta(key, parquetMetaEntry{rows: rows, minTS: minTS, maxTS: maxTS, ok: ok})
	}
	return rows, minTS, maxTS, key.size, ok, err
}

func (s *ParquetStore) removeMetaLocked(path string) {
	delete(s.metaCache, s.metaPathKey[path])
	delete(s.metaPathKey, path)
}

func (s *ParquetStore) cacheMeta(key parquetMetaKey, entry parquetMetaEntry) {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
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
		read, readErr := parquet.ReadFile[parquetRow](path)
		if readErr != nil {
			return 0, 0, 0, false, fmt.Errorf("logstore: read timestamps: %w", readErr)
		}
		for i, row := range read {
			if i == 0 || row.Timestamp < minTS {
				minTS = row.Timestamp
			}
			if i == 0 || row.Timestamp > maxTS {
				maxTS = row.Timestamp
			}
		}
		ok = len(read) > 0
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

	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidateStats("")
	now := time.Now().UTC()
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -retentionDays)

	workspaces, err := os.ReadDir(s.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("logstore: list workspaces: %w", err)
	}

	deleted := 0
	for _, wsEntry := range workspaces {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		if !wsEntry.IsDir() || validateWorkspaceID(wsEntry.Name()) != nil {
			continue
		}
		wsDir := filepath.Join(s.baseDir, wsEntry.Name())
		entries, err := os.ReadDir(wsDir)
		if err != nil {
			return deleted, fmt.Errorf("logstore: list partitions: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "dt=") {
				continue
			}
			date, err := time.Parse(partitionDateFmt, strings.TrimPrefix(entry.Name(), "dt="))
			if err != nil {
				continue
			}
			if !date.Before(cutoff) {
				continue
			}
			partDir := filepath.Join(wsDir, entry.Name())
			if err := os.RemoveAll(partDir); err != nil {
				return deleted, fmt.Errorf("logstore: prune partition: %w", err)
			}
			s.evictDirMeta(partDir)
			deleted++
		}
	}
	sweepStaleTempFiles(s.baseDir, now.Add(-time.Hour))
	return deleted, nil
}

func (s *ParquetStore) evictDirMeta(partDir string) {
	prefix := partDir + string(filepath.Separator)
	s.metaMu.Lock()
	for path := range s.metaPathKey {
		if strings.HasPrefix(path, prefix) {
			s.removeMetaLocked(path)
		}
	}
	s.metaMu.Unlock()
}

func (s *ParquetStore) Close() error { return nil }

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
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || !strings.HasSuffix(entry.Name(), ".parquet") {
			continue
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	return files, nil
}

func utcDate(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}
