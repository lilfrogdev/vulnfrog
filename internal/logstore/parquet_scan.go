package logstore

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
)

type parquetStringBounds struct {
	min, max string
	ok       bool
}

type parquetRowGroupSummary struct {
	rows     int64
	minTS    int64
	maxTS    int64
	tsOK     bool
	host     parquetStringBounds
	source   parquetStringBounds
	category parquetStringBounds
	severity parquetStringBounds
}

func containsNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return true
		}
	}
	return false
}

func asciiUpperFold(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case 's', 'S':
			b.WriteString("\u017f")
		case 'k', 'K':
			b.WriteString("\u212a")
		default:
			if c >= 'A' && c <= 'Z' {
				b.WriteByte(c + ('a' - 'A'))
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

func asciiFoldRangePrunes(b parquetStringBounds, target string) bool {
	if !b.ok || target == "" || containsNonASCII(target) {
		return false
	}
	if b.min == b.max {
		return !strings.EqualFold(b.min, target)
	}
	lowerRest := strings.ToUpper(target[1:])
	upperRest := asciiUpperFold(target[1:])
	c := target[0]
	var prefixes [3]string
	n := 0
	switch {
	case c == 's' || c == 'S':
		prefixes = [3]string{"S", "s", "\u017f"}
		n = 3
	case c == 'k' || c == 'K':
		prefixes = [3]string{"K", "k", "\u212a"}
		n = 3
	case c >= 'A' && c <= 'Z':
		prefixes[0], prefixes[1] = string(c), string(c+('a'-'A'))
		n = 2
	case c >= 'a' && c <= 'z':
		prefixes[0], prefixes[1] = string(c-('a'-'A')), string(c)
		n = 2
	default:
		prefixes[0] = string(c)
		n = 1
	}
	for i := 0; i < n; i++ {
		lo := prefixes[i] + lowerRest
		hi := prefixes[i] + upperRest
		if b.max >= lo && b.min <= hi {
			return false
		}
	}
	return true
}

func excludedSourcePrunes(b parquetStringBounds, excludeSource string) bool {
	if !b.ok || excludeSource == "" {
		return false
	}
	return b.min == b.max && strings.EqualFold(b.min, excludeSource)
}

func hostBoundsPrune(b parquetStringBounds, hostID string, wantSorted []string) bool {
	if !b.ok {
		return false
	}
	if hostID != "" {
		return hostID < b.min || hostID > b.max
	}
	if len(wantSorted) > 0 {
		i := sort.SearchStrings(wantSorted, b.min)
		if i >= len(wantSorted) || wantSorted[i] > b.max {
			return true
		}
	}
	return false
}

func (b scanBounds) prunesColumnBounds(host, source, category, severity parquetStringBounds) bool {
	if (b.hostID != "" || len(b.wantHosts) > 0) && hostBoundsPrune(host, b.hostID, b.wantHosts) {
		return true
	}
	if b.source != "" && asciiFoldRangePrunes(source, b.source) {
		return true
	}
	if b.excludeSource != "" && excludedSourcePrunes(source, b.excludeSource) {
		return true
	}
	if b.category != "" && asciiFoldRangePrunes(category, b.category) {
		return true
	}
	if b.severity != "" && asciiFoldRangePrunes(severity, b.severity) {
		return true
	}
	return false
}

func (b scanBounds) prunesSummary(s parquetRowGroupSummary) bool {
	return b.prunesColumnBounds(s.host, s.source, s.category, s.severity)
}

func (b scanBounds) prunesFileBounds(host, source, category, severity parquetStringBounds) bool {
	return b.prunesColumnBounds(host, source, category, severity)
}

func cursorAllowsRow(ts int64, id string, bounds scanBounds) bool {
	if !bounds.hasCursor {
		return true
	}
	if bounds.cursorID == "" {
		return ts < bounds.cursorNS
	}
	return ts < bounds.cursorNS || (ts == bounds.cursorNS && id < bounds.cursorID)
}

func columnStringBounds(stats format.Statistics) (string, string, bool) {
	for _, p := range [][2][]byte{{stats.MinValue, stats.MaxValue}, {stats.Min, stats.Max}} {
		if p[0] == nil || p[1] == nil {
			continue
		}
		lo, hi := string(p[0]), string(p[1])
		if lo <= hi {
			return lo, hi, true
		}
	}
	return "", "", false
}

func rowGroupStringBounds(rg format.RowGroup, name string) parquetStringBounds {
	if rg.NumRows <= 0 {
		return parquetStringBounds{}
	}
	for _, col := range rg.Columns {
		colPath := col.MetaData.PathInSchema
		if len(colPath) == 0 || colPath[len(colPath)-1] != name {
			continue
		}
		md := col.MetaData
		if md.Type != format.ByteArray || md.Statistics.NullCount != 0 || md.NumValues != rg.NumRows {
			return parquetStringBounds{}
		}
		lo, hi, ok := columnStringBounds(md.Statistics)
		if !ok || lo > hi {
			return parquetStringBounds{}
		}
		return parquetStringBounds{min: lo, max: hi, ok: true}
	}
	return parquetStringBounds{}
}

func summarizeRowGroup(rg format.RowGroup) parquetRowGroupSummary {
	s := parquetRowGroupSummary{rows: rg.NumRows}
	if lo, hi, ok := rowGroupTimestampBounds(rg); ok {
		s.minTS, s.maxTS, s.tsOK = lo, hi, true
	}
	s.host = rowGroupStringBounds(rg, "host_id")
	s.source = rowGroupStringBounds(rg, "source")
	s.category = rowGroupStringBounds(rg, "category")
	s.severity = rowGroupStringBounds(rg, "severity")
	return s
}

func combineStringBounds(rgs []parquetRowGroupSummary, pick func(parquetRowGroupSummary) parquetStringBounds) parquetStringBounds {
	var out parquetStringBounds
	seen := false
	for _, rg := range rgs {
		if rg.rows <= 0 {
			continue
		}
		b := pick(rg)
		if !b.ok {
			return parquetStringBounds{}
		}
		if !seen {
			out = parquetStringBounds{min: b.min, max: b.max, ok: true}
			seen = true
			continue
		}
		if b.min < out.min {
			out.min = b.min
		}
		if b.max > out.max {
			out.max = b.max
		}
	}
	if !seen {
		return parquetStringBounds{}
	}
	return out
}

func summarizeRowStringBounds(rows []parquetRow, pick func(parquetRow) string) parquetStringBounds {
	if len(rows) == 0 {
		return parquetStringBounds{}
	}
	lo, hi := pick(rows[0]), pick(rows[0])
	for _, r := range rows[1:] {
		v := pick(r)
		if v < lo {
			lo = v
		}
		if v > hi {
			hi = v
		}
	}
	return parquetStringBounds{min: lo, max: hi, ok: true}
}

func summarizeFileStringBounds(rgs []parquetRowGroupSummary) (host, source, category, severity parquetStringBounds) {
	host = combineStringBounds(rgs, func(s parquetRowGroupSummary) parquetStringBounds { return s.host })
	source = combineStringBounds(rgs, func(s parquetRowGroupSummary) parquetStringBounds { return s.source })
	category = combineStringBounds(rgs, func(s parquetRowGroupSummary) parquetStringBounds { return s.category })
	severity = combineStringBounds(rgs, func(s parquetRowGroupSummary) parquetStringBounds { return s.severity })
	return host, source, category, severity
}

func readParquetMetaEntry(path string) (parquetMetaKey, parquetMetaEntry, error) {
	var entry parquetMetaEntry
	f, err := os.Open(path)
	if err != nil {
		return parquetMetaKey{path: path, size: -1}, entry, fmt.Errorf("logstore: open partition: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return parquetMetaKey{path: path, size: -1}, entry, fmt.Errorf("logstore: stat partition: %w", err)
	}
	key := parquetMetaKey{path: path, size: info.Size(), modTime: info.ModTime().UnixNano()}
	entry.info = info
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		return key, entry, fmt.Errorf("logstore: open parquet metadata: %w", err)
	}
	if err := validateParquetRowGroups(pf); err != nil {
		return key, entry, err
	}
	entry.rows = pf.NumRows()
	metaRGs := pf.Metadata().RowGroups
	entry.rowGroups = make([]parquetRowGroupSummary, len(metaRGs))
	allTS := true
	haveBounds := false
	for i, rg := range metaRGs {
		s := summarizeRowGroup(rg)
		entry.rowGroups[i] = s
		if rg.NumRows == 0 {
			continue
		}
		if !s.tsOK {
			allTS = false
			continue
		}
		if !haveBounds {
			entry.minTS, entry.maxTS = s.minTS, s.maxTS
			haveBounds = true
			continue
		}
		if s.minTS < entry.minTS {
			entry.minTS = s.minTS
		}
		if s.maxTS > entry.maxTS {
			entry.maxTS = s.maxTS
		}
	}
	if allTS && haveBounds {
		entry.ok = true
	} else if entry.rows > 0 {
		type timestampRow struct {
			Timestamp int64 `parquet:"timestamp"`
		}
		reader := parquet.NewGenericReader[timestampRow](pf)
		defer reader.Close()
		var batch [256]timestampRow
		entry.minTS, entry.maxTS, haveBounds = 0, 0, false
		for {
			n, err := reader.Read(batch[:])
			for _, row := range batch[:n] {
				if !haveBounds || row.Timestamp < entry.minTS {
					entry.minTS = row.Timestamp
				}
				if !haveBounds || row.Timestamp > entry.maxTS {
					entry.maxTS = row.Timestamp
				}
				haveBounds = true
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return key, parquetMetaEntry{}, fmt.Errorf("logstore: read timestamps: %w", err)
			}
			if n == 0 {
				return key, parquetMetaEntry{}, io.ErrNoProgress
			}
		}
		entry.ok = haveBounds
	}
	entry.host, entry.source, entry.category, entry.severity = summarizeFileStringBounds(entry.rowGroups)
	return key, entry, nil
}

func (s *ParquetStore) cachedParquetFileEntry(path string) (parquetMetaKey, parquetMetaEntry, error) {
	info, err := os.Stat(path)
	if err != nil {
		return parquetMetaKey{path: path, size: -1}, parquetMetaEntry{}, err
	}
	key := parquetMetaKey{path: path, size: info.Size(), modTime: info.ModTime().UnixNano()}
	s.metaMu.Lock()
	epoch := s.metaEpoch
	if entry, hit := s.metaCache[key]; hit && entry.info != nil && os.SameFile(entry.info, info) {
		s.metaSeq++
		entry.lastUsed = s.metaSeq
		s.metaCache[key] = entry
		s.metaMu.Unlock()
		return key, entry, nil
	}
	s.metaMu.Unlock()

	s.footerReads.Add(1)
	fdKey, entry, err := readParquetMetaEntry(path)
	if err == nil {
		s.metaMu.Lock()
		if epoch == s.metaEpoch {
			s.cacheMetaLocked(fdKey, entry)
		}
		s.metaMu.Unlock()
	}
	return fdKey, entry, err
}

func partitionFileMetaFromEntry(key parquetMetaKey, entry parquetMetaEntry) partitionFileMeta {
	return partitionFileMeta{
		path:      key.path,
		minTS:     entry.minTS,
		maxTS:     entry.maxTS,
		metaKey:   key,
		metaInfo:  entry.info,
		trusted:   true,
		rowGroups: entry.rowGroups,
		host:      entry.host,
		source:    entry.source,
		category:  entry.category,
		severity:  entry.severity,
	}
}

type scanRow struct {
	filterRow
	pos        int64
	stream     *parquetRowGroupStream
	fullLoaded bool
	full       parquetRow
}

type fileReadError struct {
	err error
}

func (e *fileReadError) Error() string { return e.err.Error() }
func (e *fileReadError) Unwrap() error { return e.err }

func (r *scanRow) materialize() (parquetRow, error) {
	if r.fullLoaded {
		return r.full, nil
	}
	if r.stream == nil {
		return parquetRow{}, &fileReadError{err: errors.New("logstore: scan row has no underlying stream")}
	}
	full, err := r.stream.readWideAt(r.pos)
	if err != nil {
		return parquetRow{}, &fileReadError{err: err}
	}
	r.full = full
	r.fullLoaded = true
	return full, nil
}

type parquetScanFile struct {
	path      string
	f         *os.File
	rowGroups []parquet.RowGroup
}

func (h *parquetScanFile) close() {
	if h == nil || h.f == nil {
		return
	}
	_ = h.f.Close()
	h.f = nil
}

func openParquetScanFile(meta partitionFileMeta) (*parquetScanFile, []parquetRowGroupSummary, bool, error) {
	f, err := os.Open(meta.path)
	if err != nil {
		return nil, nil, false, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, false, err
	}
	pf, err := parquet.OpenFile(f, info.Size())
	if err != nil {
		_ = f.Close()
		return nil, nil, false, err
	}
	allRGs := pf.RowGroups()
	metaRGs := pf.Metadata().RowGroups
	if len(allRGs) != len(metaRGs) {
		_ = f.Close()
		return nil, nil, false, errors.New("logstore: parquet row group metadata mismatch")
	}
	trusted := meta.trusted && meta.metaKey.path == meta.path &&
		meta.metaKey.size == info.Size() && meta.metaKey.modTime == info.ModTime().UnixNano() &&
		(meta.metaInfo == nil || os.SameFile(meta.metaInfo, info))
	var summaries []parquetRowGroupSummary
	if trusted && len(meta.rowGroups) == len(metaRGs) {
		summaries = meta.rowGroups
	} else {
		if err := validateParquetRowGroups(pf); err != nil {
			_ = f.Close()
			return nil, nil, false, err
		}
		summaries = make([]parquetRowGroupSummary, len(metaRGs))
		for i, rg := range metaRGs {
			summaries[i] = summarizeRowGroup(rg)
		}
		trusted = false
	}
	return &parquetScanFile{path: meta.path, f: f, rowGroups: allRGs}, summaries, trusted, nil
}

type parquetRowGroupStream struct {
	path    string
	fileIdx int
	rgIdx   int
	rg      parquet.RowGroup
	handle  *parquetScanFile
	narrow  bool
	onClose func()

	nReader *parquet.GenericReader[filterRow]
	nBuf    []filterRow
	nBase   int64
	nLen    int
	nNext   int
	nRead   int64

	wReader  *parquet.GenericReader[parquetRow]
	wBuf     []parquetRow
	wBase    int64
	wLen     int
	wNextRow int64

	pos    int64
	cur    scanRow
	closed bool
}

const wideSequentialAdvanceLimit = 512

func (st *parquetRowGroupStream) readWideAt(idx int64) (parquetRow, error) {
	if st.wReader == nil {
		st.wReader = parquet.NewGenericRowGroupReader[parquetRow](st.rg)
		st.wBuf = make([]parquetRow, 64)
		st.wNextRow = 0
		st.wBase = 0
		st.wLen = 0
	}
	for {
		if idx >= st.wBase && idx < st.wBase+int64(st.wLen) {
			return st.wBuf[idx-st.wBase], nil
		}
		if idx < st.wNextRow || idx-st.wNextRow >= wideSequentialAdvanceLimit {
			if err := st.wReader.SeekToRow(idx); err != nil {
				return parquetRow{}, err
			}
			st.wNextRow = idx
			st.wBase = idx
			st.wLen = 0
		}
		n, err := st.wReader.Read(st.wBuf)
		if n > 0 {
			st.wBase = st.wNextRow
			st.wLen = n
			st.wNextRow += int64(n)
			if err != nil && err != io.EOF {
				return parquetRow{}, err
			}
			if idx < st.wBase+int64(n) {
				return st.wBuf[idx-st.wBase], nil
			}
			if err == io.EOF {
				return parquetRow{}, io.EOF
			}
			continue
		}
		if err == io.EOF {
			return parquetRow{}, io.EOF
		}
		if err != nil {
			return parquetRow{}, err
		}
		return parquetRow{}, io.ErrNoProgress
	}
}

func (st *parquetRowGroupStream) nextNarrow(bounds scanBounds) (bool, error) {
	for {
		if st.nNext >= st.nLen {
			if st.nReader == nil {
				st.nReader = parquet.NewGenericRowGroupReader[filterRow](st.rg)
				st.nBuf = make([]filterRow, 256)
				st.nRead = 0
			}
			n, err := st.nReader.Read(st.nBuf)
			if n > 0 {
				st.nBase = st.nRead
				st.nRead += int64(n)
				st.nLen = n
				st.nNext = 0
			}
			if err != nil && err != io.EOF {
				return false, err
			}
			if n == 0 {
				if err == io.EOF {
					return false, nil
				}
				return false, io.ErrNoProgress
			}
		}
		idx := st.nNext
		row := st.nBuf[idx]
		pos := st.nBase + int64(idx)
		st.nNext++
		if !cursorAllowsRow(row.Timestamp, row.ID, bounds) {
			continue
		}
		st.cur = scanRow{filterRow: row, pos: pos, stream: st}
		return true, nil
	}
}

func (st *parquetRowGroupStream) nextWide(bounds scanBounds) (bool, error) {
	for {
		row, err := st.readWideAt(st.pos)
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		idx := st.pos
		st.pos++
		if !cursorAllowsRow(row.Timestamp, row.ID, bounds) {
			continue
		}
		st.cur = scanRow{
			filterRow: filterRow{
				ID:        row.ID,
				HostID:    row.HostID,
				Timestamp: row.Timestamp,
				Source:    row.Source,
				Category:  row.Category,
				Severity:  row.Severity,
			},
			pos:        idx,
			stream:     st,
			fullLoaded: true,
			full:       row,
		}
		return true, nil
	}
}

func (st *parquetRowGroupStream) nextRow(bounds scanBounds) (bool, error) {
	if st.narrow {
		return st.nextNarrow(bounds)
	}
	return st.nextWide(bounds)
}

func (st *parquetRowGroupStream) close() {
	if st.closed {
		return
	}
	st.closed = true
	if st.nReader != nil {
		_ = st.nReader.Close()
		st.nReader = nil
	}
	if st.wReader != nil {
		_ = st.wReader.Close()
		st.wReader = nil
	}
	if st.onClose != nil {
		st.onClose()
		st.onClose = nil
	}
}

type parquetStreamHeap []*parquetRowGroupStream

func (h parquetStreamHeap) Len() int { return len(h) }

func (h parquetStreamHeap) Less(i, j int) bool {
	if h[i].cur.Timestamp != h[j].cur.Timestamp {
		return h[i].cur.Timestamp > h[j].cur.Timestamp
	}
	if h[i].cur.ID != h[j].cur.ID {
		return h[i].cur.ID > h[j].cur.ID
	}
	if h[i].fileIdx != h[j].fileIdx {
		return h[i].fileIdx < h[j].fileIdx
	}
	return h[i].rgIdx < h[j].rgIdx
}

func (h parquetStreamHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *parquetStreamHeap) Push(x any) { *h = append(*h, x.(*parquetRowGroupStream)) }

func (h *parquetStreamHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

type parquetRGDescriptor struct {
	fileIdx int
	rgIdx   int
	maxTS   int64
}

type parquetScanFileState struct {
	meta      partitionFileMeta
	handle    *parquetScanFile
	summaries []parquetRowGroupSummary
	remaining int
	refs      int
	failed    bool
}

func (st *parquetScanFileState) maybeClose() {
	if st.handle != nil && st.refs == 0 && st.remaining == 0 {
		st.handle.close()
		st.handle = nil
	}
}

func scanPartitionMerged(ctx context.Context, files []partitionFileMeta, bounds scanBounds, prunedCounter *atomic.Int64, onSkip func(string, error), visit func(*scanRow) (bool, error)) error {
	if len(files) == 0 {
		return nil
	}
	states := make([]parquetScanFileState, len(files))
	descs := make([]parquetRGDescriptor, 0, len(files))
	for i, meta := range files {
		st := &states[i]
		st.meta = meta
		summaries := meta.rowGroups
		if len(summaries) == 0 {
			handle, actual, _, err := openParquetScanFile(meta)
			if err != nil {
				st.failed = true
				onSkip(meta.path, err)
				continue
			}
			st.handle = handle
			summaries = actual
		}
		st.summaries = summaries
		for rgIdx, s := range summaries {
			if s.rows <= 0 {
				continue
			}
			if s.tsOK && !bounds.overlaps(s.minTS, s.maxTS) {
				if prunedCounter != nil {
					prunedCounter.Add(1)
				}
				continue
			}
			if bounds.prunesSummary(s) {
				if prunedCounter != nil {
					prunedCounter.Add(1)
				}
				continue
			}
			maxTS := s.maxTS
			if !s.tsOK {
				maxTS = meta.maxTS
			}
			descs = append(descs, parquetRGDescriptor{fileIdx: i, rgIdx: rgIdx, maxTS: maxTS})
			st.remaining++
		}
		st.maybeClose()
	}
	sort.Slice(descs, func(i, j int) bool {
		if descs[i].maxTS == descs[j].maxTS {
			if descs[i].fileIdx == descs[j].fileIdx {
				return descs[i].rgIdx < descs[j].rgIdx
			}
			return descs[i].fileIdx < descs[j].fileIdx
		}
		return descs[i].maxTS > descs[j].maxTS
	})

	var h parquetStreamHeap
	defer func() {
		for _, sc := range h {
			sc.close()
		}
		for i := range states {
			if states[i].handle != nil {
				states[i].handle.close()
				states[i].handle = nil
			}
		}
	}()

	dropFileStreams := func(failedIdx int, failedPath string, err error) {
		dst := h[:0]
		for _, sc := range h {
			if sc.fileIdx == failedIdx {
				sc.close()
			} else {
				dst = append(dst, sc)
			}
		}
		clear(h[len(dst):])
		h = dst
		heap.Init(&h)
		st := &states[failedIdx]
		if !st.failed {
			st.failed = true
			onSkip(failedPath, err)
		}
		st.maybeClose()
	}

	nextIdx := 0
	openNext := func() error {
		for nextIdx < len(descs) && (len(h) == 0 || descs[nextIdx].maxTS >= h[0].cur.Timestamp) {
			if err := ctx.Err(); err != nil {
				return err
			}
			d := descs[nextIdx]
			nextIdx++
			st := &states[d.fileIdx]
			st.remaining--
			if st.failed {
				st.maybeClose()
				continue
			}
			if st.handle == nil {
				handle, actual, trusted, err := openParquetScanFile(st.meta)
				if err != nil {
					dropFileStreams(d.fileIdx, st.meta.path, err)
					continue
				}
				if (st.meta.trusted && !trusted) || (len(st.summaries) > 0 && len(actual) != len(st.summaries)) {
					handle.close()
					dropFileStreams(d.fileIdx, st.meta.path, errors.New("logstore: partition file changed during scan"))
					continue
				}
				st.handle = handle
				st.summaries = actual
			}
			if d.rgIdx >= len(st.handle.rowGroups) {
				dropFileStreams(d.fileIdx, st.meta.path, errors.New("logstore: parquet row group index out of range"))
				continue
			}
			st.refs++
			stream := &parquetRowGroupStream{
				path:    st.meta.path,
				fileIdx: d.fileIdx,
				rgIdx:   d.rgIdx,
				rg:      st.handle.rowGroups[d.rgIdx],
				handle:  st.handle,
				narrow:  bounds.narrow,
			}
			stream.onClose = func() {
				st.refs--
				st.maybeClose()
			}
			ok, err := stream.nextRow(bounds)
			if err != nil {
				stream.close()
				dropFileStreams(d.fileIdx, st.meta.path, err)
				continue
			}
			if !ok {
				stream.close()
				continue
			}
			heap.Push(&h, stream)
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
		keep, err := visit(&top.cur)
		if err != nil {
			var fErr *fileReadError
			if errors.As(err, &fErr) {
				dropFileStreams(top.fileIdx, top.path, fErr.err)
				if err := openNext(); err != nil {
					return err
				}
				continue
			}
			return err
		}
		if !keep {
			return nil
		}
		ok, err := top.nextRow(bounds)
		if err != nil {
			dropFileStreams(top.fileIdx, top.path, err)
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
