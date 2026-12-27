package oci

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"strings"
)

const (
	maxRPMHeaderIndex      = 1024
	maxRPMHeaderData       = 4 << 20
	maxRPMNDBSlots         = 65536
	maxRPMBlobBytes        = 16 << 20
	maxRPMPackages         = 10000
	maxVisitedPages        = 4096
	maxSQLiteVisitedPages  = maxVisitedPages
	maxSQLiteBTreeDepth    = 32
	maxSQLiteOverflowPages = 256
	maxSQLiteRecordBytes   = 4 << 20
	maxSQLiteColumns       = 64
)

const (
	rpmTypeNull        = 0
	rpmTypeChar        = 1
	rpmTypeInt8        = 2
	rpmTypeInt16       = 3
	rpmTypeInt32       = 4
	rpmTypeInt64       = 5
	rpmTypeString      = 6
	rpmTypeBin         = 7
	rpmTypeStringArray = 8
	rpmTypeI18NString  = 9
)

var rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01}

func parseRPMDatabase(path string, data []byte) ([]ImagePackage, bool, []string) {
	return parseRPMDatabaseBudget(path, data, maxRPMPackages)
}

func parseRPMDatabaseBudget(path string, data []byte, remaining int) ([]ImagePackage, bool, []string) {
	if remaining < 0 {
		remaining = 0
	}
	if remaining > maxRPMPackages {
		remaining = maxRPMPackages
	}
	base := pathBase(path)
	switch base {
	case "Packages.db":
		return parseRPMNDBBudget(path, data, remaining)
	case "rpmdb.sqlite":
		return parseRPMSQLiteBudget(path, data, remaining)
	case "Packages":
		if isBDBMagic(data) {
			return nil, true, []string{"legacy Berkeley DB RPM database is unsupported"}
		}
		return nil, true, []string{"unrecognized legacy RPM database format"}
	default:
		return nil, true, []string{"unsupported RPM database"}
	}
}

func isBDBMagic(data []byte) bool {
	limit := len(data)
	if limit > 256 {
		limit = 256
	}
	for i := 0; i+4 <= limit; i++ {
		if bytes.Equal(data[i:i+4], []byte{0x61, 0x15, 0x06, 0x00}) || bytes.Equal(data[i:i+4], []byte{0x00, 0x06, 0x15, 0x61}) {
			return true
		}
	}
	return false
}

func rpmPackageFromHeader(path string, header rpmHeaderFields) ImagePackage {
	version := header.version
	if header.release != "" {
		version = version + "-" + header.release
	}
	if header.epoch != "" && header.epoch != "0" {
		version = header.epoch + ":" + version
	}
	return ImagePackage{
		Name:      sanitizeText(header.name, 256),
		Version:   sanitizeText(version, 256),
		Arch:      sanitizeText(header.arch, 64),
		Ecosystem: "RPM",
		Manager:   "rpm",
		Location:  path,
	}
}

func rpmEcosystemForDistro(distro string) string {
	distro = strings.ToLower(strings.TrimSpace(distro))
	switch {
	case distro == "rhel" || distro == "redhat" || distro == "red hat" || distro == "ubi":
		return "Red Hat"
	case distro == "fedora":
		return "Fedora"
	case distro == "centos":
		return "CentOS"
	case distro == "rocky" || distro == "rockylinux" || distro == "rocky linux":
		return "Rocky Linux"
	case distro == "almalinux" || distro == "alma" || distro == "alma linux":
		return "AlmaLinux"
	case distro == "suse" || distro == "sles" || strings.HasPrefix(distro, "sles") || strings.HasPrefix(distro, "opensuse"):
		return "SUSE"
	case distro == "amzn" || distro == "amazon" || distro == "amazonlinux" || distro == "amazon linux":
		return "Amazon Linux"
	case distro == "ol" || distro == "oracle" || distro == "oraclelinux" || distro == "oracle linux":
		return "Oracle Linux"
	default:
		return "RPM"
	}
}

type rpmHeaderFields struct {
	name, version, release, epoch, arch string
}

func rpmTypeElemSize(typ uint32) (uint64, bool) {
	switch typ {
	case rpmTypeNull:
		return 0, true
	case rpmTypeChar, rpmTypeInt8, rpmTypeString, rpmTypeBin, rpmTypeStringArray, rpmTypeI18NString:
		return 1, true
	case rpmTypeInt16:
		return 2, true
	case rpmTypeInt32:
		return 4, true
	case rpmTypeInt64:
		return 8, true
	default:
		return 0, false
	}
}

func rpmStringInStore(store []byte, offset, count uint32, typ uint32) (string, bool) {
	if typ == rpmTypeString {
		if uint64(offset) >= uint64(len(store)) {
			return "", false
		}
		rest := store[offset:]
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return "", false
		}
		if end > 4096 {
			end = 4096
		}
		return string(rest[:end]), true
	}
	pos := uint64(offset)
	first := ""
	for i := uint32(0); i < count; i++ {
		if pos >= uint64(len(store)) {
			return "", false
		}
		rest := store[pos:]
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return "", false
		}
		if i == 0 {
			length := end
			if length > 4096 {
				length = 4096
			}
			first = string(rest[:length])
		}
		pos += uint64(end) + 1
	}
	return first, true
}

func parseRPMHeader(data []byte) (rpmHeaderFields, bool) {
	pos := 0
	if len(data) >= 8 && bytes.Equal(data[:4], rpmHeaderMagic) {
		pos = 8
	}
	if len(data) < pos+8 {
		return rpmHeaderFields{}, false
	}
	nindex := binary.BigEndian.Uint32(data[pos : pos+4])
	hsize := binary.BigEndian.Uint32(data[pos+4 : pos+8])
	if nindex > maxRPMHeaderIndex || hsize > maxRPMHeaderData {
		return rpmHeaderFields{}, false
	}
	indexStart := uint64(pos) + 8
	indexBytes := uint64(nindex) * 16
	dataStart := indexStart + indexBytes
	if dataStart < indexStart || dataStart+uint64(hsize) > uint64(len(data)) || dataStart+uint64(hsize) < dataStart {
		return rpmHeaderFields{}, false
	}
	store := data[dataStart : dataStart+uint64(hsize)]
	var fields rpmHeaderFields
	for i := uint32(0); i < nindex; i++ {
		entry := data[indexStart+uint64(i)*16 : indexStart+uint64(i+1)*16]
		tag := binary.BigEndian.Uint32(entry[0:4])
		typ := binary.BigEndian.Uint32(entry[4:8])
		offset := binary.BigEndian.Uint32(entry[8:12])
		count := binary.BigEndian.Uint32(entry[12:16])
		if uint64(offset) > uint64(hsize) {
			return rpmHeaderFields{}, false
		}
		elemSize, ok := rpmTypeElemSize(typ)
		if !ok {
			return rpmHeaderFields{}, false
		}
		if elemSize > 0 && uint64(count) > (uint64(hsize)-uint64(offset))/elemSize {
			return rpmHeaderFields{}, false
		}
		if typ != rpmTypeNull && uint64(offset) >= uint64(hsize) {
			return rpmHeaderFields{}, false
		}
		isString := typ == rpmTypeString || typ == rpmTypeStringArray || typ == rpmTypeI18NString
		strVal := ""
		if isString {
			val, ok := rpmStringInStore(store, offset, count, typ)
			if !ok {
				return rpmHeaderFields{}, false
			}
			strVal = val
		}
		switch tag {
		case 1000:
			if isString {
				fields.name = strVal
			}
		case 1001:
			if isString {
				fields.version = strVal
			}
		case 1002:
			if isString {
				fields.release = strVal
			}
		case 1003:
			switch typ {
			case rpmTypeInt32:
				if uint64(offset)+4 <= uint64(len(store)) && count >= 1 {
					v := binary.BigEndian.Uint32(store[offset : offset+4])
					fields.epoch = fmt.Sprintf("%d", v)
				}
			case rpmTypeInt16:
				if uint64(offset)+2 <= uint64(len(store)) && count >= 1 {
					v := binary.BigEndian.Uint16(store[offset : offset+2])
					fields.epoch = fmt.Sprintf("%d", v)
				}
			case rpmTypeString:
				fields.epoch = strVal
			}
		case 1022:
			if isString {
				fields.arch = strVal
			}
		}
	}
	if fields.name == "" || fields.version == "" {
		return rpmHeaderFields{}, false
	}
	return fields, true
}

func parseRPMNDB(path string, data []byte) ([]ImagePackage, bool, []string) {
	return parseRPMNDBBudget(path, data, maxRPMPackages)
}

func parseRPMNDBBudget(path string, data []byte, remaining int) ([]ImagePackage, bool, []string) {
	if remaining < 0 {
		remaining = 0
	}
	var warnings []string
	partial := false
	warn := func(msg string) {
		partial = true
		if len(warnings) < 200 {
			warnings = append(warnings, msg)
		}
	}
	if len(data) < 32 {
		warn("RPM NDB database is truncated")
		return nil, partial, warnings
	}
	if binary.LittleEndian.Uint32(data[0:4]) != 0x506d7052 {
		warn("RPM NDB database has invalid magic")
		return nil, partial, warnings
	}
	if binary.LittleEndian.Uint32(data[4:8]) != 0 {
		warn("RPM NDB database has unsupported version")
		return nil, partial, warnings
	}
	slotPages := binary.LittleEndian.Uint32(data[12:16])
	if slotPages == 0 || slotPages > maxRPMNDBSlots/256 {
		warn("RPM NDB slot page count is invalid")
		return nil, partial, warnings
	}
	slotBytes := uint64(slotPages) * 4096
	if slotBytes > uint64(len(data)) {
		warn("RPM NDB slot table is truncated")
		return nil, partial, warnings
	}
	if len(data)%16 != 0 {
		warn("RPM NDB database size is not block aligned")
		return nil, partial, warnings
	}
	fileBlocks := uint64(len(data) / 16)
	minBlock := uint64(slotPages) * 256
	var pkgs []ImagePackage
	seenIdx := map[uint32]struct{}{}
	slotsScanned := 0
	for page := uint32(0); page < slotPages; page++ {
		pageStart := uint64(page) * 4096
		startOffset := uint64(0)
		if page == 0 {
			startOffset = 32
		}
		for off := startOffset; off < 4096; off += 16 {
			if slotsScanned >= maxRPMNDBSlots {
				warn("RPM NDB slot limit reached")
				return pkgs, partial, warnings
			}
			slotsScanned++
			slot := data[pageStart+off : pageStart+off+16]
			if binary.LittleEndian.Uint32(slot[0:4]) != 0x746f6c53 {
				warn("RPM NDB slot has invalid magic")
				return pkgs, partial, warnings
			}
			pkgIdx := binary.LittleEndian.Uint32(slot[4:8])
			blkOff := binary.LittleEndian.Uint32(slot[8:12])
			blkCnt := binary.LittleEndian.Uint32(slot[12:16])
			if blkOff == 0 {
				continue
			}
			if pkgIdx == 0 || blkCnt == 0 || uint64(blkOff)+uint64(blkCnt) > fileBlocks || uint64(blkOff) < minBlock {
				warn("RPM NDB slot entry is out of bounds")
				return pkgs, partial, warnings
			}
			if _, dup := seenIdx[pkgIdx]; dup {
				warn("RPM NDB duplicate package index")
				continue
			}
			seenIdx[pkgIdx] = struct{}{}
			regionStart := uint64(blkOff) * 16
			regionLen := uint64(blkCnt) * 16
			if regionStart+regionLen > uint64(len(data)) || regionLen < 28 {
				warn("RPM NDB blob is out of bounds")
				continue
			}
			blob := data[regionStart : regionStart+regionLen]
			if binary.LittleEndian.Uint32(blob[0:4]) != 0x53626c42 {
				warn("RPM NDB blob has invalid header magic")
				continue
			}
			if binary.LittleEndian.Uint32(blob[4:8]) != pkgIdx {
				warn("RPM NDB blob package index mismatch")
				continue
			}
			blobLen := binary.LittleEndian.Uint32(blob[12:16])
			if blobLen > maxRPMBlobBytes {
				warn("RPM NDB blob exceeds size limit")
				continue
			}
			expectedCount := (uint64(16) + uint64(blobLen) + uint64(12) + 15) / 16
			if uint64(blkCnt) != expectedCount || uint64(16)+uint64(blobLen)+12 > uint64(len(blob)) {
				warn("RPM NDB blob length mismatch")
				continue
			}
			tail := blob[len(blob)-12:]
			if binary.LittleEndian.Uint32(tail[4:8]) != blobLen || binary.LittleEndian.Uint32(tail[8:12]) != 0x45626c42 {
				warn("RPM NDB blob trailer is invalid")
				continue
			}
			expectedAdler := binary.LittleEndian.Uint32(tail[0:4])
			sum := adler32.New()
			_, _ = sum.Write(blob[:len(blob)-12])
			if sum.Sum32() != expectedAdler {
				warn("RPM NDB blob checksum mismatch")
				continue
			}
			payload := blob[16 : 16+blobLen]
			if len(pkgs) >= remaining {
				warn("package limit reached; additional packages were skipped")
				return pkgs, partial, warnings
			}
			fields, ok := parseRPMHeader(payload)
			if !ok {
				warn("RPM header is malformed")
				continue
			}
			pkg := rpmPackageFromHeader(path, fields)
			if pkg.Name != "" && pkg.Version != "" {
				pkgs = append(pkgs, pkg)
			}
		}
	}
	return pkgs, partial, warnings
}

type sqliteValue struct {
	kind    byte
	integer int64
	text    string
	blob    []byte
}

type sqliteReader struct {
	data        []byte
	pageSize    int
	usableSize  int
	maxPage     uint32
	visited     map[uint32]struct{}
	visitedCnt  int
	pkgs        []ImagePackage
	path        string
	partial     bool
	warnings    []string
	blobColumn  int
	pkgLimit    int
	hasPkgLimit bool
	pkgLimitHit bool
	rootPage    uint32
}

func parseRPMSQLite(path string, data []byte) ([]ImagePackage, bool, []string) {
	return parseRPMSQLiteBudget(path, data, maxRPMPackages)
}

func parseRPMSQLiteBudget(path string, data []byte, remaining int) ([]ImagePackage, bool, []string) {
	if remaining < 0 {
		remaining = 0
	}
	r := &sqliteReader{
		data:        data,
		path:        path,
		visited:     map[uint32]struct{}{},
		blobColumn:  -1,
		pkgLimit:    remaining,
		hasPkgLimit: true,
	}
	if !r.init() {
		return nil, true, r.warnings
	}
	if err := r.readSchema(); err != nil {
		r.warn("RPM SQLite schema is unreadable")
		return r.pkgs, true, r.warnings
	}
	if r.rootPage == 0 {
		r.warn("RPM SQLite Packages table is missing")
		return r.pkgs, true, r.warnings
	}
	if err := r.walkTable(r.rootPage, 0, r.handlePackageRow); err != nil {
		switch {
		case errors.Is(err, errSQLitePackageLimit):
			r.warn("package limit reached; additional packages were skipped")
		case errors.Is(err, errSQLiteVisitedLimit):
			r.warn("RPM SQLite visited page limit reached")
		case errors.Is(err, errSQLiteOverflowLimit):
			r.warn("RPM SQLite overflow chain page limit reached")
		default:
			r.warn("RPM SQLite Packages table is corrupt")
		}
	}
	return r.pkgs, r.partial, r.warnings
}

var (
	errSQLitePackageLimit    = errors.New("sqlite package limit reached")
	errSQLiteVisitedLimit    = errors.New("sqlite visited page limit reached")
	errSQLiteOverflowLimit   = errors.New("sqlite overflow chain page limit reached")
	errSQLiteSchemaLimit     = errors.New("sqlite schema column limit exceeded")
	errSQLiteSchemaMalformed = errors.New("sqlite schema is malformed")
)

func (r *sqliteReader) warn(msg string) {
	r.partial = true
	if len(r.warnings) < 200 {
		r.warnings = append(r.warnings, msg)
	}
}

func (r *sqliteReader) init() bool {
	data := r.data
	if len(data) < 100 || !bytes.Equal(data[:16], []byte("SQLite format 3\x00")) {
		r.warn("RPM SQLite database header is invalid")
		return false
	}
	rawPageSize := binary.BigEndian.Uint16(data[16:18])
	pageSize := int(rawPageSize)
	if rawPageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		r.warn("RPM SQLite page size is invalid")
		return false
	}
	reserved := int(data[20])
	usable := pageSize - reserved
	if usable < 480 {
		r.warn("RPM SQLite usable page size is invalid")
		return false
	}
	writeVersion := data[18]
	readVersion := data[19]
	if writeVersion == 2 || readVersion == 2 {
		r.warn("RPM SQLite database uses unsupported WAL mode")
		return false
	}
	if writeVersion > 2 || readVersion > 2 {
		r.warn("RPM SQLite database has unsupported format version")
		return false
	}
	if len(data) < pageSize {
		r.warn("RPM SQLite database is truncated")
		return false
	}
	maxPage := uint32(len(data) / pageSize)
	headerPages := binary.BigEndian.Uint32(data[28:32])
	if headerPages > 0 && headerPages < maxPage {
		maxPage = headerPages
	}
	if maxPage == 0 {
		r.warn("RPM SQLite database has no pages")
		return false
	}
	r.pageSize = pageSize
	r.usableSize = usable
	r.maxPage = maxPage
	return true
}

func readSQLiteVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	var v uint64
	for i := 0; i < 9; i++ {
		if i >= len(b) {
			return 0, 0, false
		}
		c := b[i]
		if i == 8 {
			v = (v << 8) | uint64(c)
			return v, 9, true
		}
		v = (v << 7) | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

func (r *sqliteReader) readPage(pageNo uint32) ([]byte, error) {
	if pageNo == 0 || pageNo > r.maxPage {
		return nil, errors.New("sqlite page out of bounds")
	}
	if _, seen := r.visited[pageNo]; seen {
		return nil, errors.New("sqlite page cycle detected")
	}
	if r.visitedCnt >= maxSQLiteVisitedPages {
		return nil, errSQLiteVisitedLimit
	}
	r.visited[pageNo] = struct{}{}
	r.visitedCnt++
	offset := int(pageNo-1) * r.pageSize
	if offset < 0 || offset+r.pageSize > len(r.data) {
		return nil, errors.New("sqlite page truncated")
	}
	return r.data[offset : offset+r.pageSize], nil
}

func (r *sqliteReader) walkTable(rootPage uint32, depth int, visit func([]byte) error) error {
	if depth > maxSQLiteBTreeDepth {
		return errors.New("sqlite b-tree depth limit reached")
	}
	page, err := r.readPage(rootPage)
	if err != nil {
		return err
	}
	headerOff := 0
	if rootPage == 1 {
		headerOff = 100
	}
	if headerOff+8 > r.usableSize {
		return errors.New("sqlite page header truncated")
	}
	pageType := page[headerOff]
	cellCount := int(binary.BigEndian.Uint16(page[headerOff+3 : headerOff+5]))
	if cellCount > r.usableSize/4 {
		return errors.New("sqlite cell count out of bounds")
	}
	switch pageType {
	case 0x0d:
		ptrBase := headerOff + 8
		if ptrBase+cellCount*2 > r.usableSize {
			return errors.New("sqlite cell pointer array out of bounds")
		}
		for i := 0; i < cellCount; i++ {
			ptr := int(binary.BigEndian.Uint16(page[ptrBase+i*2 : ptrBase+i*2+2]))
			if ptr < ptrBase+cellCount*2 || ptr >= r.usableSize {
				return errors.New("sqlite cell pointer out of bounds")
			}
			payload, err := r.readTableCell(page, ptr)
			if err != nil {
				return err
			}
			if err := visit(payload); err != nil {
				return err
			}
		}
		return nil
	case 0x05:
		if headerOff+12 > r.usableSize {
			return errors.New("sqlite interior header truncated")
		}
		ptrBase := headerOff + 12
		if ptrBase+cellCount*2 > r.usableSize {
			return errors.New("sqlite interior cell pointer array out of bounds")
		}
		for i := 0; i < cellCount; i++ {
			ptr := int(binary.BigEndian.Uint16(page[ptrBase+i*2 : ptrBase+i*2+2]))
			if ptr < ptrBase+cellCount*2 || ptr+4 > r.usableSize {
				return errors.New("sqlite interior cell out of bounds")
			}
			child := binary.BigEndian.Uint32(page[ptr : ptr+4])
			if child == 0 {
				return errors.New("sqlite interior child missing")
			}
			if err := r.walkTable(child, depth+1, visit); err != nil {
				return err
			}
		}
		rightMost := binary.BigEndian.Uint32(page[headerOff+8 : headerOff+12])
		if rightMost == 0 {
			return errors.New("sqlite interior right-most child missing")
		}
		return r.walkTable(rightMost, depth+1, visit)
	default:
		return errors.New("sqlite page is not a table b-tree page")
	}
}

func (r *sqliteReader) readTableCell(page []byte, ptr int) ([]byte, error) {
	payloadSize, n, ok := readSQLiteVarint(page[ptr:r.usableSize])
	if !ok {
		return nil, errors.New("sqlite payload size varint invalid")
	}
	ptr += n
	_, n, ok = readSQLiteVarint(page[ptr:r.usableSize])
	if !ok {
		return nil, errors.New("sqlite rowid varint invalid")
	}
	ptr += n
	if payloadSize > maxSQLiteRecordBytes {
		return nil, errors.New("sqlite record exceeds size limit")
	}
	maxLocal := r.usableSize - 35
	minLocal := ((r.usableSize - 12) * 32 / 255) - 23
	local := int(payloadSize)
	overflow := false
	if local > maxLocal {
		overflow = true
		k := minLocal + int((payloadSize-uint64(minLocal))%uint64(r.usableSize-4))
		if k <= maxLocal {
			local = k
		} else {
			local = minLocal
		}
	}
	if ptr+local > r.usableSize {
		return nil, errors.New("sqlite payload exceeds page bounds")
	}
	payload := make([]byte, 0, int(payloadSize))
	payload = append(payload, page[ptr:ptr+local]...)
	if !overflow {
		return payload, nil
	}
	ptr += local
	if ptr+4 > r.usableSize {
		return nil, errors.New("sqlite overflow pointer missing")
	}
	next := binary.BigEndian.Uint32(page[ptr : ptr+4])
	remaining := int(payloadSize) - local
	overflowPages := 0
	for remaining > 0 {
		if next == 0 {
			return nil, errors.New("sqlite overflow chain truncated")
		}
		if overflowPages >= maxSQLiteOverflowPages {
			return nil, errSQLiteOverflowLimit
		}
		overflowPages++
		ov, err := r.readPage(next)
		if err != nil {
			return nil, err
		}
		next = binary.BigEndian.Uint32(ov[0:4])
		chunk := r.usableSize - 4
		if chunk > remaining {
			chunk = remaining
		}
		if 4+chunk > r.usableSize {
			return nil, errors.New("sqlite overflow chunk out of bounds")
		}
		payload = append(payload, ov[4:4+chunk]...)
		remaining -= chunk
	}
	return payload, nil
}

func parseSQLiteRecord(payload []byte) ([]sqliteValue, error) {
	headerSize, n, ok := readSQLiteVarint(payload)
	if !ok || headerSize < uint64(n) || headerSize > uint64(len(payload)) {
		return nil, errors.New("sqlite record header invalid")
	}
	headerEnd := int(headerSize)
	var serialBuf [maxSQLiteColumns]uint64
	serialTypes := serialBuf[:0]
	pos := n
	for pos < headerEnd {
		if len(serialTypes) >= maxSQLiteColumns {
			return nil, errors.New("sqlite record column count exceeds limit")
		}
		st, used, ok := readSQLiteVarint(payload[pos:headerEnd])
		if !ok {
			return nil, errors.New("sqlite serial type invalid")
		}
		serialTypes = append(serialTypes, st)
		pos += used
	}
	values := make([]sqliteValue, 0, len(serialTypes))
	dataPos := headerEnd
	for _, st := range serialTypes {
		var v sqliteValue
		switch st {
		case 0:
			v.kind = 0
		case 1:
			if dataPos+1 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			v.kind = 'i'
			v.integer = int64(int8(payload[dataPos]))
			dataPos++
		case 2:
			if dataPos+2 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			v.kind = 'i'
			v.integer = int64(int16(binary.BigEndian.Uint16(payload[dataPos : dataPos+2])))
			dataPos += 2
		case 3:
			if dataPos+3 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			u := uint32(payload[dataPos])<<16 | uint32(payload[dataPos+1])<<8 | uint32(payload[dataPos+2])
			if u&0x800000 != 0 {
				u |= 0xff000000
			}
			v.kind = 'i'
			v.integer = int64(int32(u))
			dataPos += 3
		case 4:
			if dataPos+4 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			v.kind = 'i'
			v.integer = int64(int32(binary.BigEndian.Uint32(payload[dataPos : dataPos+4])))
			dataPos += 4
		case 5:
			if dataPos+6 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			u := uint64(payload[dataPos])<<40 | uint64(payload[dataPos+1])<<32 |
				uint64(payload[dataPos+2])<<24 | uint64(payload[dataPos+3])<<16 |
				uint64(payload[dataPos+4])<<8 | uint64(payload[dataPos+5])
			if u&0x800000000000 != 0 {
				u |= 0xffff000000000000
			}
			v.kind = 'i'
			v.integer = int64(u)
			dataPos += 6
		case 6, 7:
			if dataPos+8 > len(payload) {
				return nil, errors.New("sqlite record truncated")
			}
			v.kind = 'i'
			v.integer = int64(binary.BigEndian.Uint64(payload[dataPos : dataPos+8]))
			dataPos += 8
		case 8:
			v.kind = 'i'
			v.integer = 0
		case 9:
			v.kind = 'i'
			v.integer = 1
		case 10, 11:
			return nil, errors.New("sqlite reserved serial type")
		default:
			if st%2 == 0 {
				length := (st - 12) / 2
				if length > uint64(len(payload)-dataPos) {
					return nil, errors.New("sqlite blob truncated")
				}
				v.kind = 'b'
				v.blob = append([]byte(nil), payload[dataPos:dataPos+int(length)]...)
				dataPos += int(length)
			} else {
				length := (st - 13) / 2
				if length > uint64(len(payload)-dataPos) {
					return nil, errors.New("sqlite text truncated")
				}
				v.kind = 't'
				v.text = strings.Clone(string(payload[dataPos : dataPos+int(length)]))
				dataPos += int(length)
			}
		}
		values = append(values, v)
	}
	return values, nil
}

func (r *sqliteReader) readSchema() error {
	r.rootPage = 0
	return r.walkTable(1, 0, func(payload []byte) error {
		vals, err := parseSQLiteRecord(payload)
		if err != nil {
			r.warn("RPM SQLite schema row is malformed")
			return nil
		}
		if len(vals) < 5 {
			r.warn("RPM SQLite schema row is malformed")
			return nil
		}
		if vals[0].kind != 't' || vals[1].kind != 't' || vals[3].kind != 'i' {
			return nil
		}
		if !strings.EqualFold(strings.TrimSpace(vals[1].text), "Packages") {
			return nil
		}
		if vals[3].integer <= 0 || vals[3].integer > int64(r.maxPage) {
			return nil
		}
		r.rootPage = uint32(vals[3].integer)
		if vals[4].kind != 't' {
			r.warn("RPM SQLite Packages schema is malformed")
			return nil
		}
		blobColumn, err := findSQLiteBlobColumn(vals[4].text)
		if err != nil {
			if errors.Is(err, errSQLiteSchemaLimit) {
				r.warn("RPM SQLite Packages schema exceeds column limit")
			} else {
				r.warn("RPM SQLite Packages schema is malformed")
			}
			return nil
		}
		r.blobColumn = blobColumn
		return nil
	})
}

func findSQLiteBlobColumn(sql string) (int, error) {
	open := strings.Index(sql, "(")
	close := strings.LastIndex(sql, ")")
	if open < 0 || close <= open {
		return -1, errSQLiteSchemaMalformed
	}
	body := sql[open+1 : close]
	if strings.TrimSpace(body) == "" {
		return -1, errSQLiteSchemaMalformed
	}
	found := -1
	column := 0
	depth := 0
	start := 0
	consider := func(segment string) error {
		if column >= maxSQLiteColumns {
			return errSQLiteSchemaLimit
		}
		fields := strings.Fields(strings.TrimSpace(segment))
		if len(fields) == 0 {
			return errSQLiteSchemaMalformed
		}
		name := strings.Trim(fields[0], "\"`[]")
		if found < 0 && (strings.EqualFold(name, "blob") || strings.EqualFold(name, "header") || strings.EqualFold(name, "hdr")) {
			found = column
		}
		column++
		return nil
	}
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			} else {
				return -1, errSQLiteSchemaMalformed
			}
		case ',':
			if depth == 0 {
				if err := consider(body[start:i]); err != nil {
					return -1, err
				}
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return -1, errSQLiteSchemaMalformed
	}
	if err := consider(body[start:]); err != nil {
		return -1, err
	}
	return found, nil
}

func (r *sqliteReader) handlePackageRow(payload []byte) error {
	if r.pkgLimitHit {
		return errSQLitePackageLimit
	}
	limit := maxRPMPackages
	if r.hasPkgLimit {
		limit = r.pkgLimit
	}
	if len(r.pkgs) >= limit {
		r.pkgLimitHit = true
		return errSQLitePackageLimit
	}
	vals, err := parseSQLiteRecord(payload)
	if err != nil {
		r.warn("RPM SQLite row is malformed")
		return nil
	}
	if len(vals) == 0 {
		r.warn("RPM SQLite row is malformed")
		return nil
	}
	var blob []byte
	if r.blobColumn >= 0 && r.blobColumn < len(vals) && vals[r.blobColumn].kind == 'b' {
		blob = vals[r.blobColumn].blob
	}
	if blob == nil {
		for _, v := range vals {
			if v.kind == 'b' && len(v.blob) >= 8 && bytes.Equal(v.blob[:4], rpmHeaderMagic) {
				blob = v.blob
				break
			}
		}
	}
	if len(blob) == 0 {
		r.warn("RPM SQLite row is missing header blob")
		return nil
	}
	fields, ok := parseRPMHeader(blob)
	if !ok {
		r.warn("RPM SQLite header record is malformed")
		return nil
	}
	pkg := rpmPackageFromHeader(r.path, fields)
	if pkg.Name != "" && pkg.Version != "" {
		r.pkgs = append(r.pkgs, pkg)
	}
	return nil
}
