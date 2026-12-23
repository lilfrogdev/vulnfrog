package collectors

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	loadedLibsMaxELFObjects          = 128
	loadedLibsMaxSerializedBytes     = 256 << 10
	loadedLibsMaxNoteBytes           = 32 << 10
	loadedLibsMaxDynStrBytes         = 64 << 10
	loadedLibsMaxDynamicBytes        = 64 << 10
	loadedLibsMaxFileSize            = 64 << 20
	loadedLibsMaxTextRunes           = 256
	loadedLibsMaxSectionHeaders      = 4096
	loadedLibsMaxSectionNameBytes    = 256 << 10
	loadedLibsMaxProgramHeaders      = 1024
	loadedLibsMaxDpkgListFileBytes   = 2 << 20
	loadedLibsMaxDpkgOwnerTotalBytes = 16 << 20
	loadedLibsELFHeaderBatch         = 64
)

type loadedLibsTruncatedError struct {
	err error
}

func (e loadedLibsTruncatedError) Error() string { return e.err.Error() }

func (e loadedLibsTruncatedError) Unwrap() error { return e.err }

func (e loadedLibsTruncatedError) IsTruncated() bool { return true }

type loadedLibsCollectOptions struct {
	verifyInode        bool
	dpkgInfoDir        string
	maxObjects         int
	maxEntries         int
	maxSerializedBytes int
	onAfterMaps        func(pid int)
	onInspectELFObject func(device string, inode uint64)
}

func defaultLoadedLibsCollectOptions() loadedLibsCollectOptions {
	return loadedLibsCollectOptions{
		verifyInode:        true,
		dpkgInfoDir:        "/var/lib/dpkg/info",
		maxObjects:         loadedLibsMaxELFObjects,
		maxEntries:         models.MaxLoadedLibraries,
		maxSerializedBytes: loadedLibsMaxSerializedBytes,
	}
}

type ProcessLibrariesResult struct {
	Stale     []models.StaleLibraryProcess
	StaleErr  error
	Loaded    []models.LoadedLibrary
	LoadedErr error
}

func collectLoadedLibrariesFromProc(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo) ([]models.LoadedLibrary, error) {
	res := collectProcessLibrariesFromProc(ctx, procRoot, selfPID, procs, services, ports, packages, defaultLoadedLibsCollectOptions(), false)
	return res.Loaded, res.LoadedErr
}

type loadedLibObjectKey struct {
	device string
	inode  uint64
}

type loadedLibIdentity struct {
	buildID string
	soname  string
	arch    string
	err     error
}

type loadedLibMapping struct {
	device  string
	inode   uint64
	path    string
	deleted bool
}

func collectLoadedLibrariesWithOptions(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo, opts loadedLibsCollectOptions) ([]models.LoadedLibrary, error) {
	res := collectProcessLibrariesFromProc(ctx, procRoot, selfPID, procs, services, ports, packages, opts, false)
	return res.Loaded, res.LoadedErr
}

type loadedLibEntry struct {
	entry       models.LoadedLibrary
	encodedSize int
}

type loadedReasonSet struct {
	reasons []string
}

func (r *loadedReasonSet) add(reason string) {
	for _, existing := range r.reasons {
		if existing == reason {
			return
		}
	}
	r.reasons = append(r.reasons, reason)
}

func (r *loadedReasonSet) text() string {
	return strings.Join(r.reasons, "; ")
}

type loadedLibProcessScan struct {
	pid              int
	comm             string
	startBefore      uint64
	namespaceID      string
	hostAttributable bool
	mappings         []loadedLibMapping
	deletedPaths     []string
}

type loadedLibMapScan struct {
	mappings      []loadedLibMapping
	deletedPaths  []string
	hasMappings   bool
	hasLibMapping bool
	truncated     bool
	err           error
}

type loadedLibsCollector struct {
	ctx                       context.Context
	procRoot                  string
	opts                      loadedLibsCollectOptions
	wantStale                 bool
	knownComm                 map[int]string
	dpkgOwners                map[string]string
	pkgIndex                  loadedPackageIndex
	hostNamespaceID           string
	selfRootDev               string
	selfRootIno               uint64
	selfRootOK                bool
	cache                     map[loadedLibObjectKey]loadedLibIdentity
	inspectedObjects          int
	partialReasons            loadedReasonSet
	stalePartialReasons       loadedReasonSet
	ownershipIncomplete       bool
	ownershipMismatchReported bool
	readableMaps              int
	permErrors                int
	scanErrors                int
	loadedCapped              bool
	loadedCount               int
	loadedSerializedBytes     int
	out                       []models.LoadedLibrary
	rawStale                  []models.StaleLibraryProcess
	rawStaleLimit             int
	rawStaleCapped            bool
	staleMapsTruncated        bool
	stalePerProcCapped        bool
}

func collectProcessLibrariesFromProc(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo, opts loadedLibsCollectOptions, wantStale bool) ProcessLibrariesResult {
	if opts.maxObjects <= 0 {
		opts.maxObjects = loadedLibsMaxELFObjects
	}
	if opts.maxEntries <= 0 {
		opts.maxEntries = models.MaxLoadedLibraries
	}
	if opts.maxSerializedBytes <= 0 {
		opts.maxSerializedBytes = loadedLibsMaxSerializedBytes
	}
	procRootAbs, err := filepath.Abs(procRoot)
	if err != nil {
		return loadedLibsErrorResult(err, wantStale)
	}
	procRoot = procRootAbs

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return loadedLibsErrorResult(statusError(models.CollectorStatusUnavailable, err), wantStale)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	knownComm := make(map[int]string, len(procs))
	for _, proc := range procs {
		if proc.PID > 0 {
			knownComm[proc.PID] = proc.Comm
		}
	}

	dpkgOwners, dpkgTruncated, dpkgLoaded := loadDpkgOwnersBounded(opts.dpkgInfoDir)
	pkgIndex := newLoadedPackageIndex(packages)
	hostNamespaceID := readProcMntNamespace(procRoot, selfPID)
	selfRootDev, selfRootIno, selfRootOK := procRootIdentity(procRoot, selfPID)
	scanPIDs, pidCapped := staleLibsScanPIDs(names, selfPID, procs, ports)

	collector := loadedLibsCollector{
		ctx:                   ctx,
		procRoot:              procRoot,
		opts:                  opts,
		wantStale:             wantStale,
		knownComm:             knownComm,
		dpkgOwners:            dpkgOwners,
		pkgIndex:              pkgIndex,
		hostNamespaceID:       hostNamespaceID,
		selfRootDev:           selfRootDev,
		selfRootIno:           selfRootIno,
		selfRootOK:            selfRootOK,
		cache:                 map[loadedLibObjectKey]loadedLibIdentity{},
		ownershipIncomplete:   !dpkgLoaded || dpkgTruncated,
		loadedSerializedBytes: 2,
		rawStaleLimit:         staleLibsMaxProcesses * 2,
	}
	if pidCapped {
		collector.partialReasons.add("process scan capped")
		if wantStale {
			collector.stalePartialReasons.add("process scan capped")
		}
	}
	if dpkgTruncated {
		collector.partialReasons.add("dpkg ownership scan truncated")
	}
	if !dpkgLoaded {
		collector.partialReasons.add("dpkg ownership unavailable")
	}

	for _, pid := range scanPIDs {
		if err := ctx.Err(); err != nil {
			return loadedLibsErrorResult(err, wantStale)
		}
		scan, ok := collector.scanProcess(pid)
		if !ok {
			continue
		}
		baseLoadedCount, baseLoadedBytes := collector.loadedCount, collector.loadedSerializedBytes
		pidEntries, accErr := collector.accumulateProcess(&scan)
		if accErr != nil {
			return loadedLibsErrorResult(accErr, wantStale)
		}
		if opts.onAfterMaps != nil {
			opts.onAfterMaps(pid)
		}
		startAfter, statErr := readProcStartTime(procRoot, pid)
		if statErr != nil || startAfter != scan.startBefore {
			collector.partialReasons.add("process start changed during scan")
			collector.loadedCount, collector.loadedSerializedBytes = baseLoadedCount, baseLoadedBytes
			continue
		}
		for _, item := range pidEntries {
			collector.out = append(collector.out, item.entry)
		}
		collector.appendStaleProcess(scan)
	}
	return collector.finalize(procs, services, ports)
}

func loadedLibsErrorResult(err error, wantStale bool) ProcessLibrariesResult {
	result := ProcessLibrariesResult{LoadedErr: err}
	if wantStale {
		result.StaleErr = err
	}
	return result
}

func (c *loadedLibsCollector) scanProcess(pid int) (loadedLibProcessScan, bool) {
	dir := strconv.Itoa(pid)
	comm := c.knownComm[pid]
	if comm == "" {
		data, readErr := os.ReadFile(filepath.Join(c.procRoot, dir, "comm"))
		if readErr != nil {
			if !errors.Is(readErr, fs.ErrNotExist) {
				c.scanErrors++
			}
			return loadedLibProcessScan{}, false
		}
		comm = strings.TrimSpace(string(data))
	}
	if isStaleLibsAgent(comm) {
		return loadedLibProcessScan{}, false
	}

	startBefore, statErr := readProcStartTime(c.procRoot, pid)
	if statErr != nil {
		if !errors.Is(statErr, fs.ErrNotExist) {
			c.scanErrors++
		}
		return loadedLibProcessScan{}, false
	}

	mapsFile, openErr := os.Open(filepath.Join(c.procRoot, dir, "maps"))
	if openErr != nil {
		if errors.Is(openErr, fs.ErrPermission) {
			c.permErrors++
		}
		if !errors.Is(openErr, fs.ErrNotExist) {
			if !errors.Is(openErr, fs.ErrPermission) {
				c.scanErrors++
			}
		}
		return loadedLibProcessScan{}, false
	}
	scan := scanLoadedLibMappings(mapsFile, !c.loadedCapped, c.wantStale)
	_ = mapsFile.Close()
	if scan.err != nil {
		c.scanErrors++
	} else if scan.hasMappings {
		c.readableMaps++
	}
	if scan.truncated {
		c.partialReasons.add("/proc maps truncated")
		if c.wantStale {
			c.staleMapsTruncated = true
		}
	}

	namespaceID := readProcMntNamespace(c.procRoot, pid)
	sameNamespace := c.hostNamespaceID != "" && namespaceID != "" && namespaceID == c.hostNamespaceID
	sameRoot := false
	if c.selfRootOK {
		pidDev, pidIno, ok := procRootIdentity(c.procRoot, pid)
		sameRoot = ok && pidDev == c.selfRootDev && pidIno == c.selfRootIno
	}
	hostAttributable := sameNamespace && sameRoot
	if scan.hasLibMapping && !hostAttributable {
		c.ownershipIncomplete = true
		if !c.ownershipMismatchReported {
			c.ownershipMismatchReported = true
			c.partialReasons.add("loaded library ownership namespace/root mismatch")
		}
	}
	return loadedLibProcessScan{
		pid:              pid,
		comm:             comm,
		startBefore:      startBefore,
		namespaceID:      namespaceID,
		hostAttributable: hostAttributable,
		mappings:         scan.mappings,
		deletedPaths:     scan.deletedPaths,
	}, true
}

func (c *loadedLibsCollector) accumulateProcess(scan *loadedLibProcessScan) (map[loadedLibObjectKey]loadedLibEntry, error) {
	if c.loadedCapped {
		scan.mappings = nil
		return nil, nil
	}
	pidEntries := map[loadedLibObjectKey]loadedLibEntry{}
	pid := scan.pid
	startBefore := scan.startBefore
	namespaceID := scan.namespaceID
	for _, mapping := range scan.mappings {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		key := loadedLibObjectKey{device: mapping.device, inode: mapping.inode}
		if existing, ok := pidEntries[key]; ok && !existing.entry.Deleted && mapping.deleted {
			continue
		}
		if mapping.deleted {
			c.ownershipIncomplete = true
			if !c.acceptEntry(pidEntries, key, models.LoadedLibrary{
				PID:          pid,
				ProcessStart: startBefore,
				Device:       mapping.device,
				Inode:        mapping.inode,
				NamespaceID:  namespaceID,
				Deleted:      true,
				Provenance:   "proc_maps_deleted",
			}) {
				break
			}
			continue
		}

		identity, cached := c.cache[key]
		if !cached {
			if c.inspectedObjects >= c.opts.maxObjects {
				c.partialReasons.add("ELF object inspection capped")
				continue
			}
			c.inspectedObjects++
			if c.opts.onInspectELFObject != nil {
				c.opts.onInspectELFObject(mapping.device, mapping.inode)
			}
			identity = inspectLoadedLibrary(c.procRoot, pid, mapping, c.opts)
			c.cache[key] = identity
		} else if identity.err == nil {
			if err := verifyLoadedLibraryFile(c.procRoot, pid, mapping, c.opts); err != nil {
				c.partialReasons.add("loaded library identity check failed")
				continue
			}
		}
		if identity.err != nil {
			c.partialReasons.add("loaded library identity check failed")
			continue
		}

		entry := models.LoadedLibrary{
			PID:          pid,
			ProcessStart: startBefore,
			Device:       mapping.device,
			Inode:        mapping.inode,
			BuildID:      identity.buildID,
			SONAME:       identity.soname,
			NamespaceID:  namespaceID,
			Provenance:   "elf_soname_only",
		}
		if identity.buildID != "" {
			entry.Provenance = "elf_build_id"
			if scan.hostAttributable && identity.arch != "" {
				cleanPath := path.Clean(mapping.path)
				if owner := c.dpkgOwners[cleanPath]; owner != "" {
					if pkg, ok := c.pkgIndex.lookup(owner, identity.arch); ok {
						entry.Provenance = "elf_build_id+dpkg_owner"
						entry.PackageName = sanitizeLoadedText(pkg.Name, loadedLibsMaxTextRunes)
						entry.Version = sanitizeLoadedText(pkg.Version, loadedLibsMaxTextRunes)
						entry.Architecture = sanitizeLoadedText(pkg.Arch, loadedLibsMaxTextRunes)
					}
				}
			}
		}
		if entry.Provenance != "elf_build_id+dpkg_owner" {
			c.ownershipIncomplete = true
		}
		if !c.acceptEntry(pidEntries, key, entry) {
			break
		}
	}
	if c.loadedCapped {
		scan.mappings = nil
	}
	return pidEntries, nil
}

func (c *loadedLibsCollector) acceptEntry(pidEntries map[loadedLibObjectKey]loadedLibEntry, key loadedLibObjectKey, entry models.LoadedLibrary) bool {
	if existing, exists := pidEntries[key]; exists {
		if existing.entry.Deleted && entry.Deleted {
			return true
		}
		if existing.entry == entry {
			return true
		}
	}
	raw, marshalErr := json.Marshal(entry)
	if marshalErr != nil {
		c.partialReasons.add("loaded library evidence truncated")
		c.loadedCapped = true
		return false
	}
	size := len(raw)
	if existing, exists := pidEntries[key]; exists {
		oldSize := existing.encodedSize
		delta := size - oldSize
		if delta > 0 && c.loadedSerializedBytes+delta > c.opts.maxSerializedBytes {
			c.partialReasons.add("loaded library evidence truncated")
			c.loadedCapped = true
			return false
		}
		c.loadedSerializedBytes += delta
		existing.entry = entry
		existing.encodedSize = size
		pidEntries[key] = existing
		return true
	}
	added := size
	if c.loadedCount > 0 {
		added++
	}
	if c.loadedCount+1 > c.opts.maxEntries || c.loadedSerializedBytes+added > c.opts.maxSerializedBytes {
		c.partialReasons.add("loaded library evidence truncated")
		c.loadedCapped = true
		return false
	}
	c.loadedCount++
	c.loadedSerializedBytes += added
	pidEntries[key] = loadedLibEntry{entry: entry, encodedSize: size}
	return true
}

func (c *loadedLibsCollector) appendStaleProcess(scan loadedLibProcessScan) {
	if !c.wantStale || len(scan.deletedPaths) == 0 {
		return
	}
	libs := normalizeDeletedLibPaths(scan.deletedPaths)
	if len(libs) > staleLibsMaxLibsPerProc {
		libs = libs[:staleLibsMaxLibsPerProc]
		c.stalePerProcCapped = true
	}
	if len(libs) == 0 {
		return
	}
	if len(c.rawStale) >= c.rawStaleLimit {
		c.rawStaleCapped = true
		return
	}
	boundedLibs := make([]string, len(libs))
	copy(boundedLibs, libs)
	c.rawStale = append(c.rawStale, models.StaleLibraryProcess{
		PID:         scan.pid,
		Comm:        scan.comm,
		DeletedLibs: boundedLibs,
	})
}

func (c *loadedLibsCollector) finalize(procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ProcessLibrariesResult {
	var result ProcessLibrariesResult
	out, cappedFinal := finalizeLoadedLibraries(c.out, c.opts.maxEntries, c.opts.maxSerializedBytes)
	if cappedFinal {
		c.partialReasons.add("loaded library evidence truncated")
	}
	if c.wantStale {
		correlated, resultCapped := correlateStaleLibraries(c.rawStale, procs, services, ports)
		result.Stale = correlated
		if c.permErrors > 0 && c.permErrors >= c.readableMaps {
			c.stalePartialReasons.add(fmt.Sprintf("/proc maps permission denied for %d process(es)", c.permErrors))
		}
		if c.scanErrors > 0 {
			c.stalePartialReasons.add(fmt.Sprintf("/proc maps scan failed for %d process(es)", c.scanErrors))
		}
		if c.staleMapsTruncated || c.rawStaleCapped || c.stalePerProcCapped || resultCapped {
			c.stalePartialReasons.add("/proc maps scan truncated by safety cap")
		}
		switch {
		case c.readableMaps == 0:
			switch {
			case c.permErrors > 0:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
			case c.scanErrors > 0:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
			default:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
			}
		case len(c.stalePartialReasons.reasons) > 0:
			result.StaleErr = statusError(models.CollectorStatusPartial, errors.New(c.stalePartialReasons.text()))
		}
	}

	if c.readableMaps == 0 {
		var unavailable error
		switch {
		case c.permErrors > 0:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
		case c.scanErrors > 0:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
		default:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
		}
		result.Loaded = nil
		result.LoadedErr = unavailable
		return result
	}
	if c.permErrors > 0 {
		c.partialReasons.add(fmt.Sprintf("/proc maps permission denied for %d process(es)", c.permErrors))
	}
	if c.scanErrors > 0 {
		c.partialReasons.add(fmt.Sprintf("/proc maps scan failed for %d process(es)", c.scanErrors))
	}
	if c.ownershipIncomplete {
		c.partialReasons.add("loaded library package ownership incomplete")
	}
	result.Loaded = out
	if len(c.partialReasons.reasons) > 0 {
		result.LoadedErr = loadedLibsTruncatedError{err: statusError(models.CollectorStatusPartial, errors.New(c.partialReasons.text()))}
	}
	return result
}

func normalizeDeletedLibPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)
	out := paths[:0]
	for _, p := range paths {
		if len(out) > 0 && out[len(out)-1] == p {
			continue
		}
		out = append(out, p)
	}
	return out
}

func readProcStartTime(procRoot string, pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	return parseProcStartTime(string(data))
}

func parseProcStartTime(stat string) (uint64, error) {
	idx := strings.LastIndexByte(stat, ')')
	if idx < 0 || idx+1 >= len(stat) {
		return 0, errors.New("malformed /proc stat")
	}
	fields := strings.Fields(stat[idx+1:])
	// fields[0] is state (field 3); starttime is field 22.
	if len(fields) < 20 {
		return 0, errors.New("malformed /proc stat")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, err
	}
	return start, nil
}

func readProcMntNamespace(procRoot string, pid int) string {
	target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "ns", "mnt"))
	if err != nil {
		return ""
	}
	target = strings.TrimSpace(target)
	if len(target) > 128 || !strings.HasPrefix(target, "mnt:[") || !strings.HasSuffix(target, "]") {
		return ""
	}
	return target
}

var loadedLibDeletedSuffix = []byte(" (deleted)")

func scanLoadedLibMappings(r io.Reader, retainMappings, retainDeleted bool) loadedLibMapScan {
	var scan loadedLibMapScan
	scanner := bufio.NewScanner(io.LimitReader(r, staleLibsMaxMapsBytes))
	scanBuf := make([]byte, 4096)
	scanner.Buffer(scanBuf, staleLibsMaxLineBytes)
	pathBuf := make([]byte, 0, 256)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) > 0 {
			scan.hasMappings = true
		}
		mapping, deletedPath, ok := parseLoadedLibMappingBytes(line, &pathBuf, retainMappings, retainDeleted)
		if !ok {
			continue
		}
		scan.hasLibMapping = true
		if retainMappings {
			scan.mappings = append(scan.mappings, mapping)
		}
		if deletedPath != "" {
			scan.deletedPaths = append(scan.deletedPaths, deletedPath)
		}
	}
	var extra [1]byte
	if n, _ := r.Read(extra[:]); n > 0 {
		scan.truncated = true
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			scan.truncated = true
		}
		scan.err = err
	}
	return scan
}

func parseLoadedLibMappingBytes(line []byte, pathBuf *[]byte, retainMapping, retainDeleted bool) (loadedLibMapping, string, bool) {
	fields, count, pathname := splitLoadedLibMapLineBytes(bytes.TrimSpace(line))
	if count < 5 {
		return loadedLibMapping{}, "", false
	}
	device := fields[3]
	if bytes.IndexByte(device, ':') < 0 {
		return loadedLibMapping{}, "", false
	}
	inode, ok := parseLoadedLibInode(fields[4])
	if !ok || inode == 0 {
		return loadedLibMapping{}, "", false
	}
	if len(pathname) == 0 {
		return loadedLibMapping{}, "", false
	}
	deleted := false
	if bytes.HasSuffix(pathname, loadedLibDeletedSuffix) {
		deleted = true
		pathname = bytes.TrimSpace(pathname[:len(pathname)-len(loadedLibDeletedSuffix)])
	}
	if idx := bytes.IndexByte(pathname, ';'); idx >= 0 {
		pathname = bytes.TrimSpace(pathname[:idx])
	}
	if len(pathname) == 0 || pathname[0] != '/' {
		return loadedLibMapping{}, "", false
	}
	cleaned := cleanLoadedLibPath(*pathBuf, pathname)
	*pathBuf = cleaned[:0]
	for _, prefix := range staleLibsIgnoredPrefixes {
		if hasLoadedLibPrefix(cleaned, prefix) {
			return loadedLibMapping{}, "", false
		}
	}
	base := cleaned
	if len(cleaned) > 1 {
		if idx := bytes.LastIndexByte(cleaned, '/'); idx >= 0 {
			base = cleaned[idx+1:]
		}
	}
	if !isSharedLibraryBasename(base) {
		return loadedLibMapping{}, "", false
	}
	var mapping loadedLibMapping
	deletedPath := ""
	if retainMapping {
		pathStr := string(cleaned)
		mapping = loadedLibMapping{
			device:  string(device),
			inode:   inode,
			path:    pathStr,
			deleted: deleted,
		}
		if deleted && retainDeleted {
			deletedPath = pathStr
		}
	} else if deleted && retainDeleted {
		deletedPath = string(cleaned)
	}
	return mapping, deletedPath, true
}

func splitLoadedLibMapLineBytes(line []byte) ([5][]byte, int, []byte) {
	var fields [5][]byte
	count := 0
	i := 0
	for count < 5 && i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if start == i {
			break
		}
		fields[count] = line[start:i]
		count++
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return fields, count, bytes.TrimSpace(line[i:])
}

func parseLoadedLibInode(raw []byte) (uint64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var value uint64
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
		digit := uint64(c - '0')
		if value > (^uint64(0)-digit)/10 {
			return 0, false
		}
		value = value*10 + digit
	}
	return value, true
}

func isSharedLibraryBasename(base []byte) bool {
	for i := 0; i+3 <= len(base); i++ {
		if base[i] != '.' || base[i+1] != 's' || base[i+2] != 'o' {
			continue
		}
		if i+3 == len(base) || base[i+3] == '.' {
			return true
		}
	}
	return false
}

func hasLoadedLibPrefix(path []byte, prefix string) bool {
	if len(path) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if path[i] != prefix[i] {
			return false
		}
	}
	return true
}

func cleanLoadedLibPath(dst, rootedSrc []byte) []byte {
	dst = append(dst[:0], '/')
	const dotdot = 1
	r := 1
	n := len(rootedSrc)
	for r < n {
		switch {
		case rootedSrc[r] == '/':
			r++
		case rootedSrc[r] == '.' && (r+1 == n || rootedSrc[r+1] == '/'):
			r++
		case rootedSrc[r] == '.' && r+1 < n && rootedSrc[r+1] == '.' && (r+2 == n || rootedSrc[r+2] == '/'):
			r += 2
			if len(dst) > dotdot {
				dst = dst[:len(dst)-1]
				for len(dst) > dotdot && dst[len(dst)-1] != '/' {
					dst = dst[:len(dst)-1]
				}
				if len(dst) > dotdot {
					dst = dst[:len(dst)-1]
				}
			}
		default:
			if len(dst) != 1 {
				dst = append(dst, '/')
			}
			for r < n && rootedSrc[r] != '/' {
				dst = append(dst, rootedSrc[r])
				r++
			}
		}
	}
	return dst
}

func procRootIdentity(procRoot string, pid int) (string, uint64, bool) {
	if pid <= 0 {
		return "", 0, false
	}
	info, err := os.Stat(filepath.Join(procRoot, strconv.Itoa(pid), "root"))
	if err != nil || !info.IsDir() {
		return "", 0, false
	}
	inode := fileInode(info)
	if inode == 0 {
		return "", 0, false
	}
	dev, ok := statDeviceString(info)
	if !ok || dev == "" {
		return "", 0, false
	}
	return dev, inode, true
}

func openLoadedLibraryFile(procRoot string, pid int, mapping loadedLibMapping, opts loadedLibsCollectOptions) (*os.File, os.FileInfo, error) {
	if !filepath.IsAbs(mapping.path) {
		return nil, nil, errors.New("library path is not absolute")
	}
	clean := path.Clean(mapping.path)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" || rel == "." {
		return nil, nil, errors.New("library path escapes process root")
	}
	rootDir := filepath.Join(procRoot, strconv.Itoa(pid), "root")
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("open process root: %w", err)
	}
	defer root.Close()
	relPath := filepath.FromSlash(rel)
	f, finfo, err := loadedLibsOpenRegularInRoot(root, relPath)
	if err != nil {
		return nil, nil, err
	}
	if finfo.Size() < 16 || finfo.Size() > loadedLibsMaxFileSize {
		_ = f.Close()
		return nil, nil, errors.New("mapped library size out of bounds")
	}
	if opts.verifyInode && mapping.inode > 0 {
		if got := fileInode(finfo); got != 0 && got != mapping.inode {
			_ = f.Close()
			return nil, nil, errors.New("mapped inode changed")
		}
	}
	wantMajor, wantMinor, ok := parseMapsDevice(mapping.device)
	if !ok {
		_ = f.Close()
		return nil, nil, errors.New("mapped device is invalid")
	}
	if major, minor, haveDev := statDevMajorMinor(finfo); haveDev {
		if major != wantMajor || minor != wantMinor {
			_ = f.Close()
			return nil, nil, errors.New("mapped device changed")
		}
	}
	return f, finfo, nil
}

func verifyLoadedLibraryFile(procRoot string, pid int, mapping loadedLibMapping, opts loadedLibsCollectOptions) error {
	opts.verifyInode = true
	f, _, err := openLoadedLibraryFile(procRoot, pid, mapping, opts)
	if err != nil {
		return err
	}
	return f.Close()
}

func inspectLoadedLibrary(procRoot string, pid int, mapping loadedLibMapping, opts loadedLibsCollectOptions) loadedLibIdentity {
	f, finfo, err := openLoadedLibraryFile(procRoot, pid, mapping, opts)
	if err != nil {
		return loadedLibIdentity{err: err}
	}
	defer f.Close()
	buildID, soname, arch, err := extractELFIdentityArch(f, finfo.Size())
	if err != nil {
		return loadedLibIdentity{err: err}
	}
	buildID = sanitizeLoadedText(strings.ToLower(buildID), 128)
	soname = sanitizeLoadedText(soname, loadedLibsMaxTextRunes)
	return loadedLibIdentity{buildID: buildID, soname: soname, arch: arch}
}

func parseMapsDevice(dev string) (uint32, uint32, bool) {
	majorStr, minorStr, ok := strings.Cut(dev, ":")
	if !ok || majorStr == "" || minorStr == "" {
		return 0, 0, false
	}
	major, err := strconv.ParseUint(majorStr, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	minor, err := strconv.ParseUint(minorStr, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(major), uint32(minor), true
}

type loadedPackageIndex struct {
	packages   []models.PackageInfo
	byNameArch map[string]int
	byName     map[string]int
}

func loadedPackageKey(name, arch string) string {
	return name + "|" + canonicalLoadedArch(arch)
}

func canonicalLoadedArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86_64", "x86-64":
		return "amd64"
	case "aarch64":
		return "arm64"
	case "i386", "x86":
		return "386"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func newLoadedPackageIndex(packages []models.PackageInfo) loadedPackageIndex {
	idx := loadedPackageIndex{
		packages:   packages,
		byNameArch: make(map[string]int, len(packages)),
		byName:     make(map[string]int, len(packages)),
	}
	for i, pkg := range packages {
		name := strings.TrimSpace(pkg.Name)
		arch := strings.TrimSpace(pkg.Arch)
		if base, a, ok := strings.Cut(name, ":"); ok && base != "" {
			if arch == "" {
				arch = a
			}
			name = base
		}
		if name == "" || canonicalLoadedArch(arch) == "" {
			continue
		}
		key := loadedPackageKey(name, arch)
		if _, exists := idx.byNameArch[key]; !exists {
			idx.byNameArch[key] = i
		}
		if _, exists := idx.byName[name]; !exists {
			idx.byName[name] = i
		} else if idx.byName[name] >= 0 {
			idx.byName[name] = -1
		}
	}
	return idx
}

func loadedPackageView(pkg models.PackageInfo) models.PackageInfo {
	if strings.TrimSpace(pkg.Arch) == "" {
		name := strings.TrimSpace(pkg.Name)
		if base, a, ok := strings.Cut(name, ":"); ok && base != "" {
			pkg.Arch = a
		}
	}
	return pkg
}

func (idx loadedPackageIndex) lookup(owner, targetArch string) (models.PackageInfo, bool) {
	target := canonicalLoadedArch(targetArch)
	if target == "" {
		return models.PackageInfo{}, false
	}
	ownerName, ownerArch, hasArch := strings.Cut(owner, ":")
	ownerName = strings.TrimSpace(ownerName)
	if ownerName == "" {
		return models.PackageInfo{}, false
	}
	ownerArch = strings.TrimSpace(ownerArch)
	if hasArch && ownerArch != "" {
		oa := canonicalLoadedArch(ownerArch)
		if oa == "" || oa != target {
			return models.PackageInfo{}, false
		}
		recordIdx, ok := idx.byNameArch[loadedPackageKey(ownerName, oa)]
		if !ok {
			return models.PackageInfo{}, false
		}
		return idx.packageInfo(recordIdx, target)
	}
	if recordIdx, ok := idx.byNameArch[loadedPackageKey(ownerName, target)]; ok {
		if pkg, ok := idx.packageInfo(recordIdx, target); ok {
			return pkg, true
		}
	}
	if recordIdx, ok := idx.byName[ownerName]; ok && recordIdx >= 0 {
		pkg := loadedPackageView(idx.packages[recordIdx])
		candArch := canonicalLoadedArch(pkg.Arch)
		if candArch != "" && candArch == target {
			return pkg, true
		}
	}
	return models.PackageInfo{}, false
}

func (idx loadedPackageIndex) packageInfo(recordIdx int, target string) (models.PackageInfo, bool) {
	if recordIdx < 0 || recordIdx >= len(idx.packages) {
		return models.PackageInfo{}, false
	}
	pkg := loadedPackageView(idx.packages[recordIdx])
	if canonicalLoadedArch(pkg.Arch) != target {
		return models.PackageInfo{}, false
	}
	return pkg, true
}

type loadedCountingReader struct {
	r io.Reader
	n int64
}

func (c *loadedCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func loadDpkgOwnersBounded(dir string) (map[string]string, bool, bool) {
	if dir == "" {
		return nil, false, false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, false
	}
	owners := map[string]string{}
	total := int64(0)
	truncated := false
	loaded := true
	scanBuf := make([]byte, 4096)
	pathBuf := make([]byte, 0, 256)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".list") {
			continue
		}
		pkg := strings.TrimSuffix(name, ".list")
		if pkg == "" {
			continue
		}
		remaining := int64(loadedLibsMaxDpkgOwnerTotalBytes) - total
		if remaining <= 0 {
			truncated = true
			break
		}
		limit := int64(loadedLibsMaxDpkgListFileBytes)
		if remaining < limit {
			limit = remaining
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			loaded = false
			continue
		}
		cr := &loadedCountingReader{r: io.LimitReader(f, limit+1)}
		scanner := bufio.NewScanner(cr)
		scanner.Buffer(scanBuf, 256<<10)
		for scanner.Scan() {
			raw := bytes.TrimSpace(scanner.Bytes())
			if len(raw) == 0 || raw[0] != '/' {
				continue
			}
			cleaned := cleanLoadedLibPath(pathBuf, raw)
			pathBuf = cleaned[:0]
			base := cleaned
			if len(cleaned) > 1 {
				if idx := bytes.LastIndexByte(cleaned, '/'); idx >= 0 {
					base = cleaned[idx+1:]
				}
			}
			if !isSharedLibraryBasename(base) {
				continue
			}
			if _, exists := owners[string(cleaned)]; exists {
				continue
			}
			owners[string(cleaned)] = pkg
		}
		scanErr := scanner.Err()
		_ = f.Close()
		total += cr.n
		if scanErr != nil || cr.n > limit {
			truncated = true
			break
		}
	}
	return owners, truncated, loaded
}

func finalizeLoadedLibraries(entries []models.LoadedLibrary, maxEntries, maxBytes int) ([]models.LoadedLibrary, bool) {
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Inode != b.Inode {
			return a.Inode < b.Inode
		}
		if a.SONAME != b.SONAME {
			return a.SONAME < b.SONAME
		}
		if a.BuildID != b.BuildID {
			return a.BuildID < b.BuildID
		}
		return a.ProcessStart < b.ProcessStart
	})
	if len(entries) == 0 {
		return nil, false
	}
	capped := false
	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
		capped = true
	}
	total := 2
	kept := 0
	for _, entry := range entries {
		raw, err := json.Marshal(entry)
		if err != nil {
			capped = true
			break
		}
		added := len(raw)
		if kept > 0 {
			added++
		}
		if total+added > maxBytes {
			capped = true
			break
		}
		total += added
		kept++
	}
	entries = entries[:kept]
	if len(entries) == 0 {
		return nil, capped
	}
	return entries, capped
}

func sanitizeLoadedText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// ELF helpers

var errNotELF = errors.New("not an ELF file")

func prevalidateELF(r io.ReaderAt, size int64) error {
	if size < 16 {
		return errors.New("ELF file too small")
	}
	if size > loadedLibsMaxFileSize {
		return errors.New("ELF file exceeds size cap")
	}
	var ident [16]byte
	if _, err := r.ReadAt(ident[:], 0); err != nil {
		return err
	}
	if !bytes.Equal(ident[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return errNotELF
	}
	class := ident[4]
	data := ident[5]
	if class != 1 && class != 2 {
		return errors.New("invalid ELF class")
	}
	var bo binary.ByteOrder
	switch data {
	case 1:
		bo = binary.LittleEndian
	case 2:
		bo = binary.BigEndian
	default:
		return errors.New("invalid ELF endianness")
	}
	hdrSize := int64(52)
	expectedPhentsize := uint16(32)
	expectedShentsize := uint16(40)
	if class == 2 {
		hdrSize = 64
		expectedPhentsize = 56
		expectedShentsize = 64
	}
	if size < hdrSize {
		return errors.New("truncated ELF header")
	}
	var hdr [64]byte
	if _, err := r.ReadAt(hdr[:hdrSize], 0); err != nil {
		return err
	}
	var phoff, shoff uint64
	var phentsize, phnum, shentsize, shnum, shstrndx uint16
	if class == 2 {
		phoff = bo.Uint64(hdr[32:40])
		shoff = bo.Uint64(hdr[40:48])
		phentsize = bo.Uint16(hdr[54:56])
		phnum = bo.Uint16(hdr[56:58])
		shentsize = bo.Uint16(hdr[58:60])
		shnum = bo.Uint16(hdr[60:62])
		shstrndx = bo.Uint16(hdr[62:64])
	} else {
		phoff = uint64(bo.Uint32(hdr[28:32]))
		shoff = uint64(bo.Uint32(hdr[32:36]))
		phentsize = bo.Uint16(hdr[42:44])
		phnum = bo.Uint16(hdr[44:46])
		shentsize = bo.Uint16(hdr[46:48])
		shnum = bo.Uint16(hdr[48:50])
		shstrndx = bo.Uint16(hdr[50:52])
	}
	if shnum > loadedLibsMaxSectionHeaders || phnum > loadedLibsMaxProgramHeaders {
		return errors.New("ELF header table count out of bounds")
	}
	if phnum > 0 {
		if phoff == 0 || phentsize != expectedPhentsize || !tableWithinBounds(phoff, uint64(phnum), uint64(phentsize), uint64(size)) {
			return errors.New("ELF program header table out of bounds")
		}
	} else if phoff != 0 && phoff > uint64(size) {
		return errors.New("ELF program header table out of bounds")
	}
	if shnum == 0 && shoff != 0 {
		return errors.New("ELF extended section numbering rejected")
	}
	if shnum > 0 {
		if shoff == 0 || shentsize != expectedShentsize || !tableWithinBounds(shoff, uint64(shnum), uint64(shentsize), uint64(size)) {
			return errors.New("ELF section header table out of bounds")
		}
		if shstrndx == 0xffff {
			return errors.New("ELF extended section name numbering rejected")
		}
		if shstrndx != 0 && int(shstrndx) >= int(shnum) {
			return errors.New("ELF shstrndx out of bounds")
		}
	} else if shstrndx != 0 {
		return errors.New("ELF shstrndx without section table")
	}
	var sectionNames []uint32
	if shnum > 0 {
		sectionNames = make([]uint32, shnum)
	}
	var shstrOffset, shstrSize uint64
	var haveShstr bool
	var headerBuf [loadedLibsELFHeaderBatch * 64]byte
	if shnum > 0 {
		entrySize := int(shentsize)
		for base := 0; base < int(shnum); base += loadedLibsELFHeaderBatch {
			count := int(shnum) - base
			if count > loadedLibsELFHeaderBatch {
				count = loadedLibsELFHeaderBatch
			}
			batchBytes := count * entrySize
			off := shoff + uint64(base)*uint64(shentsize)
			n, readErr := r.ReadAt(headerBuf[:batchBytes], int64(off))
			readCount := count
			if readErr != nil {
				readCount = n / entrySize
				if readCount > count {
					readCount = count
				}
				// Full final reads may return io.EOF before header validation.
				if readCount > 0 && n == batchBytes {
					readCount--
				}
			}
			for j := 0; j < readCount; j++ {
				raw := headerBuf[j*entrySize : (j+1)*entrySize]
				i := base + j
				sectionNames[i] = bo.Uint32(raw[0:4])
				var shType uint32
				var shFlags, shOffset, shSize uint64
				if class == 2 {
					shType = bo.Uint32(raw[4:8])
					shFlags = bo.Uint64(raw[8:16])
					shOffset = bo.Uint64(raw[24:32])
					shSize = bo.Uint64(raw[32:40])
				} else {
					shType = bo.Uint32(raw[4:8])
					shFlags = uint64(bo.Uint32(raw[8:12]))
					shOffset = uint64(bo.Uint32(raw[16:20]))
					shSize = uint64(bo.Uint32(raw[20:24]))
				}
				if shFlags&uint64(elf.SHF_COMPRESSED) != 0 {
					return fmt.Errorf("compressed ELF section %d rejected", i)
				}
				if shType != uint32(elf.SHT_NOBITS) {
					if shOffset > uint64(size) || shSize > uint64(size)-shOffset {
						return fmt.Errorf("ELF section %d out of bounds", i)
					}
				}
				if shstrndx != 0 && i == int(shstrndx) {
					if shType != uint32(elf.SHT_STRTAB) {
						return errors.New("ELF shstrtab is not a string table")
					}
					if shSize > loadedLibsMaxDynStrBytes {
						return errors.New("ELF shstrtab exceeds size cap")
					}
					shstrOffset, shstrSize, haveShstr = shOffset, shSize, true
				}
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	if len(sectionNames) > 0 {
		if shstrndx == 0 {
			for i, nameIdx := range sectionNames {
				if nameIdx != 0 {
					return fmt.Errorf("ELF section %d name without shstrtab", i)
				}
			}
		} else {
			if !haveShstr {
				return errors.New("ELF shstrtab missing")
			}
			shstr, err := readBoundedAt(r, shstrOffset, shstrSize, int64(size), loadedLibsMaxDynStrBytes)
			if err != nil {
				return err
			}
			var totalNameBytes uint64
			for i, nameIdx := range sectionNames {
				if uint64(nameIdx) >= uint64(len(shstr)) {
					return fmt.Errorf("ELF section %d name out of bounds", i)
				}
				rest := shstr[nameIdx:]
				var length uint64
				if nul := bytes.IndexByte(rest, 0); nul >= 0 {
					length = uint64(nul)
				} else {
					length = uint64(len(rest))
				}
				totalNameBytes += length
				if totalNameBytes > loadedLibsMaxSectionNameBytes {
					return errors.New("ELF aggregate section name bytes exceed cap")
				}
			}
		}
	}
	if phnum > 0 {
		entrySize := int(phentsize)
		for base := 0; base < int(phnum); base += loadedLibsELFHeaderBatch {
			count := int(phnum) - base
			if count > loadedLibsELFHeaderBatch {
				count = loadedLibsELFHeaderBatch
			}
			batchBytes := count * entrySize
			off := phoff + uint64(base)*uint64(phentsize)
			n, readErr := r.ReadAt(headerBuf[:batchBytes], int64(off))
			readCount := count
			if readErr != nil {
				readCount = n / entrySize
				if readCount > count {
					readCount = count
				}
				// Full final reads may return io.EOF before header validation.
				if readCount > 0 && n == batchBytes {
					readCount--
				}
			}
			for j := 0; j < readCount; j++ {
				raw := headerBuf[j*entrySize : (j+1)*entrySize]
				var pOffset, pFilesz uint64
				if class == 2 {
					pOffset = bo.Uint64(raw[8:16])
					pFilesz = bo.Uint64(raw[32:40])
				} else {
					pOffset = uint64(bo.Uint32(raw[4:8]))
					pFilesz = uint64(bo.Uint32(raw[16:20]))
				}
				if pFilesz > 0 && (pOffset > uint64(size) || pFilesz > uint64(size)-pOffset) {
					return errors.New("ELF program header out of bounds")
				}
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	return nil
}

func tableWithinBounds(offset, count, entrySize, size uint64) bool {
	if count == 0 || entrySize == 0 {
		return true
	}
	total := count * entrySize
	if count != 0 && total/count != entrySize {
		return false
	}
	if offset > size {
		return false
	}
	return total <= size-offset
}

type elfByteBudget struct {
	remaining uint64
}

func (b *elfByteBudget) read(r io.ReaderAt, offset, size, fileSize uint64) ([]byte, error) {
	if size > b.remaining {
		return nil, fmt.Errorf("ELF data exceeds aggregate %d byte cap", b.remaining)
	}
	data, err := readBoundedAt(r, offset, size, int64(fileSize), b.remaining)
	if err != nil {
		return nil, err
	}
	b.remaining -= size
	return data, nil
}

func readELFFlags(r io.ReaderAt, f *elf.File, size int64) (uint32, error) {
	offset := int64(36)
	if f.Class == elf.ELFCLASS64 {
		offset = 48
		if size < 64 {
			return 0, errors.New("truncated ELF header")
		}
	} else if size < 52 {
		return 0, errors.New("truncated ELF header")
	}
	var buf [4]byte
	if _, err := r.ReadAt(buf[:], offset); err != nil {
		return 0, err
	}
	return f.ByteOrder.Uint32(buf[:]), nil
}

func loadedELFArch(r io.ReaderAt, f *elf.File, size int64) (string, error) {
	switch f.Machine {
	case elf.EM_X86_64:
		return "amd64", nil
	case elf.EM_AARCH64:
		return "arm64", nil
	case elf.EM_ARM:
		flags, err := readELFFlags(r, f, size)
		if err != nil {
			return "", err
		}
		if flags&0x400 != 0 {
			return "armhf", nil
		}
		if flags&0x200 != 0 {
			return "armel", nil
		}
		return "", nil
	case elf.EM_386:
		return "386", nil
	case elf.EM_RISCV:
		if f.Class == elf.ELFCLASS64 {
			return "riscv64", nil
		}
		return "riscv32", nil
	case elf.EM_PPC64:
		if f.Data == elf.ELFDATA2LSB {
			return "ppc64el", nil
		}
		return "ppc64", nil
	case elf.EM_S390:
		return "s390x", nil
	default:
		return "", nil
	}
}

func extractELFIdentity(r io.ReaderAt, size int64) (string, string, error) {
	buildID, soname, _, err := extractELFIdentityArch(r, size)
	return buildID, soname, err
}

func extractELFIdentityArch(r io.ReaderAt, size int64) (string, string, string, error) {
	if err := prevalidateELF(r, size); err != nil {
		return "", "", "", err
	}
	f, err := elf.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return "", "", "", err
	}
	defer f.Close()
	for _, sec := range f.Sections {
		if sec.Flags&elf.SHF_COMPRESSED != 0 {
			return "", "", "", fmt.Errorf("compressed ELF section %q rejected", sec.Name)
		}
		if sec.Type == elf.SHT_NOBITS {
			continue
		}
		if sec.Size > 0 && (sec.Offset > uint64(size) || sec.Size > uint64(size)-uint64(sec.Offset)) {
			return "", "", "", fmt.Errorf("ELF section %q out of bounds", sec.Name)
		}
	}
	for _, prog := range f.Progs {
		if prog.Filesz > 0 && (prog.Off > uint64(size) || prog.Filesz > uint64(size)-uint64(prog.Off)) {
			return "", "", "", errors.New("ELF program header out of bounds")
		}
	}

	buildID, err := extractELFBuildID(f, r, size)
	if err != nil {
		return "", "", "", err
	}
	soname, err := extractELFSoname(f, r, size)
	if err != nil {
		return "", "", "", err
	}
	arch, err := loadedELFArch(r, f, size)
	if err != nil {
		return "", "", "", err
	}
	return buildID, soname, arch, nil
}

func readBoundedAt(r io.ReaderAt, offset, size uint64, fileSize int64, maxBytes uint64) ([]byte, error) {
	if size > maxBytes {
		return nil, fmt.Errorf("ELF data exceeds %d byte cap", maxBytes)
	}
	if offset > uint64(fileSize) || size > uint64(fileSize)-offset {
		return nil, errors.New("ELF data out of bounds")
	}
	buf := make([]byte, size)
	if size == 0 {
		return buf, nil
	}
	if _, err := r.ReadAt(buf, int64(offset)); err != nil {
		return nil, err
	}
	return buf, nil
}

func extractELFBuildID(f *elf.File, r io.ReaderAt, size int64) (string, error) {
	budget := &elfByteBudget{remaining: loadedLibsMaxNoteBytes}
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_NOTE {
			continue
		}
		data, err := budget.read(r, sec.Offset, sec.Size, uint64(size))
		if err != nil {
			return "", err
		}
		buildID, ok, err := parseELFNoteBuildID(data, f.ByteOrder)
		if err != nil {
			return "", err
		}
		if ok {
			return buildID, nil
		}
	}
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_NOTE {
			continue
		}
		data, err := budget.read(r, prog.Off, prog.Filesz, uint64(size))
		if err != nil {
			return "", err
		}
		buildID, ok, err := parseELFNoteBuildID(data, f.ByteOrder)
		if err != nil {
			return "", err
		}
		if ok {
			return buildID, nil
		}
	}
	return "", nil
}

func parseELFNoteBuildID(data []byte, bo binary.ByteOrder) (string, bool, error) {
	off := 0
	for off+12 <= len(data) {
		namesz := uint64(bo.Uint32(data[off : off+4]))
		descsz := uint64(bo.Uint32(data[off+4 : off+8]))
		noteType := bo.Uint32(data[off+8 : off+12])
		off += 12
		nameEnd, ok := addBounded(off, namesz, len(data))
		if !ok {
			return "", false, errors.New("ELF note name out of bounds")
		}
		descStart := align4Up(nameEnd)
		if descStart > len(data) {
			return "", false, errors.New("ELF note alignment out of bounds")
		}
		descEnd, ok := addBounded(descStart, descsz, len(data))
		if !ok {
			return "", false, errors.New("ELF note descriptor out of bounds")
		}
		if noteType == 3 && bytes.Equal(data[off:nameEnd], []byte("GNU\x00")) {
			return hex.EncodeToString(data[descStart:descEnd]), true, nil
		}
		off = align4Up(descEnd)
	}
	return "", false, nil
}

func addBounded(base int, length uint64, limit int) (int, bool) {
	if length > uint64(limit) {
		return 0, false
	}
	end := uint64(base) + length
	if end < uint64(base) || end > uint64(limit) {
		return 0, false
	}
	return int(end), true
}

func align4Up(v int) int {
	return (v + 3) &^ 3
}

func extractELFSoname(f *elf.File, r io.ReaderAt, size int64) (string, error) {
	budget := &elfByteBudget{remaining: loadedLibsMaxDynStrBytes}
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_DYNAMIC {
			continue
		}
		data, err := budget.read(r, sec.Offset, sec.Size, uint64(size))
		if err != nil {
			return "", err
		}
		entrySize := int(sec.Entsize)
		if entrySize == 0 {
			if f.Class == elf.ELFCLASS64 {
				entrySize = 16
			} else {
				entrySize = 8
			}
		}
		if entrySize != 8 && entrySize != 16 {
			return "", errors.New("invalid ELF dynamic entry size")
		}
		var sonameOff, strtabAddr, strSize uint64
		var hasSoname, hasStrtab bool
		for off := 0; off+entrySize <= len(data); off += entrySize {
			var tag, val uint64
			if entrySize == 16 {
				tag = f.ByteOrder.Uint64(data[off : off+8])
				val = f.ByteOrder.Uint64(data[off+8 : off+16])
			} else {
				tag = uint64(f.ByteOrder.Uint32(data[off : off+4]))
				val = uint64(f.ByteOrder.Uint32(data[off+4 : off+8]))
			}
			switch tag {
			case uint64(elf.DT_SONAME):
				sonameOff, hasSoname = val, true
			case uint64(elf.DT_STRTAB):
				strtabAddr, hasStrtab = val, true
			case uint64(elf.DT_STRSZ):
				strSize = val
			case uint64(elf.DT_NULL):
				off = len(data)
			}
		}
		if !hasSoname {
			continue
		}
		if !hasStrtab {
			return "", errors.New("ELF DT_SONAME without DT_STRTAB")
		}
		if strSize > loadedLibsMaxDynStrBytes {
			return "", errors.New("ELF dynamic string table exceeds cap")
		}
		strtabOffset, strtabLen, err := resolveELFStrtab(f, r, size, strtabAddr, strSize)
		if err != nil {
			return "", err
		}
		if sonameOff >= strtabLen {
			return "", errors.New("ELF DT_SONAME offset out of bounds")
		}
		raw, err := budget.read(r, strtabOffset, strtabLen, uint64(size))
		if err != nil {
			return "", err
		}
		soname := readBoundedCString(raw[sonameOff:])
		return sanitizeLoadedText(soname, loadedLibsMaxTextRunes), nil
	}
	return "", nil
}

func resolveELFStrtab(f *elf.File, r io.ReaderAt, size int64, addr, declaredSize uint64) (uint64, uint64, error) {
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_STRTAB && sec.Addr == addr {
			if sec.Size > loadedLibsMaxDynStrBytes {
				return 0, 0, errors.New("ELF dynamic string table exceeds cap")
			}
			if declaredSize > 0 && declaredSize > sec.Size {
				return 0, 0, errors.New("ELF DT_STRSZ exceeds section size")
			}
			length := sec.Size
			if declaredSize > 0 && declaredSize < length {
				length = declaredSize
			}
			return sec.Offset, length, nil
		}
	}
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD {
			continue
		}
		if addr < prog.Vaddr || addr >= prog.Vaddr+prog.Memsz {
			continue
		}
		delta := addr - prog.Vaddr
		if delta >= prog.Filesz {
			return 0, 0, errors.New("ELF dynamic string table unmapped")
		}
		avail := prog.Filesz - delta
		if declaredSize > 0 && declaredSize > avail {
			return 0, 0, errors.New("ELF DT_STRSZ exceeds segment size")
		}
		if avail > loadedLibsMaxDynStrBytes {
			avail = loadedLibsMaxDynStrBytes
		}
		length := avail
		if declaredSize > 0 && declaredSize < length {
			length = declaredSize
		}
		offset := prog.Off + delta
		if offset > uint64(size) || length > uint64(size)-offset {
			return 0, 0, errors.New("ELF dynamic string table out of bounds")
		}
		return offset, length, nil
	}
	return 0, 0, errors.New("ELF dynamic string table not found")
}

func readBoundedCString(data []byte) string {
	if idx := bytes.IndexByte(data, 0); idx >= 0 {
		data = data[:idx]
	}
	return string(data)
}
