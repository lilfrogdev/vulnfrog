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

func collectProcessLibrariesFromProc(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo, opts loadedLibsCollectOptions, wantStale bool) ProcessLibrariesResult {
	var result ProcessLibrariesResult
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
		result.LoadedErr = err
		if wantStale {
			result.StaleErr = err
		}
		return result
	}
	procRoot = procRootAbs

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		unavailable := statusError(models.CollectorStatusUnavailable, err)
		result.LoadedErr = unavailable
		if wantStale {
			result.StaleErr = unavailable
		}
		return result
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
	cache := map[loadedLibObjectKey]loadedLibIdentity{}
	inspectedObjects := 0
	var out []models.LoadedLibrary
	var partialReasons []string
	var stalePartialReasons []string
	ownershipIncomplete := !dpkgLoaded || dpkgTruncated
	ownershipMismatchReported := false
	if pidCapped {
		partialReasons = append(partialReasons, "process scan capped")
		if wantStale {
			stalePartialReasons = append(stalePartialReasons, "process scan capped")
		}
	}
	if dpkgTruncated {
		partialReasons = append(partialReasons, "dpkg ownership scan truncated")
	}
	if !dpkgLoaded {
		partialReasons = append(partialReasons, "dpkg ownership unavailable")
	}

	attemptedMaps := 0
	readableMaps := 0
	permErrors := 0
	scanErrors := 0
	loadedCapped := false
	loadedCount := 0
	loadedSerializedBytes := 2
	rawStaleLimit := staleLibsMaxProcesses * 2
	var rawStale []models.StaleLibraryProcess
	rawStaleCapped := false
	staleMapsTruncated := false
	stalePerProcCapped := false

	for _, pid := range scanPIDs {
		if err := ctx.Err(); err != nil {
			result.LoadedErr = err
			if wantStale {
				result.StaleErr = err
			}
			return result
		}
		dir := strconv.Itoa(pid)
		comm := knownComm[pid]
		if comm == "" {
			data, readErr := os.ReadFile(filepath.Join(procRoot, dir, "comm"))
			if readErr != nil {
				if !errors.Is(readErr, fs.ErrNotExist) {
					scanErrors++
				}
				continue
			}
			comm = strings.TrimSpace(string(data))
		}
		if isStaleLibsAgent(comm) {
			continue
		}

		startBefore, statErr := readProcStartTime(procRoot, pid)
		if statErr != nil {
			if !errors.Is(statErr, fs.ErrNotExist) {
				scanErrors++
			}
			continue
		}

		mapsFile, openErr := os.Open(filepath.Join(procRoot, dir, "maps"))
		if openErr != nil {
			if errors.Is(openErr, fs.ErrPermission) {
				permErrors++
			}
			if !errors.Is(openErr, fs.ErrNotExist) {
				attemptedMaps++
				if !errors.Is(openErr, fs.ErrPermission) {
					scanErrors++
				}
			}
			continue
		}
		attemptedMaps++
		mappings, hasMappings, mapsTruncated, scanErr := parseLoadedLibMappings(mapsFile)
		_ = mapsFile.Close()
		if scanErr != nil {
			scanErrors++
		} else if hasMappings {
			readableMaps++
		}
		if mapsTruncated {
			partialReasons = append(partialReasons, "/proc maps truncated")
			if wantStale {
				staleMapsTruncated = true
			}
		}

		baseLoadedCount, baseLoadedBytes := loadedCount, loadedSerializedBytes
		namespaceID := readProcMntNamespace(procRoot, pid)
		sameNamespace := hostNamespaceID != "" && namespaceID != "" && namespaceID == hostNamespaceID
		sameRoot := false
		if selfRootOK {
			pidDev, pidIno, ok := procRootIdentity(procRoot, pid)
			sameRoot = ok && pidDev == selfRootDev && pidIno == selfRootIno
		}
		hostAttributable := sameNamespace && sameRoot
		if len(mappings) > 0 && !hostAttributable {
			ownershipIncomplete = true
			if !ownershipMismatchReported {
				ownershipMismatchReported = true
				partialReasons = append(partialReasons, "loaded library ownership namespace/root mismatch")
			}
		}
		pidEntries := map[loadedLibObjectKey]models.LoadedLibrary{}
		pidSizes := map[loadedLibObjectKey]int{}
		if !loadedCapped {
			acceptEntry := func(key loadedLibObjectKey, entry models.LoadedLibrary) bool {
				raw, marshalErr := json.Marshal(entry)
				if marshalErr != nil {
					partialReasons = append(partialReasons, "loaded library evidence truncated")
					loadedCapped = true
					return false
				}
				size := len(raw)
				if existing, exists := pidEntries[key]; exists {
					if existing.Deleted && entry.Deleted {
						return true
					}
					oldSize := pidSizes[key]
					delta := size - oldSize
					if delta > 0 && loadedSerializedBytes+delta > opts.maxSerializedBytes {
						partialReasons = append(partialReasons, "loaded library evidence truncated")
						loadedCapped = true
						return false
					}
					loadedSerializedBytes += delta
					pidEntries[key] = entry
					pidSizes[key] = size
					return true
				}
				added := size
				if loadedCount > 0 {
					added++
				}
				if loadedCount+1 > opts.maxEntries || loadedSerializedBytes+added > opts.maxSerializedBytes {
					partialReasons = append(partialReasons, "loaded library evidence truncated")
					loadedCapped = true
					return false
				}
				loadedCount++
				loadedSerializedBytes += added
				pidEntries[key] = entry
				pidSizes[key] = size
				return true
			}
			for _, mapping := range mappings {
				if err := ctx.Err(); err != nil {
					result.LoadedErr = err
					if wantStale {
						result.StaleErr = err
					}
					return result
				}
				key := loadedLibObjectKey{device: mapping.device, inode: mapping.inode}
				if existing, ok := pidEntries[key]; ok && !existing.Deleted && mapping.deleted {
					continue
				}
				if mapping.deleted {
					ownershipIncomplete = true
					if !acceptEntry(key, models.LoadedLibrary{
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

				identity, cached := cache[key]
				if !cached {
					if inspectedObjects >= opts.maxObjects {
						partialReasons = append(partialReasons, "ELF object inspection capped")
						continue
					}
					inspectedObjects++
					if opts.onInspectELFObject != nil {
						opts.onInspectELFObject(mapping.device, mapping.inode)
					}
					identity = inspectLoadedLibrary(procRoot, pid, mapping, opts)
					cache[key] = identity
				} else if identity.err == nil {
					if err := verifyLoadedLibraryFile(procRoot, pid, mapping, opts); err != nil {
						partialReasons = append(partialReasons, "loaded library identity check failed")
						continue
					}
				}
				if identity.err != nil {
					partialReasons = append(partialReasons, "loaded library identity check failed")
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
					if hostAttributable && identity.arch != "" {
						cleanPath := path.Clean(mapping.path)
						if owner := dpkgOwners[cleanPath]; owner != "" {
							if pkg, ok := pkgIndex.lookup(owner, identity.arch); ok {
								entry.Provenance = "elf_build_id+dpkg_owner"
								entry.PackageName = sanitizeLoadedText(pkg.Name, loadedLibsMaxTextRunes)
								entry.Version = sanitizeLoadedText(pkg.Version, loadedLibsMaxTextRunes)
								entry.Architecture = sanitizeLoadedText(pkg.Arch, loadedLibsMaxTextRunes)
							}
						}
					}
				}
				if entry.Provenance != "elf_build_id+dpkg_owner" {
					ownershipIncomplete = true
				}
				if !acceptEntry(key, entry) {
					break
				}
			}
		}

		if opts.onAfterMaps != nil {
			opts.onAfterMaps(pid)
		}
		startAfter, statErr := readProcStartTime(procRoot, pid)
		if statErr != nil || startAfter != startBefore {
			partialReasons = append(partialReasons, "process start changed during scan")
			loadedCount, loadedSerializedBytes = baseLoadedCount, baseLoadedBytes
			continue
		}
		for _, entry := range pidEntries {
			out = append(out, entry)
		}

		if wantStale && len(mappings) > 0 {
			libs := deletedLibPathsFromMappings(mappings)
			if len(libs) > staleLibsMaxLibsPerProc {
				libs = libs[:staleLibsMaxLibsPerProc]
				stalePerProcCapped = true
			}
			if len(libs) > 0 {
				if len(rawStale) >= rawStaleLimit {
					rawStaleCapped = true
				} else {
					rawStale = append(rawStale, models.StaleLibraryProcess{
						PID:         pid,
						Comm:        comm,
						DeletedLibs: libs,
					})
				}
			}
		}
	}

	cappedFinal := false
	out, cappedFinal = finalizeLoadedLibraries(out, opts.maxEntries, opts.maxSerializedBytes)
	if cappedFinal {
		partialReasons = append(partialReasons, "loaded library evidence truncated")
	}
	if wantStale {
		correlated, resultCapped := correlateStaleLibraries(rawStale, procs, services, ports)
		result.Stale = correlated
		if permErrors > 0 && permErrors >= readableMaps {
			stalePartialReasons = append(stalePartialReasons, fmt.Sprintf("/proc maps permission denied for %d process(es)", permErrors))
		}
		if scanErrors > 0 {
			stalePartialReasons = append(stalePartialReasons, fmt.Sprintf("/proc maps scan failed for %d process(es)", scanErrors))
		}
		if staleMapsTruncated || rawStaleCapped || stalePerProcCapped || resultCapped {
			stalePartialReasons = append(stalePartialReasons, "/proc maps scan truncated by safety cap")
		}
		switch {
		case readableMaps == 0:
			switch {
			case permErrors > 0:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
			case scanErrors > 0:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
			default:
				result.StaleErr = statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
			}
		case len(stalePartialReasons) > 0:
			result.StaleErr = statusError(models.CollectorStatusPartial, errors.New(strings.Join(uniqueStrings(stalePartialReasons), "; ")))
		}
	}

	if readableMaps == 0 {
		var unavailable error
		switch {
		case permErrors > 0:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
		case scanErrors > 0:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
		default:
			unavailable = statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
		}
		result.Loaded = nil
		result.LoadedErr = unavailable
		return result
	}
	if permErrors > 0 {
		partialReasons = append(partialReasons, fmt.Sprintf("/proc maps permission denied for %d process(es)", permErrors))
	}
	if scanErrors > 0 {
		partialReasons = append(partialReasons, fmt.Sprintf("/proc maps scan failed for %d process(es)", scanErrors))
	}
	if ownershipIncomplete {
		partialReasons = append(partialReasons, "loaded library package ownership incomplete")
	}
	result.Loaded = out
	if len(partialReasons) > 0 {
		reason := partialReasons[0]
		if len(partialReasons) > 1 {
			reason = strings.Join(uniqueStrings(partialReasons), "; ")
		}
		result.LoadedErr = loadedLibsTruncatedError{err: statusError(models.CollectorStatusPartial, errors.New(reason))}
	}
	return result
}

func deletedLibPathsFromMappings(mappings []loadedLibMapping) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, mapping := range mappings {
		if !mapping.deleted {
			continue
		}
		p := path.Clean(mapping.path)
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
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

func parseLoadedLibMappings(r io.Reader) ([]loadedLibMapping, bool, bool, error) {
	scanner := bufio.NewScanner(io.LimitReader(r, staleLibsMaxMapsBytes))
	scanner.Buffer(make([]byte, 4096), staleLibsMaxLineBytes)
	var mappings []loadedLibMapping
	hasMappings := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) != "" {
			hasMappings = true
		}
		mapping, ok := parseLoadedLibMappingLine(line)
		if !ok {
			continue
		}
		mappings = append(mappings, mapping)
	}
	var extra [1]byte
	truncated := false
	if n, _ := r.Read(extra[:]); n > 0 {
		truncated = true
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			truncated = true
		}
		return mappings, hasMappings, truncated, err
	}
	return mappings, hasMappings, truncated, nil
}

func parseLoadedLibMappingLine(line string) (loadedLibMapping, bool) {
	fields, pathname := splitLoadedLibMapLine(strings.TrimSpace(line))
	if len(fields) < 5 {
		return loadedLibMapping{}, false
	}
	if !strings.Contains(fields[3], ":") {
		return loadedLibMapping{}, false
	}
	inode, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || inode == 0 {
		return loadedLibMapping{}, false
	}
	if pathname == "" {
		return loadedLibMapping{}, false
	}
	deleted := false
	if strings.HasSuffix(pathname, " (deleted)") {
		deleted = true
		pathname = strings.TrimSpace(strings.TrimSuffix(pathname, " (deleted)"))
	}
	if idx := strings.IndexByte(pathname, ';'); idx >= 0 {
		pathname = strings.TrimSpace(pathname[:idx])
	}
	if !strings.HasPrefix(pathname, "/") {
		return loadedLibMapping{}, false
	}
	pathname = path.Clean(pathname)
	for _, prefix := range staleLibsIgnoredPrefixes {
		if strings.HasPrefix(pathname, prefix) {
			return loadedLibMapping{}, false
		}
	}
	base := path.Base(pathname)
	if !strings.HasSuffix(base, ".so") && !strings.Contains(base, ".so.") {
		return loadedLibMapping{}, false
	}
	return loadedLibMapping{
		device:  fields[3],
		inode:   inode,
		path:    pathname,
		deleted: deleted,
	}, true
}

func splitLoadedLibMapLine(line string) ([]string, string) {
	var fields []string
	i := 0
	for len(fields) < 5 && i < len(line) {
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
		fields = append(fields, line[start:i])
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return fields, strings.TrimSpace(line[i:])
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
	byNameArch map[string]models.PackageInfo
	byName     map[string][]models.PackageInfo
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
		byNameArch: make(map[string]models.PackageInfo, len(packages)),
		byName:     make(map[string][]models.PackageInfo, len(packages)),
	}
	for _, pkg := range packages {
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
		if strings.TrimSpace(pkg.Arch) == "" {
			pkg.Arch = arch
		}
		key := loadedPackageKey(name, arch)
		if _, exists := idx.byNameArch[key]; !exists {
			idx.byNameArch[key] = pkg
		}
		idx.byName[name] = append(idx.byName[name], pkg)
	}
	return idx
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
		pkg, ok := idx.byNameArch[loadedPackageKey(ownerName, oa)]
		if !ok || canonicalLoadedArch(pkg.Arch) != target {
			return models.PackageInfo{}, false
		}
		return pkg, true
	}
	if pkg, ok := idx.byNameArch[loadedPackageKey(ownerName, target)]; ok {
		if canonicalLoadedArch(pkg.Arch) == target {
			return pkg, true
		}
	}
	candidates := idx.byName[ownerName]
	if len(candidates) == 1 {
		candArch := canonicalLoadedArch(candidates[0].Arch)
		if candArch != "" && candArch == target {
			return candidates[0], true
		}
	}
	return models.PackageInfo{}, false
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

func loadDpkgOwners(dir string) map[string]string {
	owners, _, _ := loadDpkgOwnersBounded(dir)
	return owners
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
		scanner.Buffer(make([]byte, 4096), 256<<10)
		for scanner.Scan() {
			p := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(p, "/") {
				continue
			}
			p = path.Clean(p)
			if _, exists := owners[p]; !exists {
				owners[p] = pkg
			}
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

func validateELFPrelude(r io.ReaderAt, size int64) error {
	return prevalidateELF(r, size)
}

func prevalidateELF(r io.ReaderAt, size int64) error {
	if size < 16 {
		return errors.New("ELF file too small")
	}
	if size > loadedLibsMaxFileSize {
		return errors.New("ELF file exceeds size cap")
	}
	ident := make([]byte, 16)
	if _, err := r.ReadAt(ident, 0); err != nil {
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
	hdr := make([]byte, hdrSize)
	if _, err := r.ReadAt(hdr, 0); err != nil {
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
	for i := 0; i < int(shnum); i++ {
		off := shoff + uint64(i)*uint64(shentsize)
		raw := make([]byte, shentsize)
		if _, err := r.ReadAt(raw, int64(off)); err != nil {
			return err
		}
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
	for i := 0; i < int(phnum); i++ {
		off := phoff + uint64(i)*uint64(phentsize)
		raw := make([]byte, phentsize)
		if _, err := r.ReadAt(raw, int64(off)); err != nil {
			return err
		}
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
