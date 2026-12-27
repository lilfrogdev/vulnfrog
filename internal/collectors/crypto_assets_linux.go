//go:build linux

package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func init() {
	scanHostCryptoLibraries = scanCryptoLibrariesLinux
}

type cryptoLibMapping struct {
	library string
	path    string
	device  string
	inode   uint64
	deleted bool
}

type cryptoLibIdentity struct {
	library     string
	path        string
	device      string
	inode       uint64
	namespaceID string
	deleted     bool
}

type cryptoLibAggregate struct {
	entry models.LoadedCryptoLibrary
	pids  map[int]struct{}
	comms map[string]struct{}
}

func scanCryptoLibrariesLinux(ctx context.Context, opts cryptoAssetsCollectOptions) ([]models.LoadedCryptoLibrary, bool, error) {
	entries, err := os.ReadDir(opts.procRoot)
	if err != nil {
		return nil, false, statusError(models.CollectorStatusUnavailable, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	knownComm := make(map[int]string, len(opts.procs))
	for _, proc := range opts.procs {
		if proc.PID > 0 {
			knownComm[proc.PID] = proc.Comm
		}
	}
	hostNamespaceID := readProcMntNamespace(opts.procRoot, opts.selfPID)
	selfRootDev, selfRootIno, selfRootOK := procRootIdentity(opts.procRoot, opts.selfPID)
	scanPIDs, pidCapped := staleLibsScanPIDs(names, opts.selfPID, opts.procs, nil)
	if len(scanPIDs) > cryptoAssetsMaxProcPIDs {
		scanPIDs = scanPIDs[:cryptoAssetsMaxProcPIDs]
		pidCapped = true
	}
	var owners map[string]string
	dpkgTruncated := false
	if opts.dpkgInfoDir != "" {
		owners, dpkgTruncated, _ = loadDpkgOwnersSafe(opts.dpkgInfoDir)
	}

	aggregates := map[cryptoLibIdentity]*cryptoLibAggregate{}
	totalMapsBytes := 0
	procMapsTruncated := false
	permErrors := 0
	scanErrors := 0
	startChanged := 0
	readableMaps := 0

	for _, pid := range scanPIDs {
		if err := ctx.Err(); err != nil {
			return nil, false, statusError(models.CollectorStatusUnavailable, err)
		}
		startBefore, statErr := readProcStartTime(opts.procRoot, pid)
		if statErr != nil {
			if !errors.Is(statErr, fs.ErrNotExist) {
				scanErrors++
			}
			continue
		}
		if startBefore == 0 {
			startChanged++
			continue
		}
		comm := knownComm[pid]
		if comm == "" {
			data, readErr := os.ReadFile(filepath.Join(opts.procRoot, strconv.Itoa(pid), "comm"))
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
		mapsFile, openErr := os.Open(filepath.Join(opts.procRoot, strconv.Itoa(pid), "maps"))
		if openErr != nil {
			if errors.Is(openErr, fs.ErrPermission) {
				permErrors++
			} else if !errors.Is(openErr, fs.ErrNotExist) {
				scanErrors++
			}
			continue
		}
		remainingTotal := cryptoAssetsMaxTotalMapsBytes - totalMapsBytes
		if remainingTotal <= 0 {
			_ = mapsFile.Close()
			procMapsTruncated = true
			break
		}
		allowed := cryptoAssetsMaxMapsBytes
		if remainingTotal < allowed {
			allowed = remainingTotal
		}
		mappings, mapsTruncated, scanErr := scanCryptoMapsBounded(mapsFile, allowed, &totalMapsBytes)
		_ = mapsFile.Close()
		if mapsTruncated {
			procMapsTruncated = true
		}
		if scanErr != nil {
			scanErrors++
		} else {
			readableMaps++
		}
		if opts.onAfterMaps != nil {
			opts.onAfterMaps(pid)
		}
		namespaceID := readProcMntNamespace(opts.procRoot, pid)
		dedupNS := namespaceID
		if dedupNS == "" {
			dedupNS = fmt.Sprintf("unverified-pid:%d", pid)
		}
		sameNamespace := hostNamespaceID != "" && namespaceID != "" && namespaceID == hostNamespaceID
		sameRoot := false
		if selfRootOK {
			pidDev, pidIno, ok := procRootIdentity(opts.procRoot, pid)
			sameRoot = ok && pidDev == selfRootDev && pidIno == selfRootIno
		}
		startAfter, afterErr := readProcStartTime(opts.procRoot, pid)
		if afterErr != nil || startAfter == 0 || startAfter != startBefore {
			startChanged++
			continue
		}
		hostAttributable := sameNamespace && sameRoot
		pidSeen := make(map[cryptoLibIdentity]cryptoLibMapping, len(mappings))
		for _, mapping := range mappings {
			key := cryptoLibIdentity{
				library:     mapping.library,
				path:        mapping.path,
				device:      mapping.device,
				inode:       mapping.inode,
				namespaceID: dedupNS,
				deleted:     mapping.deleted,
			}
			if _, exists := pidSeen[key]; exists {
				continue
			}
			pidSeen[key] = mapping
		}
		for key, mapping := range pidSeen {
			agg := aggregates[key]
			if agg == nil {
				agg = &cryptoLibAggregate{
					pids:  map[int]struct{}{},
					comms: map[string]struct{}{},
				}
				agg.entry = buildCryptoLibraryEntry(mapping, namespaceID, hostAttributable, owners, opts.packages, opts.hostArch)
				aggregates[key] = agg
			}
			agg.pids[pid] = struct{}{}
			if cleanComm := sanitizeCryptoAssetText(comm, cryptoAssetsMaxCommRunes); cleanComm != "" {
				agg.comms[cleanComm] = struct{}{}
			}
		}
	}

	if readableMaps == 0 && len(scanPIDs) > 0 {
		switch {
		case permErrors > 0:
			return nil, false, statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
		case scanErrors > 0:
			return nil, false, statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
		default:
			return nil, false, statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
		}
	}

	out := make([]models.LoadedCryptoLibrary, 0, len(aggregates))
	for _, agg := range aggregates {
		entry := agg.entry
		if entry.Path == "" || entry.Library == "" {
			continue
		}
		pids := make([]int, 0, len(agg.pids))
		for pid := range agg.pids {
			pids = append(pids, pid)
		}
		sort.Ints(pids)
		entry.ProcessCount = len(pids)
		if len(pids) > models.MaxCryptoSamplePIDs {
			pids = pids[:models.MaxCryptoSamplePIDs]
		}
		entry.SamplePIDs = pids
		comms := make([]string, 0, len(agg.comms))
		for comm := range agg.comms {
			comms = append(comms, comm)
		}
		sort.Strings(comms)
		if len(comms) > models.MaxCryptoSamplePIDs {
			comms = comms[:models.MaxCryptoSamplePIDs]
		}
		entry.SampleComms = comms
		out = append(out, entry)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Library != b.Library {
			return a.Library < b.Library
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Inode != b.Inode {
			return a.Inode < b.Inode
		}
		if a.NamespaceID != b.NamespaceID {
			return a.NamespaceID < b.NamespaceID
		}
		if a.Deleted != b.Deleted {
			return !a.Deleted
		}
		if a.Provenance != b.Provenance {
			return a.Provenance < b.Provenance
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.ProcessCount != b.ProcessCount {
			return a.ProcessCount < b.ProcessCount
		}
		for i := 0; i < len(a.SamplePIDs) && i < len(b.SamplePIDs); i++ {
			if a.SamplePIDs[i] != b.SamplePIDs[i] {
				return a.SamplePIDs[i] < b.SamplePIDs[i]
			}
		}
		return len(a.SamplePIDs) < len(b.SamplePIDs)
	})

	var partialReasons []string
	var truncReasons []string
	if pidCapped {
		truncReasons = append(truncReasons, "process scan capped")
	}
	if permErrors > 0 {
		partialReasons = append(partialReasons, fmt.Sprintf("/proc maps permission denied for %d process(es)", permErrors))
	}
	if scanErrors > 0 {
		partialReasons = append(partialReasons, fmt.Sprintf("/proc maps scan failed for %d process(es)", scanErrors))
	}
	if startChanged > 0 {
		truncReasons = append(truncReasons, "process start changed during scan")
	}
	if procMapsTruncated {
		truncReasons = append(truncReasons, "/proc maps scan truncated by safety cap")
	}
	if dpkgTruncated {
		truncReasons = append(truncReasons, "dpkg ownership scan truncated")
	}
	if len(truncReasons) > 0 {
		reasons := append(truncReasons, partialReasons...)
		return out, true, truncatedStatusError(models.CollectorStatusPartial, errors.New(strings.Join(reasons, "; ")))
	}
	if len(partialReasons) > 0 {
		return out, false, statusError(models.CollectorStatusPartial, errors.New(strings.Join(partialReasons, "; ")))
	}
	return out, false, nil
}

func buildCryptoLibraryEntry(mapping cryptoLibMapping, namespaceID string, hostAttributable bool, owners map[string]string, packages []models.PackageInfo, hostArch string) models.LoadedCryptoLibrary {
	entry := models.LoadedCryptoLibrary{
		Library:     sanitizeCryptoAssetText(mapping.library, 64),
		Path:        sanitizeCryptoAssetText(mapping.path, cryptoAssetsMaxPathRunes),
		Device:      sanitizeCryptoAssetText(mapping.device, cryptoAssetsMaxDeviceRunes),
		Inode:       mapping.inode,
		NamespaceID: sanitizeCryptoAssetText(namespaceID, cryptoAssetsMaxNamespaceRunes),
		Deleted:     mapping.deleted,
	}
	if mapping.deleted {
		entry.Version = ""
		entry.Provenance = "unknown"
		return entry
	}
	if hostAttributable {
		if owner := owners[mapping.path]; owner != "" {
			if pkg, ok := lookupCryptoPackage(packages, owner, hostArch); ok {
				entry.Version = sanitizeCryptoAssetText(pkg.Version, cryptoAssetsMaxVersionRunes)
				entry.Provenance = "dpkg_owner"
				return entry
			}
		}
	}
	base := mapping.path
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	if _, version := cryptoLibraryFamilyAndVersion(base); version != "" {
		entry.Version = sanitizeCryptoAssetText(version, cryptoAssetsMaxVersionRunes)
		entry.Provenance = "filename_version"
		return entry
	}
	entry.Version = ""
	entry.Provenance = "unknown"
	return entry
}

func lookupCryptoPackage(packages []models.PackageInfo, owner, hostArch string) (models.PackageInfo, bool) {
	owner = strings.TrimSpace(owner)
	ownerName, ownerArch, _ := strings.Cut(owner, ":")
	ownerName = strings.TrimSpace(ownerName)
	ownerArch = strings.TrimSpace(ownerArch)
	if ownerName == "" {
		return models.PackageInfo{}, false
	}
	targetArch := canonicalLoadedArch(ownerArch)
	host := canonicalLoadedArch(hostArch)
	for _, pkg := range packages {
		name := strings.TrimSpace(pkg.Name)
		pkgArch := strings.TrimSpace(pkg.Arch)
		if base, arch, ok := strings.Cut(name, ":"); ok && base != "" {
			if pkgArch == "" {
				pkgArch = arch
			}
			name = base
		}
		if name != ownerName {
			continue
		}
		candidateArch := canonicalLoadedArch(pkgArch)
		if ownerArch != "" {
			if pkgArch != "" {
				if !strings.EqualFold(pkgArch, ownerArch) {
					continue
				}
			} else if host == "" || targetArch == "" || host != targetArch {
				continue
			}
		}
		if host != "" && candidateArch != "" && candidateArch != host {
			continue
		}
		return pkg, true
	}
	return models.PackageInfo{}, false
}

func scanCryptoMapsBounded(r io.Reader, maxBytes int, totalRead *int) ([]cryptoLibMapping, bool, error) {
	if maxBytes <= 0 {
		return nil, true, nil
	}
	data, readErr := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	truncated := false
	consumed := len(data)
	if consumed > maxBytes {
		truncated = true
		data = data[:maxBytes]
		consumed = maxBytes
	}
	*totalRead += consumed
	pathBuf := make([]byte, 0, 256)
	var mappings []cryptoLibMapping
	lines := 0
	pos := 0
	for pos < len(data) {
		rel := bytes.IndexByte(data[pos:], '\n')
		complete := rel >= 0
		var line []byte
		if complete {
			line = data[pos : pos+rel]
			pos += rel + 1
		} else {
			line = data[pos:]
			pos = len(data)
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if !complete && (truncated || readErr != nil) {
			break
		}
		if len(line) > staleLibsMaxLineBytes {
			truncated = true
			break
		}
		lines++
		if lines > cryptoAssetsMaxMapsLines {
			truncated = true
			break
		}
		if mapping, ok := parseCryptoLibMapLine(line, &pathBuf); ok {
			mappings = append(mappings, mapping)
		}
	}
	if readErr != nil {
		return mappings, truncated, readErr
	}
	return mappings, truncated, nil
}

func splitCryptoLibMapLineBytes(line []byte) ([5][]byte, int, []byte) {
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
	return fields, count, line[i:]
}

func parseCryptoLibMapLine(line []byte, pathBuf *[]byte) (cryptoLibMapping, bool) {
	trimmed := bytes.TrimRight(line, "\r\n")
	fields, count, pathname := splitCryptoLibMapLineBytes(trimmed)
	if count < 5 || len(pathname) == 0 || pathname[0] != '/' {
		return cryptoLibMapping{}, false
	}
	device := string(fields[3])
	if !strings.Contains(device, ":") {
		return cryptoLibMapping{}, false
	}
	inode, ok := parseLoadedLibInode(fields[4])
	if !ok || inode == 0 {
		return cryptoLibMapping{}, false
	}
	deleted := false
	if bytes.HasSuffix(pathname, loadedLibDeletedSuffix) {
		deleted = true
		pathname = pathname[:len(pathname)-len(loadedLibDeletedSuffix)]
	}
	if len(pathname) == 0 || pathname[0] != '/' {
		return cryptoLibMapping{}, false
	}
	cleaned := cleanLoadedLibPath(*pathBuf, pathname)
	*pathBuf = cleaned[:0]
	cleanedPath := string(cleaned)
	base := cleanedPath
	if idx := strings.LastIndexByte(cleanedPath, '/'); idx >= 0 {
		base = cleanedPath[idx+1:]
	}
	family, _ := cryptoLibraryFamilyAndVersion(base)
	if family == "" {
		return cryptoLibMapping{}, false
	}
	return cryptoLibMapping{
		library: family,
		path:    cleanedPath,
		device:  device,
		inode:   inode,
		deleted: deleted,
	}, true
}
