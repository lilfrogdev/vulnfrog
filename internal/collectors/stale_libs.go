package collectors

import (
	"bufio"
	"bytes"
	"context"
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
	staleLibsMaxMapsBytes   = 1 << 20
	staleLibsMaxProcesses   = 64
	staleLibsMaxLibsPerProc = 16
	staleLibsMaxLineBytes   = 64 << 10
	staleLibsMaxScannedPIDs = 512
	staleLibsAgentName      = "vulnfrog-agent"
)

var staleLibsIgnoredPrefixes = []string{
	"/memfd:",
	"/dev/shm/",
	"/tmp/",
	"/var/tmp/",
	"/dev/zero",
	"anon_inode:",
}

// ParseDeletedSharedLibs extracts paths of deleted shared objects from /proc/<pid>/maps.
func ParseDeletedSharedLibs(r io.Reader) []string {
	libs, _, _, _ := parseDeletedSharedLibs(r, make([]byte, 4096))
	return libs
}
func parseDeletedSharedLibs(r io.Reader, buf []byte) ([]string, bool, bool, error) {
	if r == nil {
		return nil, false, false, nil
	}

	scanner := bufio.NewScanner(io.LimitReader(r, staleLibsMaxMapsBytes))
	scanner.Buffer(buf, staleLibsMaxLineBytes)

	seen := map[string]struct{}{}
	var libs []string
	hasMappings := false
	deletedSuffix := []byte("(deleted)")
	for scanner.Scan() {
		trimmed := bytes.TrimSpace(scanner.Bytes())
		if len(trimmed) > 0 {
			hasMappings = true
		}
		if !bytes.HasSuffix(trimmed, deletedSuffix) {
			continue
		}
		lib := parseDeletedSharedLibPath(scanner.Text())
		if lib == "" {
			continue
		}
		if _, ok := seen[lib]; ok {
			continue
		}
		seen[lib] = struct{}{}
		libs = append(libs, lib)
	}
	var extra [1]byte
	truncated := false
	if n, _ := r.Read(extra[:]); n > 0 {
		truncated = true
	}
	if err := scanner.Err(); err != nil {
		return libs, hasMappings, truncated, err
	}
	if len(libs) == 0 {
		return nil, hasMappings, truncated, nil
	}

	sort.Strings(libs)
	if len(libs) > staleLibsMaxLibsPerProc {
		libs = libs[:staleLibsMaxLibsPerProc]
		truncated = true
	}
	return libs, hasMappings, truncated, nil
}

func parseDeletedSharedLibPath(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 6 {
		return ""
	}

	pathname := strings.TrimSpace(strings.Join(fields[5:], " "))
	if !strings.HasSuffix(pathname, " (deleted)") {
		return ""
	}
	pathname = strings.TrimSpace(strings.TrimSuffix(pathname, " (deleted)"))
	if idx := strings.IndexByte(pathname, ';'); idx >= 0 {
		pathname = strings.TrimSpace(pathname[:idx])
	}
	if !strings.HasPrefix(pathname, "/") {
		return ""
	}
	for _, prefix := range staleLibsIgnoredPrefixes {
		if strings.HasPrefix(pathname, prefix) {
			return ""
		}
	}

	base := path.Base(pathname)
	if !strings.HasSuffix(base, ".so") && !strings.Contains(base, ".so.") {
		return ""
	}
	return pathname
}

func collectStaleLibrariesFromProc(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ([]models.StaleLibraryProcess, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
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

	rawLimit := staleLibsMaxProcesses * 2
	raw := make([]models.StaleLibraryProcess, 0, rawLimit)
	permErrors := 0
	scanErrors := 0
	attemptedMaps := 0
	readableMaps := 0
	rawCapped := false
	mapsTruncated := false
	buf := make([]byte, staleLibsMaxLineBytes)
	scanPIDs, pidCapped := staleLibsScanPIDs(names, selfPID, procs, ports)
	for _, pid := range scanPIDs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(raw) >= rawLimit {
			rawCapped = true
			break
		}

		dir := strconv.Itoa(pid)
		comm := knownComm[pid]
		if comm == "" {
			data, err := os.ReadFile(filepath.Join(procRoot, dir, "comm"))
			if err != nil {
				continue
			}
			comm = strings.TrimSpace(string(data))
		}
		if isStaleLibsAgent(comm) {
			continue
		}

		maps, err := os.Open(filepath.Join(procRoot, dir, "maps"))
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				permErrors++
			}
			if !errors.Is(err, fs.ErrNotExist) {
				attemptedMaps++
			}
			continue
		}
		attemptedMaps++
		libs, hasMappings, truncated, scanErr := parseDeletedSharedLibs(maps, buf)
		maps.Close()
		if truncated {
			mapsTruncated = true
		}
		if scanErr != nil {
			scanErrors++
		} else if hasMappings {
			readableMaps++
		}
		if len(libs) == 0 {
			continue
		}

		raw = append(raw, models.StaleLibraryProcess{
			PID:         pid,
			Comm:        comm,
			DeletedLibs: libs,
		})
	}

	correlated, resultCapped := correlateStaleLibraries(raw, procs, services, ports)
	if readableMaps == 0 {
		switch {
		case permErrors > 0:
			return nil, statusError(models.CollectorStatusUnavailable, errors.New("/proc maps unreadable: permission denied"))
		case scanErrors > 0:
			return nil, statusError(models.CollectorStatusUnavailable, errors.New("/proc maps scan failed"))
		default:
			return nil, statusError(models.CollectorStatusUnavailable, errors.New("no readable /proc maps"))
		}
	}
	if permErrors > 0 && permErrors >= readableMaps {
		return correlated, statusError(models.CollectorStatusPartial, fmt.Errorf("/proc maps permission denied for %d process(es)", permErrors))
	}
	if scanErrors > 0 {
		return correlated, statusError(models.CollectorStatusPartial, fmt.Errorf("/proc maps scan failed for %d process(es)", scanErrors))
	}
	if pidCapped || mapsTruncated || rawCapped || resultCapped {
		return correlated, statusError(models.CollectorStatusPartial, errors.New("/proc maps scan truncated by safety cap"))
	}
	return correlated, nil
}

// staleLibsScanPIDs prioritizes listening/tracked daemons, then numeric order, capped.
func staleLibsScanPIDs(names []string, selfPID int, procs []models.ProcessInfo, ports []models.ListeningSocket) ([]int, bool) {
	available := make(map[int]struct{}, len(names))
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		available[pid] = struct{}{}
	}

	out := make([]int, 0, len(available))
	seen := make(map[int]struct{}, len(available))
	add := func(pid int) {
		if pid <= 0 || pid == selfPID {
			return
		}
		if _, ok := available[pid]; !ok {
			return
		}
		if _, ok := seen[pid]; ok {
			return
		}
		seen[pid] = struct{}{}
		out = append(out, pid)
	}

	priority := make([]int, 0, len(ports)+len(procs))
	for _, socket := range ports {
		priority = append(priority, socket.PID)
	}
	for _, proc := range procs {
		priority = append(priority, proc.PID)
	}
	sort.Ints(priority)
	for _, pid := range priority {
		add(pid)
	}

	rest := make([]int, 0, len(available))
	for pid := range available {
		if _, ok := seen[pid]; ok || pid == selfPID {
			continue
		}
		rest = append(rest, pid)
	}
	sort.Ints(rest)
	out = append(out, rest...)

	capped := len(out) > staleLibsMaxScannedPIDs
	if capped {
		out = out[:staleLibsMaxScannedPIDs]
	}
	return out, capped
}

// CorrelateStaleLibraries enriches raw probe results with process, service, and port metadata.
func CorrelateStaleLibraries(raw []models.StaleLibraryProcess, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) []models.StaleLibraryProcess {
	correlated, _ := correlateStaleLibraries(raw, procs, services, ports)
	return correlated
}

func correlateStaleLibraries(raw []models.StaleLibraryProcess, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ([]models.StaleLibraryProcess, bool) {
	if len(raw) == 0 {
		return nil, false
	}

	procByPID := make(map[int]models.ProcessInfo, len(procs))
	for _, proc := range procs {
		procByPID[proc.PID] = proc
	}

	serviceByPID := make(map[int]models.ServiceInfo, len(services))
	serviceByAlias := make(map[string]models.ServiceInfo, len(services))
	for _, service := range services {
		if service.PID > 0 {
			serviceByPID[service.PID] = service
		}
		for _, alias := range serviceAliasKeys(service.Unit) {
			if _, ok := serviceByAlias[alias]; !ok {
				serviceByAlias[alias] = service
			}
		}
	}

	portsByPID := map[int][]int{}
	for _, sock := range ports {
		if sock.PID <= 0 || sock.Port <= 0 {
			continue
		}
		portsByPID[sock.PID] = append(portsByPID[sock.PID], sock.Port)
	}

	seen := map[int]struct{}{}
	out := make([]models.StaleLibraryProcess, 0, len(raw))
	for _, entry := range raw {
		if entry.PID <= 0 {
			continue
		}
		if _, ok := seen[entry.PID]; ok {
			continue
		}
		entry.DeletedLibs = normalizeDeletedLibs(entry.DeletedLibs)
		if len(entry.DeletedLibs) == 0 {
			continue
		}
		if proc, ok := procByPID[entry.PID]; ok {
			if entry.Comm == "" {
				entry.Comm = proc.Comm
			}
			if entry.User == "" {
				entry.User = proc.User
			}
		}
		if isStaleLibsAgent(entry.Comm) || isStaleLibsAgent(entry.Service) {
			continue
		}
		seen[entry.PID] = struct{}{}

		if entry.Service == "" {
			if service, ok := serviceByPID[entry.PID]; ok {
				entry.Service = service.Unit
			} else if service, ok := serviceByAlias[staleLibsNormalizeName(entry.Comm)]; ok {
				entry.Service = service.Unit
			}
		}
		if ports, ok := portsByPID[entry.PID]; ok {
			entry.ListeningPorts = uniqueSortedInts(ports)
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil, false
	}
	capped := len(out) > staleLibsMaxProcesses

	// Rank listening and systemd-managed daemons ahead of background processes before capping.
	sort.Slice(out, func(i, j int) bool {
		li, lj := len(out[i].ListeningPorts) > 0, len(out[j].ListeningPorts) > 0
		if li != lj {
			return li
		}
		si, sj := out[i].Service != "", out[j].Service != ""
		if si != sj {
			return si
		}
		return out[i].PID < out[j].PID
	})
	if len(out) > staleLibsMaxProcesses {
		out = out[:staleLibsMaxProcesses]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, capped
}

func normalizeDeletedLibs(libs []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(libs))
	for _, lib := range libs {
		lib = strings.TrimSpace(lib)
		if lib == "" {
			continue
		}
		if _, ok := seen[lib]; ok {
			continue
		}
		seen[lib] = struct{}{}
		out = append(out, lib)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	if len(out) > staleLibsMaxLibsPerProc {
		out = out[:staleLibsMaxLibsPerProc]
	}
	return out
}

func serviceAliasKeys(unit string) []string {
	base := staleLibsNormalizeName(strings.TrimSuffix(strings.TrimSpace(unit), ".service"))
	if at := strings.IndexByte(base, '@'); at >= 0 {
		base = base[:at]
	}
	if base == "" {
		return nil
	}
	return append([]string{base, base + "d"}, serviceProcessAliases[base]...)
}

func staleLibsNormalizeName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func isStaleLibsAgent(name string) bool {
	return staleLibsNormalizeName(name) == staleLibsAgentName
}

func uniqueSortedInts(values []int) []int {
	seen := make(map[int]struct{}, len(values))
	out := make([]int, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}
