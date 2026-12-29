package collectors

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func IsPublicBind(addr string) bool {
	return netutil.IsPublicBind(addr)
}

func ParseSSOutput(output string) []models.ListeningSocket {
	sockets := []models.ListeningSocket{}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		netid := strings.ToLower(fields[0])
		if netid == "netid" || netid == "state" {
			continue
		}

		var protocol string
		switch {
		case strings.HasPrefix(netid, "tcp"):
			protocol = "tcp"
			if !strings.EqualFold(fields[1], "LISTEN") {
				continue
			}
		case strings.HasPrefix(netid, "udp"):
			protocol = "udp"
			if !strings.EqualFold(fields[1], "UNCONN") && !strings.EqualFold(fields[1], "LISTEN") {
				continue
			}
		default:
			continue
		}

		local := fields[4]
		idx := strings.LastIndex(local, ":")
		if idx < 0 {
			continue
		}
		addr := local[:idx]
		portText := local[idx+1:]
		if portText == "*" || portText == "" {
			continue
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			continue
		}

		if pct := strings.Index(addr, "%"); pct >= 0 {
			addr = addr[:pct]
		}
		addr = strings.Trim(addr, "[]")
		if addr == "" {
			continue
		}

		process, pid := parseSSProcess(line)
		sockets = append(sockets, models.ListeningSocket{
			Protocol:    protocol,
			BindAddress: addr,
			Port:        port,
			PID:         pid,
			Process:     process,
			Public:      IsPublicBind(addr),
		})
	}

	return dedupeSockets(sockets)
}

func ParseProcNet(content string, proto string, ipv6 bool) []models.ListeningSocket {
	sockets, inodes := parseProcNetWithInodes(content, proto, ipv6)
	return dedupeSocketsWithInodes(sockets, inodes)
}

func parseProcNetWithInodes(content string, proto string, ipv6 bool) ([]models.ListeningSocket, []string) {
	protocol := strings.ToLower(proto)
	wantState := "0A"
	if protocol == "udp" {
		wantState = "07"
	}

	sockets := []models.ListeningSocket{}
	inodes := []string{}
	for _, raw := range strings.Split(content, "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 4 {
			continue
		}
		if !strings.HasSuffix(fields[0], ":") {
			continue
		}
		if !strings.EqualFold(fields[3], wantState) {
			continue
		}

		hexAddr, hexPort, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		portValue, err := strconv.ParseInt(hexPort, 16, 32)
		if err != nil {
			continue
		}

		var addr string
		if ipv6 {
			addr = decodeProcIPv6(hexAddr)
		} else {
			addr = decodeProcIPv4(hexAddr)
		}
		if addr == "" {
			continue
		}

		inode := ""
		if len(fields) > 9 && fields[9] != "0" {
			inode = fields[9]
		}
		sockets = append(sockets, models.ListeningSocket{
			Protocol:    protocol,
			BindAddress: addr,
			Port:        int(portValue),
			Public:      IsPublicBind(addr),
		})
		inodes = append(inodes, inode)
	}

	return sockets, inodes
}

func enrichSocketsFromProc(ctx context.Context, sockets []models.ListeningSocket, inodes []string, procRoot string) {
	if ctx.Err() != nil {
		return
	}
	wanted := map[string][]int{}
	for i := range sockets {
		if sockets[i].Process != "" || sockets[i].PID > 0 || sockets[i].ContainerID != "" || sockets[i].ContainerName != "" || i >= len(inodes) {
			continue
		}
		inode := strings.TrimSpace(inodes[i])
		if inode == "" || inode == "0" {
			continue
		}
		wanted[inode] = append(wanted[inode], i)
	}
	if len(wanted) == 0 {
		return
	}

	skipPID := 0
	if procRoot == "/proc" {
		skipPID = os.Getpid()
	}
	pids, _ := readSmallestNumericEntries(ctx, procRoot, 8192, 8192, skipPID)
	passOne := pids
	if len(passOne) > 512 {
		passOne = passOne[:512]
	}
	for _, pid := range passOne {
		if ctx.Err() != nil || len(wanted) == 0 {
			return
		}
		if pid <= 0 {
			continue
		}
		inspectPIDSocketFDs(ctx, procRoot, pid, "", sockets, wanted)
	}
	if len(wanted) == 0 || ctx.Err() != nil || len(pids) <= 512 {
		return
	}
	for _, pid := range pids[512:] {
		if ctx.Err() != nil || len(wanted) == 0 {
			return
		}
		if pid <= 0 {
			continue
		}
		data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(data))
		switch strings.ToLower(comm) {
		case "tailscaled", "wireguard-go", "boringtun":
			inspectPIDSocketFDs(ctx, procRoot, pid, comm, sockets, wanted)
		}
	}
}

func inspectPIDSocketFDs(ctx context.Context, procRoot string, pid int, comm string, sockets []models.ListeningSocket, wanted map[string][]int) {
	fdDir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	fds, _ := readSmallestNumericEntries(ctx, fdDir, 256, 4096, -1)
	for _, fd := range fds {
		if ctx.Err() != nil || len(wanted) == 0 {
			return
		}
		target, err := os.Readlink(filepath.Join(fdDir, strconv.Itoa(fd)))
		if err != nil {
			continue
		}
		if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		inode := target[len("socket:[") : len(target)-1]
		indices, ok := wanted[inode]
		if !ok {
			continue
		}
		if comm == "" {
			data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
			if err != nil {
				continue
			}
			comm = strings.TrimSpace(string(data))
		}
		if comm == "" {
			continue
		}
		for _, idx := range indices {
			if sockets[idx].Process == "" && sockets[idx].PID == 0 && sockets[idx].ContainerID == "" && sockets[idx].ContainerName == "" {
				sockets[idx].Process = comm
				sockets[idx].PID = pid
			}
		}
		delete(wanted, inode)
		if len(wanted) == 0 {
			return
		}
	}
}

func readSmallestNumericEntries(ctx context.Context, dir string, limit, maxScan, skip int) ([]int, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var namesErr error
	initCap := min(limit, 256)
	if initCap < 16 {
		initCap = 16
	}
	nums := make([]int, 0, initCap)
	scanned := 0
	for scanned < maxScan {
		if ctx.Err() != nil {
			break
		}
		names, err := f.Readdirnames(256)
		for _, name := range names {
			scanned++
			if n, convErr := strconv.Atoi(name); convErr == nil && n >= 0 && n != skip {
				nums = append(nums, n)
			}
			if scanned >= maxScan {
				break
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				namesErr = err
			}
			break
		}
	}
	sort.Ints(nums)
	if len(nums) > limit {
		nums = nums[:limit]
	}
	return nums, namesErr
}

func CorrelateSocketsWithDocker(sockets []models.ListeningSocket, docker models.DockerPosture) []models.ListeningSocket {
	if len(sockets) == 0 {
		return sockets
	}

	published := indexPublishedPorts(docker.Containers)
	for i := range sockets {
		socket := &sockets[i]
		if socket.ContainerID != "" || socket.ContainerName != "" {
			continue
		}
		proto := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(socket.Protocol)), "6")
		if proto == "" {
			proto = "tcp"
		}
		key := publishedPort{proto, socket.Port}
		var match *publishedBinding
		ambiguous := false
		for j := range published[key] {
			binding := &published[key][j]
			if !hostIPMatches(binding.ip, socket.BindAddress) {
				continue
			}
			if match == nil {
				match = binding
			} else if match.id != binding.id || !strings.EqualFold(match.name, binding.name) {
				ambiguous = true
				break
			}
		}
		if match != nil {
			if !ambiguous {
				socket.ContainerID = match.id
				socket.ContainerName = match.name
			}
			continue
		}
		if id, name, ok := matchHostNetwork(*socket, docker.Containers); ok {
			socket.ContainerID = id
			socket.ContainerName = name
		}
	}

	return sockets
}

func CorrelateSocketsWithProcesses(sockets []models.ListeningSocket, procs []models.ProcessInfo, services []models.ServiceInfo) []models.ListeningSocket {
	return sockets
}

func CollectPorts(ctx context.Context) ([]models.ListeningSocket, error) {
	if err := ctx.Err(); err != nil {
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", err))
	}
	_, ssFound := lookupSafeBinary("ss")
	out, truncated, ssErr := runCommandCappedStatus(ctx, 8<<20, "ss", "-tulnp")
	if ssErr == nil {
		sockets := ParseSSOutput(string(out))
		if truncated {
			return sockets, truncatedStatusError(models.CollectorStatusPartial, errors.New("listening socket scan truncated"))
		}
		return sockets, nil
	}
	if err := ctx.Err(); err != nil {
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", err))
	}

	sockets := []models.ListeningSocket{}
	inodes := []string{}
	return collectPortsFromProc(ctx, sockets, inodes, "/proc/net", "/proc", ssFound, ssErr)
}

func collectPortsFromProc(ctx context.Context, sockets []models.ListeningSocket, inodes []string, procNetDir, procRoot string, ssFound bool, ssErr error) ([]models.ListeningSocket, error) {
	sources := []struct {
		path      string
		proto     string
		ipv6      bool
		mandatory bool
	}{
		{filepath.Join(procNetDir, "tcp"), "tcp", false, true},
		{filepath.Join(procNetDir, "tcp6"), "tcp", true, false},
		{filepath.Join(procNetDir, "udp"), "udp", false, true},
		{filepath.Join(procNetDir, "udp6"), "udp", true, false},
	}
	readable := 0
	missing := 0
	unreadable := 0
	mandatoryMissing := 0
	var firstReadErr error
	lastErr := ssErr
	for _, source := range sources {
		data, err := os.ReadFile(source.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				missing++
				if source.mandatory {
					mandatoryMissing++
				}
			} else {
				unreadable++
			}
			if firstReadErr == nil {
				firstReadErr = err
			}
			lastErr = err
			continue
		}
		readable++
		parsed, parsedInodes := parseProcNetWithInodes(string(data), source.proto, source.ipv6)
		sockets = append(sockets, parsed...)
		inodes = append(inodes, parsedInodes...)
	}

	enrichSocketsFromProc(ctx, sockets, inodes, procRoot)
	deduped := dedupeSocketsWithInodes(sockets, inodes)
	if readable == 0 {
		if !ssFound && missing == len(sources) {
			return []models.ListeningSocket{}, statusError(models.CollectorStatusUnsupported, fmt.Errorf("listening sockets unsupported: %w", lastErr))
		}
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", lastErr))
	}
	if missing > 0 || unreadable > 0 {
		parts := []string{}
		if missing > 0 {
			parts = append(parts, fmt.Sprintf("%d missing", missing))
		}
		if unreadable > 0 {
			parts = append(parts, fmt.Sprintf("%d unreadable", unreadable))
		}
		msg := fmt.Sprintf("listening socket sources partially unavailable (%s, %d mandatory missing)", strings.Join(parts, ", "), mandatoryMissing)
		if firstReadErr != nil {
			return deduped, statusError(models.CollectorStatusPartial, fmt.Errorf("%s: %w", msg, firstReadErr))
		}
		return deduped, statusError(models.CollectorStatusPartial, errors.New(msg))
	}
	return deduped, nil
}

func parseSSProcess(line string) (string, int) {
	const marker = "users:(("
	idx := strings.Index(line, marker)
	if idx < 0 {
		return "", 0
	}
	rest := line[idx+len(marker):]

	name := ""
	if strings.HasPrefix(rest, `"`) {
		rest = rest[1:]
		if end := strings.Index(rest, `"`); end >= 0 {
			name = rest[:end]
		}
	} else if end := strings.IndexAny(rest, ",)"); end >= 0 {
		name = rest[:end]
	}

	pid := 0
	if pos := strings.Index(line, "pid="); pos >= 0 {
		digits := strings.Builder{}
		for _, r := range line[pos+len("pid="):] {
			if r < '0' || r > '9' {
				break
			}
			digits.WriteRune(r)
		}
		if n, err := strconv.Atoi(digits.String()); err == nil {
			pid = n
		}
	}

	return name, pid
}

func socketUnattributed(socket models.ListeningSocket) bool {
	return socket.Process == "" && socket.PID == 0 && socket.ContainerID == ""
}

func distinctInodes(a, b string) bool {
	return a != "" && b != "" && a != b
}

func sameSocketOwner(a, b models.ListeningSocket) bool {
	return strings.EqualFold(a.Process, b.Process) &&
		(a.PID == b.PID || a.PID == 0 || b.PID == 0) &&
		strings.EqualFold(a.ContainerID, b.ContainerID)
}

func mergeSocketMissing(dst *models.ListeningSocket, src models.ListeningSocket) {
	if dst.PID == 0 && src.PID != 0 {
		dst.PID = src.PID
	}
	if dst.Process == "" && src.Process != "" {
		dst.Process = src.Process
	}
	if dst.ContainerID == "" && src.ContainerID != "" {
		dst.ContainerID = src.ContainerID
		dst.ContainerName = src.ContainerName
	}
}

func ownerKey(process string, pid int, containerID string) string {
	return strings.ToLower(process) + "\x00" + strconv.Itoa(pid) + "\x00" + strings.ToLower(containerID)
}

func dedupeSockets(sockets []models.ListeningSocket) []models.ListeningSocket {
	return dedupeSocketsWithInodes(sockets, nil)
}

func dedupeSocketsWithInodes(sockets []models.ListeningSocket, inodes []string) []models.ListeningSocket {
	out := make([]models.ListeningSocket, 0, len(sockets))
	outInodes := make([]string, 0, len(sockets))
	byBindingInode := make(map[string]int, len(sockets))
	unattributedNoInode := make(map[string]bool)
	byExactOwner := make(map[string]int, len(sockets))
	byNoPIDOwner := make(map[string]int, len(sockets))
	byAnyPIDOwner := make(map[string]int, len(sockets))
	for i, socket := range sockets {
		inode := ""
		if i < len(inodes) {
			inode = strings.TrimSpace(inodes[i])
			if inode == "0" {
				inode = ""
			}
		}
		key := fmt.Sprintf("%s|%s|%d", socket.Protocol, socket.BindAddress, socket.Port)
		inodeKey := ""
		if inode != "" {
			inodeKey = key + "\x00" + inode
		}
		if socketUnattributed(socket) {
			if inode != "" {
				if _, exists := byBindingInode[inodeKey]; exists {
					continue
				}
				idx := len(out)
				out = append(out, socket)
				outInodes = append(outInodes, inode)
				byBindingInode[inodeKey] = idx
				continue
			}
			if inodes == nil {
				if unattributedNoInode[key] {
					continue
				}
				unattributedNoInode[key] = true
			}
			out = append(out, socket)
			outInodes = append(outInodes, inode)
			continue
		}

		noPIDKey := key + "\x00" + ownerKey(socket.Process, 0, socket.ContainerID)
		if inode != "" {
			if idx, exists := byBindingInode[inodeKey]; exists {
				if socketUnattributed(out[idx]) {
					out[idx].Process = socket.Process
					out[idx].PID = socket.PID
					out[idx].ContainerID = socket.ContainerID
					out[idx].ContainerName = socket.ContainerName
					if _, existsAny := byAnyPIDOwner[noPIDKey]; !existsAny {
						byAnyPIDOwner[noPIDKey] = idx
					}
					if out[idx].PID != 0 {
						byExactOwner[key+"\x00"+ownerKey(out[idx].Process, out[idx].PID, out[idx].ContainerID)] = idx
					} else {
						byNoPIDOwner[noPIDKey] = idx
					}
					continue
				}
				if sameSocketOwner(out[idx], socket) {
					prevPID := out[idx].PID
					mergeSocketMissing(&out[idx], socket)
					if prevPID == 0 && out[idx].PID != 0 {
						if cur, ok := byNoPIDOwner[noPIDKey]; ok && cur == idx {
							delete(byNoPIDOwner, noPIDKey)
						}
						byExactOwner[key+"\x00"+ownerKey(out[idx].Process, out[idx].PID, out[idx].ContainerID)] = idx
					}
				}
				continue
			}
		}

		mergedIdx := -1
		if socket.PID != 0 {
			exactKey := key + "\x00" + ownerKey(socket.Process, socket.PID, socket.ContainerID)
			if idx, ok := byExactOwner[exactKey]; ok && !distinctInodes(outInodes[idx], inode) {
				mergedIdx = idx
			} else if idx, ok := byNoPIDOwner[noPIDKey]; ok && !distinctInodes(outInodes[idx], inode) {
				mergedIdx = idx
			}
		} else {
			if idx, ok := byNoPIDOwner[noPIDKey]; ok && !distinctInodes(outInodes[idx], inode) {
				mergedIdx = idx
			} else if idx, ok := byAnyPIDOwner[noPIDKey]; ok && !distinctInodes(outInodes[idx], inode) {
				mergedIdx = idx
			}
		}
		if mergedIdx >= 0 {
			prevPID := out[mergedIdx].PID
			mergeSocketMissing(&out[mergedIdx], socket)
			if prevPID == 0 && out[mergedIdx].PID != 0 {
				if cur, ok := byNoPIDOwner[noPIDKey]; ok && cur == mergedIdx {
					delete(byNoPIDOwner, noPIDKey)
				}
				byExactOwner[key+"\x00"+ownerKey(out[mergedIdx].Process, out[mergedIdx].PID, out[mergedIdx].ContainerID)] = mergedIdx
			}
			continue
		}

		idx := len(out)
		out = append(out, socket)
		outInodes = append(outInodes, inode)
		if inode != "" {
			byBindingInode[inodeKey] = idx
		}
		if _, existsAny := byAnyPIDOwner[noPIDKey]; !existsAny {
			byAnyPIDOwner[noPIDKey] = idx
		}
		if socket.PID != 0 {
			byExactOwner[key+"\x00"+ownerKey(socket.Process, socket.PID, socket.ContainerID)] = idx
		} else {
			byNoPIDOwner[noPIDKey] = idx
		}
	}
	return out
}

func decodeProcIPv4(value string) string {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 4 {
		return ""
	}
	return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String()
}

func decodeProcIPv6(value string) string {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 16 {
		return ""
	}
	ip := make(net.IP, 16)
	for i := 0; i < 16; i += 4 {
		ip[i] = raw[i+3]
		ip[i+1] = raw[i+2]
		ip[i+2] = raw[i+1]
		ip[i+3] = raw[i]
	}
	return ip.String()
}

type publishedPort struct {
	protocol string
	port     int
}
type publishedBinding struct{ ip, id, name string }

func indexPublishedPorts(containers []models.DockerContainer) map[publishedPort][]publishedBinding {
	index := make(map[publishedPort][]publishedBinding)
	for _, container := range containers {
		if !containerRunning(container) {
			continue
		}
		for _, binding := range container.Ports {
			proto := strings.ToLower(binding.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			key := publishedPort{proto, binding.HostPort}
			index[key] = append(index[key], publishedBinding{binding.HostIP, container.ID, container.Name})
		}
	}
	return index
}

func hostIPMatches(hostIP, bindAddress string) bool {
	hf := wildcardHostFamily(hostIP)
	bf := wildcardHostFamily(bindAddress)
	if hf != "" || bf != "" {
		if hf == "" || bf == "" {
			return false
		}
		return hf == "any" || bf == "any" || hf == bf
	}
	left := net.ParseIP(normalizeHostIP(hostIP))
	right := net.ParseIP(normalizeHostIP(bindAddress))
	if left == nil || right == nil {
		return strings.EqualFold(strings.TrimSpace(hostIP), strings.TrimSpace(bindAddress))
	}
	return left.Equal(right)
}

func wildcardHostFamily(value string) string {
	switch strings.ToLower(normalizeHostIP(value)) {
	case "", "*":
		return "any"
	case "0.0.0.0":
		return "v4"
	case "::", "0:0:0:0:0:0:0:0":
		return "v6"
	}
	return ""
}

func normalizeHostIP(value string) string {
	value = strings.TrimSpace(value)
	if idx := strings.Index(value, "%"); idx >= 0 {
		value = value[:idx]
	}
	return strings.Trim(value, "[]")
}

func matchHostNetwork(socket models.ListeningSocket, containers []models.DockerContainer) (string, string, bool) {
	if socket.Process == "" && socket.Port == 0 {
		return "", "", false
	}
	var matchID, matchName string
	matched := false
	for _, container := range containers {
		if !container.HostNetwork || !containerRunning(container) {
			continue
		}
		hit := socket.Process != "" && containerNameMatches(container.Name, socket.Process)
		if !hit {
			for _, binding := range container.Ports {
				if binding.ContainerPort == socket.Port {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		if matched && (matchID != container.ID || !strings.EqualFold(matchName, container.Name)) {
			return "", "", false
		}
		matchID, matchName, matched = container.ID, container.Name, true
	}
	if !matched {
		return "", "", false
	}
	return matchID, matchName, true
}

func containerNameMatches(containerName, process string) bool {
	containerTokens := nameTokens(containerName)
	processTokens := nameTokens(process)
	if len(containerTokens) == 0 || len(processTokens) == 0 {
		return false
	}
	if strings.Join(containerTokens, "-") == strings.Join(processTokens, "-") {
		return true
	}
	known := make(map[string]bool, len(containerTokens))
	for _, token := range containerTokens {
		known[token] = true
	}
	for _, token := range processTokens {
		if !known[token] {
			return false
		}
	}
	return true
}

func nameTokens(value string) []string {
	return strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
		return r == '-' || r == '_' || r == ' ' || r == '.'
	})
}

func containerRunning(container models.DockerContainer) bool {
	return container.State == "" || strings.EqualFold(container.State, "running")
}
