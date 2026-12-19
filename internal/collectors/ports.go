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
	sockets, _ := parseProcNetWithInodes(content, proto, ipv6)
	return dedupeSockets(sockets)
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
	pids, _ := readSmallestNumericEntries(ctx, procRoot, 512, 8192, skipPID)
	for _, pid := range pids {
		if ctx.Err() != nil {
			return
		}
		if pid <= 0 {
			continue
		}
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
			data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
			if err != nil {
				continue
			}
			comm := strings.TrimSpace(string(data))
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
}

func readSmallestNumericEntries(ctx context.Context, dir string, limit, maxScan, skip int) ([]int, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var namesErr error
	nums := make([]int, 0, limit+1)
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
		if socket.ContainerID != "" {
			continue
		}
		key := publishedPort{strings.ToLower(socket.Protocol), socket.Port}
		matched := false
		for _, binding := range published[key] {
			if hostIPMatches(binding.ip, socket.BindAddress) {
				socket.ContainerID = binding.id
				socket.ContainerName = binding.name
				matched = true
				break
			}
		}
		if matched {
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
	for i := range sockets {
		socket := &sockets[i]
		if socket.Process != "" || socket.PID > 0 || socket.ContainerID != "" || socket.ContainerName != "" || !strings.EqualFold(socket.Protocol, "udp") {
			continue
		}
		switch socket.Port {
		case 41641:
			if proc, ok := lowestProcessByComm(procs, "tailscaled"); ok {
				socket.Process = proc.Comm
				socket.PID = proc.PID
				continue
			}
			if svc, ok := findTailscaleService(services); ok {
				socket.Process = "tailscaled"
				if svc.PID > 0 {
					socket.PID = svc.PID
				}
			}
		case 51820:
			if proc, ok := lowestProcessByComm(procs, "wireguard-go", "boringtun"); ok {
				socket.Process = proc.Comm
				socket.PID = proc.PID
			}
		}
	}
	return sockets
}

func lowestProcessByComm(procs []models.ProcessInfo, names ...string) (models.ProcessInfo, bool) {
	var best models.ProcessInfo
	found := false
	for _, proc := range procs {
		comm := strings.ToLower(strings.TrimSpace(proc.Comm))
		matched := false
		for _, name := range names {
			if comm == name {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if !found || proc.PID < best.PID {
			best = proc
			found = true
		}
	}
	return best, found
}

func findTailscaleService(services []models.ServiceInfo) (models.ServiceInfo, bool) {
	for _, svc := range services {
		if strings.ToLower(strings.TrimSpace(svc.Unit)) != "tailscaled.service" &&
			!strings.EqualFold(strings.TrimSpace(svc.Process), "tailscaled") {
			continue
		}
		active := svc.ActiveState == "" || strings.EqualFold(svc.ActiveState, "active")
		running := svc.SubState == "" || strings.EqualFold(svc.SubState, "running")
		if active && running {
			return svc, true
		}
	}
	return models.ServiceInfo{}, false
}

func CollectPorts(ctx context.Context) ([]models.ListeningSocket, error) {
	if err := ctx.Err(); err != nil {
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", err))
	}
	_, ssFound := lookupSafeBinary("ss")
	out, ssErr := runCommandCapped(ctx, 8<<20, "ss", "-tulnp")
	if ssErr == nil {
		return ParseSSOutput(string(out)), nil
	}
	if err := ctx.Err(); err != nil {
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", err))
	}

	sockets := []models.ListeningSocket{}
	inodes := []string{}
	sources := []struct {
		path  string
		proto string
		ipv6  bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", true},
	}
	readable := 0
	missing := 0
	lastErr := ssErr
	for _, source := range sources {
		data, err := os.ReadFile(source.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				missing++
			}
			lastErr = err
			continue
		}
		readable++
		parsed, parsedInodes := parseProcNetWithInodes(string(data), source.proto, source.ipv6)
		sockets = append(sockets, parsed...)
		inodes = append(inodes, parsedInodes...)
	}

	enrichSocketsFromProc(ctx, sockets, inodes, "/proc")
	deduped := dedupeSockets(sockets)
	if readable == 0 {
		if !ssFound && missing == len(sources) {
			return []models.ListeningSocket{}, statusError(models.CollectorStatusUnsupported, fmt.Errorf("listening sockets unsupported: %w", lastErr))
		}
		return []models.ListeningSocket{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("listening sockets unavailable: %w", lastErr))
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

func dedupeSockets(sockets []models.ListeningSocket) []models.ListeningSocket {
	out := make([]models.ListeningSocket, 0, len(sockets))
	byBinding := make(map[string][]int, len(sockets))
	for _, socket := range sockets {
		key := fmt.Sprintf("%s|%s|%d", socket.Protocol, socket.BindAddress, socket.Port)
		indices := byBinding[key]
		if socketUnattributed(socket) {
			if len(indices) > 0 {
				continue
			}
			byBinding[key] = append(indices, len(out))
			out = append(out, socket)
			continue
		}

		upgraded := false
		merged := false
		for _, idx := range indices {
			if socketUnattributed(out[idx]) {
				out[idx].Process = socket.Process
				out[idx].PID = socket.PID
				out[idx].ContainerID = socket.ContainerID
				out[idx].ContainerName = socket.ContainerName
				upgraded = true
				break
			}
			sameOwner := strings.EqualFold(out[idx].Process, socket.Process) &&
				(out[idx].PID == socket.PID || out[idx].PID == 0 || socket.PID == 0) &&
				strings.EqualFold(out[idx].ContainerID, socket.ContainerID)
			if !sameOwner {
				continue
			}
			if out[idx].PID == 0 && socket.PID != 0 {
				out[idx].PID = socket.PID
			}
			if out[idx].Process == "" && socket.Process != "" {
				out[idx].Process = socket.Process
			}
			if out[idx].ContainerID == "" && socket.ContainerID != "" {
				out[idx].ContainerID = socket.ContainerID
				out[idx].ContainerName = socket.ContainerName
			}
			merged = true
			break
		}
		if upgraded || merged {
			continue
		}
		byBinding[key] = append(indices, len(out))
		out = append(out, socket)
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
	hostWildcard := isWildcardHostIP(hostIP)
	bindWildcard := isWildcardHostIP(bindAddress)
	if hostWildcard || bindWildcard {
		return hostWildcard && bindWildcard
	}
	left := net.ParseIP(normalizeHostIP(hostIP))
	right := net.ParseIP(normalizeHostIP(bindAddress))
	if left == nil || right == nil {
		return strings.EqualFold(strings.TrimSpace(hostIP), strings.TrimSpace(bindAddress))
	}
	return left.Equal(right)
}

func isWildcardHostIP(value string) bool {
	switch strings.ToLower(normalizeHostIP(value)) {
	case "", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0":
		return true
	}
	return false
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
	for _, container := range containers {
		if !container.HostNetwork || !containerRunning(container) {
			continue
		}
		if socket.Process != "" && containerNameMatches(container.Name, socket.Process) {
			return container.ID, container.Name, true
		}
		for _, binding := range container.Ports {
			if binding.ContainerPort == socket.Port {
				return container.ID, container.Name, true
			}
		}
	}
	return "", "", false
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
