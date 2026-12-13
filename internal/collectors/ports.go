package collectors

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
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
	protocol := strings.ToLower(proto)
	wantState := "0A"
	if protocol == "udp" {
		wantState = "07"
	}

	sockets := []models.ListeningSocket{}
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

		sockets = append(sockets, models.ListeningSocket{
			Protocol:    protocol,
			BindAddress: addr,
			Port:        int(portValue),
			Public:      IsPublicBind(addr),
		})
	}

	return dedupeSockets(sockets)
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
		sockets = append(sockets, ParseProcNet(string(data), source.proto, source.ipv6)...)
	}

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

func dedupeSockets(sockets []models.ListeningSocket) []models.ListeningSocket {
	out := make([]models.ListeningSocket, 0, len(sockets))
	seen := make(map[string]int, len(sockets))
	for _, socket := range sockets {
		key := fmt.Sprintf("%s|%s|%d", socket.Protocol, socket.BindAddress, socket.Port)
		if idx, ok := seen[key]; ok {
			if out[idx].Process == "" && socket.Process != "" {
				out[idx].Process = socket.Process
				out[idx].PID = socket.PID
			}
			continue
		}
		seen[key] = len(out)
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
