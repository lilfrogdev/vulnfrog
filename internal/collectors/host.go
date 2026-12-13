package collectors

import (
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func ParseOSRelease(content string) (distro, version string) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "ID":
			distro = value
		case "VERSION_ID":
			version = value
		}
	}
	return distro, version
}

func ParseProcUptime(content string) int64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(seconds)
}

func CollectHost(ctx context.Context) (models.HostMetadata, error) {
	host := models.HostMetadata{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		AgentVersion: version.Version,
		IPs:          []string{},
	}

	if hostname, err := os.Hostname(); err == nil {
		host.Hostname = hostname
	}

	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		host.Distro, host.DistroVersion = ParseOSRelease(string(data))
	}

	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			host.Kernel = strings.TrimSpace(string(data))
		}
	}
	if host.Kernel == "" {
		if out, err := exec.CommandContext(ctx, "uname", "-r").Output(); err == nil {
			host.Kernel = strings.TrimSpace(string(out))
		}
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		host.UptimeSeconds = ParseProcUptime(string(data))
	}

	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipnet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				ip := ipnet.IP
				if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
					continue
				}
				host.IPs = append(host.IPs, ip.String())
			}
		}
	}

	return host, nil
}
