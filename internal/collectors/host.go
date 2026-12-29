package collectors

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	maxProcVersionBytes      = 4 << 10
	maxLivepatchEnabledBytes = 32
	maxKernelVersionRunes    = 512
	maxKernelBuildRunes      = 128
	livepatchKeySysfs        = "livepatch"
	livepatchKeyKspliceSys   = "ksplice_sys"
	livepatchKeyKspliceProc  = "ksplice_proc"
	livepatchKeyKpatch       = "kpatch"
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

func sanitizeBoundedText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			r = ' '
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func firstWhitespaceToken(s string) string {
	s = strings.TrimSpace(s)
	for i, r := range s {
		if unicode.IsSpace(r) {
			return s[:i]
		}
	}
	return s
}

func parseDebianProcVersionSuffix(segment string) (string, bool) {
	lower := strings.ToLower(segment)
	idx := strings.LastIndex(lower, "debian ")
	if idx < 0 {
		return "", false
	}
	rest := strings.TrimSpace(segment[idx+len("debian "):])
	token := firstWhitespaceToken(rest)
	if token == "" {
		return "", false
	}
	next := firstWhitespaceToken(strings.TrimSpace(strings.TrimPrefix(rest, token)))
	if strings.HasPrefix(next, "+") || strings.HasPrefix(next, "~") {
		token += next
	}
	return strings.TrimRight(token, "),;"), true
}

// ParseProcVersionBuild extracts the kernel build revision from /proc/version text.
func ParseProcVersionBuild(kernelVersion string) string {
	s := strings.TrimSpace(kernelVersion)
	if s == "" {
		return ""
	}
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		after := s[hash+1:]
		if token, ok := parseDebianProcVersionSuffix(after); ok {
			return token
		}
		token := firstWhitespaceToken(after)
		if token == "" {
			return ""
		}
		if strings.HasSuffix(token, "-Ubuntu") {
			token = strings.TrimSuffix(token, "-Ubuntu")
		} else if strings.HasSuffix(token, "-Alpine") {
			token = strings.TrimSuffix(token, "-Alpine")
		}
		return token
	}
	if token, ok := parseDebianProcVersionSuffix(s); ok {
		return token
	}
	return ""
}

func readBoundedOSFile(name string, maxBytes int64) ([]byte, bool, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

type livepatchFS interface {
	ReadDir(key string) ([]fs.DirEntry, error)
	ReadFile(key, name string, maxBytes int64) ([]byte, bool, error)
	Stat(key string) (fs.FileInfo, error)
}

func livepatchUnknown(reason, detail string) *models.KernelLivepatchInfo {
	return &models.KernelLivepatchInfo{
		Active: false,
		State:  models.ObservationStateUnknown,
		Reason: reason,
		Detail: detail,
	}
}

func inspectSysfsLivepatch(kfs livepatchFS) (*models.KernelLivepatchInfo, bool) {
	entries, err := kfs.ReadDir(livepatchKeySysfs)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrPermission):
		return livepatchUnknown(models.ObservationReasonDenied, ""), true
	case errors.Is(err, fs.ErrNotExist):
		return nil, false
	default:
		return livepatchUnknown(models.ObservationReasonPartial, ""), true
	}
	if len(entries) == 0 {
		return nil, false
	}
	if len(entries) > models.MaxKernelLivepatchEntries {
		return livepatchUnknown(models.ObservationReasonTruncated, ""), true
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	hasKpatch, hasCanonical := false, false
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if strings.Contains(name, "kpatch") {
			hasKpatch = true
		} else if strings.Contains(name, "canonical") || strings.HasPrefix(name, "livepatch_") || strings.HasPrefix(name, "livepatch-") {
			hasCanonical = true
		}
	}
	if !hasKpatch {
		if info, statErr := kfs.Stat(livepatchKeyKpatch); statErr == nil && info != nil {
			hasKpatch = true
		}
	}
	provider := "sysfs_klp"
	if hasKpatch {
		provider = "kpatch"
	} else if hasCanonical {
		provider = "canonical-livepatch"
	}
	patches := make([]string, 0, len(entries))
	active := false
	for _, entry := range entries {
		data, truncated, readErr := kfs.ReadFile(livepatchKeySysfs, path.Join(entry.Name(), "enabled"), maxLivepatchEnabledBytes)
		if readErr != nil {
			if errors.Is(readErr, fs.ErrPermission) {
				return livepatchUnknown(models.ObservationReasonDenied, ""), true
			}
			return livepatchUnknown(models.ObservationReasonPartial, ""), true
		}
		if truncated || len(data) > maxLivepatchEnabledBytes {
			return livepatchUnknown(models.ObservationReasonTruncated, "livepatch_enabled_truncated"), true
		}
		value := strings.TrimSpace(string(data))
		if value != "0" && value != "1" {
			return livepatchUnknown(models.ObservationReasonPartial, "malformed_livepatch_enabled"), true
		}
		name := sanitizeBoundedText(entry.Name(), models.MaxObservationDetail)
		if name != "" {
			patches = append(patches, name)
		}
		if value == "1" {
			active = true
		}
	}
	state := models.ObservationStateAbsent
	if active {
		state = models.ObservationStatePresent
	}
	info := &models.KernelLivepatchInfo{
		Active:   active,
		Provider: provider,
		State:    state,
	}
	if len(patches) > 0 {
		info.Patches = patches
	}
	return info, true
}

func inspectKsplice(kfs livepatchFS, key string) (*models.KernelLivepatchInfo, bool) {
	entries, err := kfs.ReadDir(key)
	if err == nil {
		if len(entries) > models.MaxKernelLivepatchEntries {
			return livepatchUnknown(models.ObservationReasonTruncated, ""), true
		}
		patches := make([]string, 0, len(entries))
		for _, entry := range entries {
			if name := sanitizeBoundedText(entry.Name(), models.MaxObservationDetail); name != "" {
				patches = append(patches, name)
			}
		}
		sort.Strings(patches)
		info := &models.KernelLivepatchInfo{Active: true, Provider: "ksplice", State: models.ObservationStatePresent}
		if len(patches) > 0 {
			info.Patches = patches
		}
		return info, true
	}
	if errors.Is(err, fs.ErrPermission) {
		return livepatchUnknown(models.ObservationReasonDenied, ""), true
	}
	if info, statErr := kfs.Stat(key); statErr == nil && info != nil {
		return &models.KernelLivepatchInfo{Active: true, Provider: "ksplice", State: models.ObservationStatePresent}, true
	} else if errors.Is(statErr, fs.ErrPermission) {
		return livepatchUnknown(models.ObservationReasonDenied, ""), true
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	return livepatchUnknown(models.ObservationReasonPartial, ""), true
}

func detectKernelLivepatchFromFS(kfs livepatchFS) *models.KernelLivepatchInfo {
	var firstUnknown *models.KernelLivepatchInfo
	consider := func(info *models.KernelLivepatchInfo, ok bool) *models.KernelLivepatchInfo {
		if !ok || info == nil {
			return nil
		}
		if info.Active || info.State == models.ObservationStatePresent {
			return info
		}
		if info.State == models.ObservationStateUnknown && firstUnknown == nil {
			firstUnknown = info
		}
		return nil
	}
	if info, ok := inspectSysfsLivepatch(kfs); ok {
		if active := consider(info, ok); active != nil {
			return active
		}
	}
	for _, key := range []string{livepatchKeyKspliceSys, livepatchKeyKspliceProc} {
		if info, ok := inspectKsplice(kfs, key); ok {
			if active := consider(info, ok); active != nil {
				return active
			}
		}
	}
	if firstUnknown != nil {
		return firstUnknown
	}
	return &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent}
}

type rootLivepatchFS struct{ root *os.Root }

func rootLivepatchPath(key, name string) string {
	var base string
	switch key {
	case livepatchKeySysfs:
		base = "sys/kernel/livepatch"
	case livepatchKeyKspliceSys:
		base = "sys/kernel/ksplice"
	case livepatchKeyKspliceProc:
		base = "proc/ksplice"
	case livepatchKeyKpatch:
		base = "sys/kernel/kpatch"
	}
	if name == "" {
		return base
	}
	return path.Join(base, name)
}

func (r rootLivepatchFS) ReadDir(key string) ([]fs.DirEntry, error) {
	dir, err := r.root.Open(rootLivepatchPath(key, ""))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.ReadDir(-1)
}

func (r rootLivepatchFS) ReadFile(key, name string, maxBytes int64) ([]byte, bool, error) {
	return readNodeFile(r.root, rootLivepatchPath(key, name), maxBytes)
}

func (r rootLivepatchFS) Stat(key string) (fs.FileInfo, error) {
	return r.root.Stat(rootLivepatchPath(key, ""))
}

func detectKernelLivepatchInRoot(root *os.Root) *models.KernelLivepatchInfo {
	return detectKernelLivepatchFromFS(rootLivepatchFS{root: root})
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
	host.KernelVersion, host.KernelBuild, host.KernelLivepatch, host.KernelObservation = collectHostKernelPlatform()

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
