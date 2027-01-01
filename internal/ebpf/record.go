package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	RingEventExec       uint32 = 1
	RingEventNetConnect uint32 = 2
	RingEventFileOpen   uint32 = 3
	RingEventPrivEsc    uint32 = 4
	RingEventNetBind    uint32 = 5

	RingCommLen    = 16
	RingAuxLen     = 64
	RingRecordSize = 120

	AFInet  uint16 = 2
	AFInet6 uint16 = 10

	maxProcCmdlineBytes    = 2048
	truncatedCmdlineMarker = " [truncated]"
)

const (
	OpenFlagAccMode uint32 = 0x3
	OpenFlagWrOnly  uint32 = 0x1
	OpenFlagRdWr    uint32 = 0x2
	OpenFlagCreat   uint32 = 0x40
	OpenFlagTrunc   uint32 = 0x200
	OpenFlagPath    uint32 = 0x200000
)

// IsWriteOpenFlags reports whether Linux openat flags express write intent, excluding O_PATH.
func IsWriteOpenFlags(flags uint32) bool {
	if flags&OpenFlagPath != 0 {
		return false
	}
	acc := flags & OpenFlagAccMode
	return acc == OpenFlagWrOnly || acc == OpenFlagRdWr || (flags&(OpenFlagCreat|OpenFlagTrunc)) != 0
}

type RingRecord struct {
	EventType  uint32
	Flags      uint32
	PID        uint32
	PPID       uint32
	UID        uint32
	DestPort   uint16
	AddrFamily uint16
	DestIP     [16]byte
	Comm       [RingCommLen]byte
	Aux        [RingAuxLen]byte
}

var (
	containerIDRe       = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	containerIDPrefixes = []string{"docker-", "cri-containerd-", "containerd-", "libpod-", "crio-"}
	cgroupPodUIDRe      = regexp.MustCompile(`(?i)pod([0-9a-f]{8}[_-][0-9a-f]{4}[_-][0-9a-f]{4}[_-][0-9a-f]{4}[_-][0-9a-f]{12})`)
)

// EncodeRingRecord serializes rec into the fixed 120-byte ring buffer layout.
func EncodeRingRecord(rec RingRecord) []byte {
	raw := make([]byte, RingRecordSize)
	binary.LittleEndian.PutUint32(raw[0:4], rec.EventType)
	binary.LittleEndian.PutUint32(raw[4:8], rec.Flags)
	binary.LittleEndian.PutUint32(raw[8:12], rec.PID)
	binary.LittleEndian.PutUint32(raw[12:16], rec.PPID)
	binary.LittleEndian.PutUint32(raw[16:20], rec.UID)
	binary.LittleEndian.PutUint16(raw[20:22], rec.DestPort)
	binary.LittleEndian.PutUint16(raw[22:24], rec.AddrFamily)
	copy(raw[24:40], rec.DestIP[:])
	copy(raw[40:56], rec.Comm[:])
	copy(raw[56:120], rec.Aux[:])
	return raw
}

// DecodeRingRecord parses a ring buffer sample into a runtime event.
func DecodeRingRecord(raw []byte) (models.RuntimeEvent, error) {
	if len(raw) < RingRecordSize {
		return models.RuntimeEvent{}, fmt.Errorf("ring record too short: got %d bytes, want at least %d", len(raw), RingRecordSize)
	}
	eventType := binary.LittleEndian.Uint32(raw[0:4])
	kind, ok := kindForRingEvent(eventType)
	if !ok {
		return models.RuntimeEvent{}, fmt.Errorf("unknown ring event type %d", eventType)
	}
	var rec RingRecord
	rec.EventType = eventType
	rec.Flags = binary.LittleEndian.Uint32(raw[4:8])
	rec.PID = binary.LittleEndian.Uint32(raw[8:12])
	rec.PPID = binary.LittleEndian.Uint32(raw[12:16])
	rec.UID = binary.LittleEndian.Uint32(raw[16:20])
	rec.DestPort = binary.LittleEndian.Uint16(raw[20:22])
	rec.AddrFamily = binary.LittleEndian.Uint16(raw[22:24])
	copy(rec.DestIP[:], raw[24:40])
	copy(rec.Comm[:], raw[40:56])
	copy(rec.Aux[:], raw[56:120])

	evt := models.RuntimeEvent{
		Timestamp:  time.Now().UTC(),
		Kind:       kind,
		Severity:   models.SeverityInfo,
		PID:        rec.PID,
		PPID:       rec.PPID,
		UID:        rec.UID,
		DestPort:   rec.DestPort,
		SensorMode: models.RuntimeModeCoreEBPF,
		Comm:       trimNUL(rec.Comm[:]),
	}
	aux := trimNUL(rec.Aux[:])
	switch eventType {
	case RingEventExec:
		evt.Args = aux
	case RingEventFileOpen:
		evt.FilePath = aux
		evt.OpenFlags = rec.Flags
	}
	switch rec.AddrFamily {
	case AFInet:
		var v4 [4]byte
		copy(v4[:], rec.DestIP[:4])
		evt.DestIP = netip.AddrFrom4(v4).String()
	case AFInet6:
		evt.DestIP = netip.AddrFrom16(rec.DestIP).String()
	}
	return evt, nil
}

// RedactRuntimeEvent scrubs secret material from a runtime event's arguments in place.
func RedactRuntimeEvent(evt *models.RuntimeEvent) {
	if evt == nil {
		return
	}
	evt.Args = secret.RedactProcessArgs(evt.Args)
}

// EnrichFromProc fills missing process metadata from procfs.
func EnrichFromProc(procRoot string, evt *models.RuntimeEvent) {
	enrichFromProcWithPodUID(procRoot, evt, make([]byte, 4096))
}

func enrichFromProcWithBuf(procRoot string, evt *models.RuntimeEvent, buf []byte) {
	enrichFromProcWithPodUID(procRoot, evt, buf)
}

func enrichFromProcWithPodUID(procRoot string, evt *models.RuntimeEvent, buf []byte) string {
	if evt == nil || evt.PID == 0 {
		return ""
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	base := filepath.Join(procRoot, strconv.FormatUint(uint64(evt.PID), 10))
	if evt.Args == "" {
		if raw, err := readLimitedInto(filepath.Join(base, "cmdline"), buf[:min(maxProcCmdlineBytes+1, len(buf))]); err == nil {
			truncated := len(raw) > maxProcCmdlineBytes
			if truncated {
				raw = raw[:maxProcCmdlineBytes-len(truncatedCmdlineMarker)]
			}
			args := strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
			if truncated {
				args += truncatedCmdlineMarker
			}
			if args != "" {
				evt.Args = args
			}
		}
	}
	if evt.Exe == "" {
		if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
			if strings.HasSuffix(exe, " (deleted)") {
				evt.ExeDeleted = true
			}
			if !strings.HasPrefix(exe, "/memfd:") {
				exe = strings.TrimSuffix(exe, " (deleted)")
			}
			evt.Exe = exe
		}
	}
	if evt.PPID == 0 {
		if raw, err := readLimitedInto(filepath.Join(base, "status"), buf); err == nil {
			evt.PPID = parsePPID(string(raw))
		}
	}
	podUID := ""
	if raw, err := readLimitedInto(filepath.Join(base, "cgroup"), buf); err == nil {
		cgroup := string(raw)
		if evt.ContainerID == "" {
			evt.ContainerID = parseContainerID(cgroup)
		}
		if evt.CgroupUnit == "" {
			evt.CgroupUnit = parseCgroupUnit(cgroup)
		}
		podUID = parsePodUID(cgroup)
	}
	return podUID
}

func procText(raw string, limit int) string {
	return truncateUTF8(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw), limit)
}

func parseCgroupUnit(cgroup string) string {
	var hierarchy string
	for line := range strings.SplitSeq(cgroup, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if unified, ok := strings.CutPrefix(line, "0::"); ok {
			hierarchy = unified
			break
		}
		if !strings.HasPrefix(line, "name=systemd:") {
			_, line, _ = strings.Cut(line, ":")
		}
		if systemd, ok := strings.CutPrefix(line, "name=systemd:"); ok {
			hierarchy = systemd
		}
	}
	var specific, generic string
	for hierarchy != "" {
		i := strings.LastIndexByte(hierarchy, '/')
		segment := hierarchy[i+1:]
		hierarchy = hierarchy[:max(0, i)]
		switch filepath.Ext(segment) {
		case ".service":
			return procText(segment, 128)
		case ".scope", ".timer", ".socket", ".mount", ".slice":
			switch segment {
			case "init.scope", "system.slice", "user.slice", "machine.slice":
				if generic == "" {
					generic = segment
				}
			default:
				if specific == "" {
					specific = segment
				}
			}
		}
	}
	if specific != "" {
		return procText(specific, 128)
	}
	return generic
}

func EnrichAncestorsFromProc(procRoot string, evt *models.RuntimeEvent) {
	if evt == nil || evt.PPID <= 1 {
		return
	}
	enrichAncestorsWithBuf(procRoot, evt, make([]byte, 4096))
}

func enrichAncestorsWithBuf(procRoot string, evt *models.RuntimeEvent, buf []byte) {
	if evt == nil || evt.PPID <= 1 {
		return
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	visited := map[uint32]struct{}{evt.PID: {}}
	curPID := evt.PPID
	for hop := 0; hop < 4 && curPID > 1; hop++ {
		if _, seen := visited[curPID]; seen {
			break
		}
		visited[curPID] = struct{}{}
		base := filepath.Join(procRoot, strconv.FormatUint(uint64(curPID), 10))
		var comm string
		var nextPPID uint32
		stat, err := readLimitedInto(filepath.Join(base, "stat"), buf)
		if err == nil {
			comm, nextPPID = parseAncestorStat(string(stat))
		}
		if evt.UID == 0 || err != nil {
			raw, _ := readLimitedInto(filepath.Join(base, "status"), buf)
			status := string(raw)
			if err != nil {
				comm = procStatusValue(status, "Name:")
				nextPPID = parsePPID(status)
			}
			if evt.UID == 0 {
				uid, known := procOwnerUID(base, status)
				if known && uid != 0 {
					break
				}
			}
		}
		exe, _ := os.Readlink(filepath.Join(base, "exe"))
		exe = procText(exe, 256)
		if hop == 0 {
			if evt.ParentComm == "" {
				evt.ParentComm = procText(comm, 128)
			}
			if evt.ParentExe == "" {
				evt.ParentExe = exe
			}
		}
		if exe != "" && len(evt.AncestorExes) < 4 {
			evt.AncestorExes = append(evt.AncestorExes, exe)
		}
		curPID = nextPPID
	}
}

func parseAncestorStat(line string) (string, uint32) {
	left, right := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	if left < 0 || right <= left {
		return "", 0
	}
	comm := line[left+1 : right]
	state := true
	for field := range strings.FieldsSeq(line[right+1:]) {
		if state {
			state = false
			continue
		}
		if n, err := strconv.ParseUint(field, 10, 32); err == nil {
			return comm, uint32(n)
		}
		break
	}
	return comm, 0
}

func procStatusValue(status, key string) string {
	for line := range strings.SplitSeq(status, "\n") {
		if value, ok := strings.CutPrefix(line, key); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func procOwnerUID(base, status string) (uint32, bool) {
	if fields := strings.Fields(procStatusValue(status, "Uid:")); len(fields) > 0 {
		if uid, err := strconv.ParseUint(fields[0], 10, 32); err == nil {
			return uint32(uid), true
		}
	}
	if info, err := os.Stat(base); err == nil {
		return fileOwnerUID(info)
	}
	return 0, false
}

func kindForRingEvent(eventType uint32) (string, bool) {
	switch eventType {
	case RingEventExec:
		return models.RuntimeKindExec, true
	case RingEventNetConnect:
		return models.RuntimeKindNetConnect, true
	case RingEventFileOpen:
		return models.RuntimeKindFileOpen, true
	case RingEventPrivEsc:
		return models.RuntimeKindPrivEsc, true
	case RingEventNetBind:
		return models.RuntimeKindNetBind, true
	default:
		return "", false
	}
}

func trimNUL(raw []byte) string {
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return string(raw)
}

func readLimitedInto(path string, buf []byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buf[:n], nil
}

func parsePPID(status string) uint32 {
	for _, line := range strings.Split(status, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PPid:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0
		}
		return uint32(v)
	}
	return 0
}

func parseContainerID(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if id := containerIDFromPath(parts[2]); id != "" {
			return id
		}
	}
	return ""
}

func parsePodUID(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		path := line
		if parts := strings.SplitN(line, ":", 3); len(parts) == 3 {
			path = parts[2]
		}
		segments := strings.Split(strings.Trim(path, "/"), "/")
		kubepods := false
		for _, segment := range segments {
			if strings.Contains(strings.ToLower(segment), "kubepods") {
				kubepods = true
				break
			}
		}
		if !kubepods {
			continue
		}
		for _, segment := range segments {
			segment = strings.TrimSuffix(segment, ".slice")
			segment = strings.TrimSuffix(segment, ".scope")
			if match := cgroupPodUIDRe.FindStringSubmatch(segment); len(match) == 2 {
				return strings.ToLower(strings.ReplaceAll(match[1], "_", "-"))
			}
		}
	}
	return ""
}

func containerIDFromPath(path string) string {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	for i, segment := range segments {
		segment = strings.TrimSuffix(segment, ".scope")
		for _, prefix := range containerIDPrefixes {
			if strings.HasPrefix(segment, prefix) {
				if id := matchContainerID(strings.TrimPrefix(segment, prefix)); id != "" {
					return id
				}
			}
		}
		switch segment {
		case "docker", "containerd", "crio", "libpod":
			if i+1 < len(segments) {
				if id := matchContainerID(strings.TrimSuffix(segments[i+1], ".scope")); id != "" {
					return id
				}
			}
		}
	}
	kubepods := false
	for _, segment := range segments {
		if segment == "kubepods" || strings.HasPrefix(segment, "kubepods") {
			kubepods = true
			break
		}
	}
	if !kubepods {
		return ""
	}
	for i := len(segments) - 1; i >= 0; i-- {
		segment := strings.TrimSuffix(segments[i], ".scope")
		if segment == "" || strings.HasPrefix(segment, "pod") {
			continue
		}
		if id := matchContainerID(segment); id != "" {
			return id
		}
	}
	return ""
}

func matchContainerID(value string) string {
	if !containerIDRe.MatchString(value) {
		return ""
	}
	return truncateContainerID(value)
}

func truncateContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
