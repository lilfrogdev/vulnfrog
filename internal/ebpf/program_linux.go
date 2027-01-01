//go:build linux

package ebpf

import (
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func newRingBufMapSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       "vulnfrog_events",
		Type:       ebpf.RingBuf,
		MaxEntries: 512 * 1024,
	}
}

func newKernelDropMapSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       "vulnfrog_kdrop",
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	}
}

var extendedOpenatPrefixes = []string{"/proc/1/ns/", "/proc/1/root", "/proc/sys/kernel/", "/sys/kernel/uevent", "/sys/fs/cgroup/"}

// buildTracepointProgramSpec emits a verifier-friendly tracepoint program that serializes a fixed 120-byte RingRecord.
func buildTracepointProgramSpec(name string, ringBufFD int, eventType, selfPID uint32, canaries []string) *ebpf.ProgramSpec {
	return buildTracepointProgramSpecFull(name, ringBufFD, -1, eventType, selfPID, canaries, false)
}

func buildTracepointProgramSpecWithOptions(name string, ringBufFD int, eventType, selfPID uint32, canaries []string, extended bool) *ebpf.ProgramSpec {
	return buildTracepointProgramSpecFull(name, ringBufFD, -1, eventType, selfPID, canaries, extended)
}

func buildTracepointProgramSpecFull(name string, ringBufFD, kdropFD int, eventType, selfPID uint32, canaries []string, extended bool) *ebpf.ProgramSpec {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R7, asm.R1),
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.Mov.Reg(asm.R9, asm.R0),
	}
	if selfPID != 0 {
		insns = append(insns, asm.JEq.Imm(asm.R9, int32(selfPID), "exit"))
	}
	switch eventType {
	case RingEventNetConnect:
		insns = append(insns,
			asm.LoadMem(asm.R8, asm.R7, 24, asm.DWord),
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(asm.R10, -16, asm.R0, asm.DWord),
			asm.StoreMem(asm.R10, -8, asm.R0, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, -16),
			asm.Mov.Imm(asm.R2, 16),
			asm.Mov.Reg(asm.R3, asm.R8),
			asm.FnProbeReadUser.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R10, -16, asm.Half),
			asm.JEq.Imm(asm.R1, int32(AFInet6), "connect_v6"),
			asm.JNE.Imm(asm.R1, int32(AFInet), "exit"),
			asm.LoadMem(asm.R2, asm.R10, -12, asm.Byte),
			asm.JEq.Imm(asm.R2, 127, "exit"),
			asm.Ja.Label("reserve"),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("connect_v6"),
			asm.StoreMem(asm.R10, -32, asm.R0, asm.DWord),
			asm.StoreMem(asm.R10, -24, asm.R0, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, -32),
			asm.Mov.Imm(asm.R2, 16),
			asm.Mov.Reg(asm.R3, asm.R8),
			asm.Add.Imm(asm.R3, 8),
			asm.FnProbeReadUser.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R2, asm.R10, -32, asm.DWord),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.LoadMem(asm.R2, asm.R10, -24, asm.Half),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.LoadMem(asm.R2, asm.R10, -22, asm.Half),
			asm.JEq.Imm(asm.R2, 0xffff, "connect_v6_mapped"),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.LoadMem(asm.R2, asm.R10, -20, asm.Half),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.LoadMem(asm.R2, asm.R10, -18, asm.Byte),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.LoadMem(asm.R2, asm.R10, -17, asm.Byte),
			asm.JEq.Imm(asm.R2, 1, "exit"),
			asm.Ja.Label("reserve"),
			asm.LoadMem(asm.R2, asm.R10, -20, asm.Byte).WithSymbol("connect_v6_mapped"),
			asm.JEq.Imm(asm.R2, 127, "exit"),
			asm.Ja.Label("reserve"),
		)
	case RingEventNetBind:
		insns = append(insns,
			asm.LoadMem(asm.R8, asm.R7, 24, asm.DWord),
			asm.LoadMem(asm.R1, asm.R7, 32, asm.DWord),
			asm.LSh.Imm(asm.R1, 32),
			asm.ArSh.Imm(asm.R1, 32),
			asm.JSLT.Imm(asm.R1, 16, "exit"),
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(asm.R10, -16, asm.R0, asm.DWord),
			asm.StoreMem(asm.R10, -8, asm.R0, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, -16),
			asm.Mov.Imm(asm.R2, 16),
			asm.Mov.Reg(asm.R3, asm.R8),
			asm.FnProbeReadUser.Call(),
			asm.JNE.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R10, -16, asm.Half),
			asm.JNE.Imm(asm.R1, int32(AFInet), "check_v6"),
			asm.LoadMem(asm.R2, asm.R10, -14, asm.Half),
			asm.JEq.Imm(asm.R2, 0, "exit"),
			asm.Ja.Label("reserve"),
			asm.JNE.Imm(asm.R1, int32(AFInet6), "exit").WithSymbol("check_v6"),
			asm.LoadMem(asm.R2, asm.R7, 32, asm.DWord),
			asm.LSh.Imm(asm.R2, 32),
			asm.ArSh.Imm(asm.R2, 32),
			asm.JSLT.Imm(asm.R2, 28, "exit"),
			asm.LoadMem(asm.R2, asm.R10, -14, asm.Half),
			asm.JEq.Imm(asm.R2, 0, "exit"),
		)
	case RingEventPrivEsc:
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R7, 16, asm.DWord),
			asm.JNE.Imm(asm.R1, 0, "exit"),
			asm.FnGetCurrentUidGid.Call(),
			asm.LSh.Imm(asm.R0, 32),
			asm.RSh.Imm(asm.R0, 32),
			asm.JEq.Imm(asm.R0, 0, "exit"),
		)
	case RingEventFileOpen:
		insns = append(insns, asm.Mov.Imm(asm.R0, 0))
		for off := int16(-64); off < 0; off += 8 {
			insns = append(insns, asm.StoreMem(asm.R10, off, asm.R0, asm.DWord))
		}
		insns = append(insns,
			asm.LoadMem(asm.R3, asm.R7, 24, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, -64),
			asm.Mov.Imm(asm.R2, 64),
			asm.FnProbeReadUserStr.Call(),
			asm.JSLE.Imm(asm.R0, 1, "exit"),
		)
		insns = appendOpenFilterWithOptions(insns, canaries, extended)
	}
	reserveFailure := "exit"
	if kdropFD >= 0 {
		reserveFailure = "kdrop"
	}
	insns = append(insns,
		asm.LoadMapPtr(asm.R1, ringBufFD).WithSymbol("reserve"),
		asm.Mov.Imm(asm.R2, int32(RingRecordSize)),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnRingbufReserve.Call(),
		asm.JEq.Imm(asm.R0, 0, reserveFailure),
		asm.Mov.Reg(asm.R6, asm.R0),
		asm.StoreImm(asm.R6, 0, int64(eventType), asm.Word),
	)
	if eventType == RingEventFileOpen && extended {
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R7, 32, asm.DWord),
			asm.StoreMem(asm.R6, 4, asm.R1, asm.Word),
		)
	} else {
		insns = append(insns, asm.StoreImm(asm.R6, 4, 0, asm.Word))
	}
	insns = append(insns,
		asm.StoreMem(asm.R6, 8, asm.R9, asm.Word),
		asm.StoreImm(asm.R6, 12, 0, asm.Word),
	)
	if eventType == RingEventPrivEsc {
		insns = append(insns, asm.StoreImm(asm.R6, 16, 0, asm.Word))
	} else {
		insns = append(insns,
			asm.FnGetCurrentUidGid.Call(),
			asm.StoreMem(asm.R6, 16, asm.R0, asm.Word),
		)
	}
	insns = append(insns,
		asm.Mov.Imm(asm.R0, 0),
		asm.StoreImm(asm.R6, 20, 0, asm.Word),
	)
	end := int16(RingRecordSize)
	if eventType == RingEventFileOpen {
		end = 56
	}
	for off := int16(24); off < end; off += 8 {
		insns = append(insns, asm.StoreMem(asm.R6, off, asm.R0, asm.DWord))
	}
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Add.Imm(asm.R1, 40),
		asm.Mov.Imm(asm.R2, int32(RingCommLen)),
		asm.FnGetCurrentComm.Call(),
	)

	if eventType == RingEventFileOpen {
		for off := int16(0); off < 64; off += 8 {
			insns = append(insns,
				asm.LoadMem(asm.R1, asm.R10, off-64, asm.DWord),
				asm.StoreMem(asm.R6, 56+off, asm.R1, asm.DWord),
			)
		}
	}
	if eventType == RingEventNetConnect || eventType == RingEventNetBind {
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R10, -16, asm.Half),
			asm.StoreMem(asm.R6, 22, asm.R1, asm.Half),
			asm.JNE.Imm(asm.R1, int32(AFInet), "ipv6"),
			asm.LoadMem(asm.R2, asm.R10, -14, asm.Half),
			asm.HostTo(asm.BE, asm.R2, asm.Half),
			asm.StoreMem(asm.R6, 20, asm.R2, asm.Half),
			asm.LoadMem(asm.R2, asm.R10, -12, asm.Word),
			asm.StoreMem(asm.R6, 24, asm.R2, asm.Word),
			asm.Ja.Label("submit"),
			asm.JNE.Imm(asm.R1, int32(AFInet6), "discard").WithSymbol("ipv6"),
			asm.LoadMem(asm.R2, asm.R10, -14, asm.Half),
			asm.HostTo(asm.BE, asm.R2, asm.Half),
			asm.StoreMem(asm.R6, 20, asm.R2, asm.Half),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Add.Imm(asm.R1, 24),
			asm.Mov.Imm(asm.R2, 16),
			asm.Mov.Reg(asm.R3, asm.R8),
			asm.Add.Imm(asm.R3, 8),
			asm.FnProbeReadUser.Call(),
			asm.JNE.Imm(asm.R0, 0, "discard"),
		)
	}

	if eventType == RingEventNetConnect || eventType == RingEventNetBind {
		insns = append(insns,
			asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("submit"),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRingbufSubmit.Call(),
			asm.Ja.Label("exit"),
			asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("discard"),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRingbufDiscard.Call(),
		)
	} else {
		insns = append(insns,
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRingbufSubmit.Call(),
		)
	}
	if kdropFD >= 0 {
		insns = append(insns,
			asm.Ja.Label("exit"),
			asm.StoreImm(asm.R10, -72, 0, asm.Word).WithSymbol("kdrop"),
			asm.LoadMapPtr(asm.R1, kdropFD),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -72),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "exit"),
			asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
			asm.Add.Imm(asm.R1, 1),
			asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
		)
	}
	insns = append(insns,
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)

	return &ebpf.ProgramSpec{
		Name:         sanitizeProgramName(name),
		Type:         ebpf.TracePoint,
		License:      "Dual MIT/GPL",
		Instructions: insns,
	}
}

func sanitizeProgramName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 15 {
		out = out[:15]
	}
	if out == "" {
		out = "vf_probe"
	}
	return out
}

func appendOpenFilter(insns asm.Instructions, canaries []string) asm.Instructions {
	return appendOpenFilterWithOptions(insns, canaries, false)
}

func canaryBlocksPreloadWriteFilter(canaries []string) bool {
	const preload = "/etc/ld.so.preload"
	for _, raw := range canaries {
		c := cleanCanaryPath(raw)
		if c == "" {
			continue
		}
		if c == preload || strings.HasPrefix(preload, c+"/") {
			return true
		}
	}
	return false
}

type openPrefixRule struct {
	prefix string
	target string
}

func appendOpenFilterWithOptions(insns asm.Instructions, canaries []string, extended bool) asm.Instructions {
	// Forward relative traversal/sensitive paths and non-canonical absolute paths so userspace filepath.Clean sees them.
	insns = append(insns,
		asm.LoadMem(asm.R1, asm.R10, -64, asm.Byte),
		asm.JEq.Imm(asm.R1, '/', "scan0"),
		asm.JEq.Imm(asm.R1, '.', "reserve"),
	)
	relSensitive := []string{"etc/", "shadow", "opasswd", "docker.sock", "containerd.sock"}
	for i, p := range relSensitive {
		next := "rel" + strconv.Itoa(i+1)
		if i == len(relSensitive)-1 {
			next = "exit"
		}
		for j := 0; j < len(p); j += 2 {
			size, value := asm.Byte, int32(p[j])
			if j+1 < len(p) {
				size = asm.Half
				value = int32(binary.LittleEndian.Uint16([]byte(p[j : j+2])))
			}
			load := asm.LoadMem(asm.R1, asm.R10, int16(j-64), size)
			if j == 0 && i > 0 {
				load = load.WithSymbol("rel" + strconv.Itoa(i))
			}
			insns = append(insns, load, asm.JNE.Imm(asm.R1, value, next))
		}
		insns = append(insns, asm.Ja.Label("reserve"))
	}
	for i := 0; i < 62; i++ {
		load := asm.LoadMem(asm.R1, asm.R10, int16(i-64), asm.Byte).WithSymbol("scan" + strconv.Itoa(i))
		next := "open_prefixes"
		if i < 61 {
			next = "scan" + strconv.Itoa(i+1)
		}
		insns = append(insns,
			load,
			asm.JEq.Imm(asm.R1, 0, "open_prefixes"),
			asm.JNE.Imm(asm.R1, '/', next),
			asm.LoadMem(asm.R1, asm.R10, int16(i-63), asm.Byte),
			asm.JEq.Imm(asm.R1, '/', "reserve"),
			asm.JEq.Imm(asm.R1, '.', "reserve"),
		)
	}

	prefixes := openatAllowedPrefixes(canaries)
	preloadRule := openPrefixRule{prefix: "/etc/ld.so.preload\x00", target: "check_write"}
	injectPreload := extended && !canaryBlocksPreloadWriteFilter(canaries)
	rules := make([]openPrefixRule, 0, len(prefixes)+len(extendedOpenatPrefixes)+9)
	if prefixes[0] == "/" {
		if extended {
			for _, p := range extendedOpenatPrefixes {
				rules = append(rules, openPrefixRule{prefix: p, target: "reserve"})
			}
		}
		for _, noise := range []string{"/proc/", "/sys/", "/usr/", "/lib/", "/var/cache/", "/var/log/", "/dev/null"} {
			covered := false
			for _, p := range canaries {
				if strings.HasPrefix(p, noise) || strings.HasPrefix(noise, p) {
					covered = true
					break
				}
			}
			if !covered {
				rules = append(rules, openPrefixRule{prefix: noise, target: "exit"})
			}
		}
		if injectPreload {
			rules = append(rules, preloadRule)
		}
		rules = append(rules, openPrefixRule{prefix: "/", target: "reserve"})
	} else {
		if injectPreload {
			rules = append(rules, preloadRule)
		}
		for _, p := range prefixes {
			rules = append(rules, openPrefixRule{prefix: p, target: "reserve"})
		}
		if extended {
			for _, p := range extendedOpenatPrefixes {
				rules = append(rules, openPrefixRule{prefix: p, target: "reserve"})
			}
		}
	}
	// Supported Linux eBPF targets (amd64, arm64) are little-endian.
	for i, rule := range rules {
		next := "prefix" + strconv.Itoa(i+1)
		if i == len(rules)-1 {
			next = "exit"
		}
		for j := 0; j < len(rule.prefix); j += 2 {
			size, value := asm.Byte, int32(rule.prefix[j])
			if j+1 < len(rule.prefix) {
				size = asm.Half
				value = int32(binary.LittleEndian.Uint16([]byte(rule.prefix[j : j+2])))
			}
			load := asm.LoadMem(asm.R1, asm.R10, int16(j-64), size)
			if j == 0 {
				if i == 0 {
					load = load.WithSymbol("open_prefixes")
				} else {
					load = load.WithSymbol("prefix" + strconv.Itoa(i))
				}
			}
			insns = append(insns, load, asm.JNE.Imm(asm.R1, value, next))
		}
		insns = append(insns, asm.Ja.Label(rule.target))
	}
	if injectPreload {
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R7, 32, asm.DWord).WithSymbol("check_write"),
			asm.Mov.Reg(asm.R2, asm.R1),
			asm.And.Imm(asm.R2, int32(OpenFlagPath)),
			asm.JNE.Imm(asm.R2, 0, "exit"),
			asm.Mov.Reg(asm.R2, asm.R1),
			asm.And.Imm(asm.R2, int32(OpenFlagAccMode)),
			asm.JEq.Imm(asm.R2, int32(OpenFlagWrOnly), "reserve"),
			asm.JEq.Imm(asm.R2, int32(OpenFlagRdWr), "reserve"),
			asm.Mov.Reg(asm.R2, asm.R1),
			asm.And.Imm(asm.R2, int32(OpenFlagCreat|OpenFlagTrunc)),
			asm.JNE.Imm(asm.R2, 0, "reserve"),
			asm.Ja.Label("exit"),
		)
	}
	return insns
}
