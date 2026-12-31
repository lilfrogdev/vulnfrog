//go:build linux

package ebpf

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestBuildTracepointProgramSpecLinuxFilters(t *testing.T) {
	for _, et := range []uint32{RingEventExec, RingEventNetConnect, RingEventPrivEsc, RingEventFileOpen, RingEventNetBind} {
		spec := buildTracepointProgramSpec("vf_test_"+strconv.FormatUint(uint64(et), 10), 3, et, 4242, []string{"/opt/traps/canary"})
		if spec == nil || len(spec.Instructions) == 0 {
			t.Fatalf("eventType %d produced empty program spec", et)
		}
		hasReserve, hasExit := false, false
		for _, ins := range spec.Instructions {
			if ins.Symbol() == "reserve" {
				hasReserve = true
			}
			if ins.Symbol() == "exit" {
				hasExit = true
			}
		}
		if !hasReserve || !hasExit {
			t.Fatalf("eventType %d missing reserve/exit symbols (reserve=%v exit=%v)", et, hasReserve, hasExit)
		}
	}

	many := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		many = append(many, "/srv/c"+strconv.Itoa(i)+"/trap")
	}
	spec := buildTracepointProgramSpec("vf_open_many", 3, RingEventFileOpen, 4242, many)
	hasOpenPrefixes, hasRelCheck := false, false
	for _, ins := range spec.Instructions {
		if ins.Symbol() == "open_prefixes" {
			hasOpenPrefixes = true
		}
		if ins.Symbol() == "rel1" {
			hasRelCheck = true
		}
	}
	if !hasOpenPrefixes || !hasRelCheck {
		t.Fatalf("RingEventFileOpen spec missing open_prefixes=%v rel1=%v", hasOpenPrefixes, hasRelCheck)
	}
}

func hasInstructionSymbol(spec *ebpf.ProgramSpec, symbol string) bool {
	for _, ins := range spec.Instructions {
		if ins.Symbol() == symbol {
			return true
		}
	}
	return false
}

func hasOpenatFlagCapture(spec *ebpf.ProgramSpec) bool {
	insns := spec.Instructions
	for i := 0; i+1 < len(insns); i++ {
		load, store := insns[i], insns[i+1]
		if load.OpCode.Class() != asm.LdXClass || load.OpCode.Mode() != asm.MemMode ||
			load.OpCode.Size() != asm.DWord || load.Dst != asm.R1 || load.Src != asm.R7 || load.Offset != 32 {
			continue
		}
		if store.OpCode.Class() != asm.StXClass || store.OpCode.Mode() != asm.MemMode ||
			store.OpCode.Size() != asm.Word || store.Dst != asm.R6 || store.Src != asm.R1 || store.Offset != 4 {
			continue
		}
		return true
	}
	return false
}

func TestOpenFlagConstantsMatchUnix(t *testing.T) {
	cases := []struct {
		name string
		got  uint32
		want int
	}{
		{"O_ACCMODE", OpenFlagAccMode, unix.O_ACCMODE},
		{"O_WRONLY", OpenFlagWrOnly, unix.O_WRONLY},
		{"O_RDWR", OpenFlagRdWr, unix.O_RDWR},
		{"O_CREAT", OpenFlagCreat, unix.O_CREAT},
		{"O_TRUNC", OpenFlagTrunc, unix.O_TRUNC},
		{"O_PATH", OpenFlagPath, unix.O_PATH},
	}
	for _, tc := range cases {
		if tc.got != uint32(tc.want) {
			t.Errorf("%s = %#x, unix value = %#x", tc.name, tc.got, uint32(tc.want))
		}
	}
}

func instructionFingerprint(insns asm.Instructions) string {
	var b strings.Builder
	for _, ins := range insns {
		fmt.Fprintf(&b, "%v|%d|%d|%d|%d|%d|%s|%s\n", ins.OpCode, ins.Dst, ins.Src, ins.Offset, ins.Constant, int(ins.OpCode.Size()), ins.Symbol(), ins.Reference())
	}
	return b.String()
}

func parseOpenPrefixRules(insns asm.Instructions) []openPrefixRule {
	var rules []openPrefixRule
	for i := 0; i < len(insns); i++ {
		sym := insns[i].Symbol()
		if sym != "open_prefixes" && !strings.HasPrefix(sym, "prefix") {
			continue
		}
		var b strings.Builder
		j := i
		for ; j+1 < len(insns); j += 2 {
			load := insns[j]
			cmp := insns[j+1]
			if load.OpCode.Class() != asm.LdXClass || load.Dst != asm.R1 || load.Src != asm.R10 || cmp.OpCode.JumpOp() != asm.JNE {
				break
			}
			width := load.OpCode.Size().Sizeof()
			if width <= 0 {
				break
			}
			v := uint32(cmp.Constant)
			for k := 0; k < width; k++ {
				b.WriteByte(byte(v >> (8 * k)))
			}
		}
		if j >= len(insns) || insns[j].OpCode.JumpOp() != asm.Ja {
			continue
		}
		rules = append(rules, openPrefixRule{prefix: b.String(), target: insns[j].Reference()})
		i = j
	}
	return rules
}

func firstMatchingPrefixTarget(rules []openPrefixRule, path string) string {
	for _, rule := range rules {
		if strings.HasPrefix(path, rule.prefix) {
			return rule.target
		}
	}
	return ""
}

func distinctCanaries(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("/c%02d/trap", i))
	}
	return out
}

func TestBuildTracepointProgramSpecDefaultGoldenMatchesMain(t *testing.T) {
	cases := []struct {
		name       string
		eventType  uint32
		canaries   []string
		wantCount  int
		wantSHA256 string
	}{
		{"exec_nil", RingEventExec, nil, 40, "413c1846647a93398110be8281629d755697af763e202f35772808a5f46efbfd"},
		{"netconnect_nil", RingEventNetConnect, nil, 77, "6de5c5007d1c87f841c0a8b70b4d0f18001c9cfb31b662f9c9b5b68b5f3b6852"},
		{"privesc_nil", RingEventPrivEsc, nil, 45, "7100969d887d82f509815337d0a65eaeb6a4fb28af0041dbd5f4875faa9eeab3"},
		{"fileopen_nil", RingEventFileOpen, nil, 590, "1765c8e4b657b842559926b8245bf6b0a758bb6ed31bcde84acedf5ba29c140c"},
		{"fileopen_canary", RingEventFileOpen, []string{"/opt/traps/canary"}, 607, "397a626f12cda713633b73ac7ddc012847e2232ed77a494e2751c7522d3c46d0"},
		{"fileopen_many17", RingEventFileOpen, distinctCanaries(17), 555, "9c7ffe308d98d852efc46b12cdb0369650cf64802bba0c3a77e915cefa2cbf2b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			specs := []struct {
				label string
				spec  *ebpf.ProgramSpec
			}{
				{"extended_false", buildTracepointProgramSpecWithOptions("vf_golden", 3, tc.eventType, 4242, tc.canaries, false)},
				{"default_wrapper", buildTracepointProgramSpec("vf_golden", 3, tc.eventType, 4242, tc.canaries)},
			}
			for _, entry := range specs {
				if got := len(entry.spec.Instructions); got != tc.wantCount {
					t.Fatalf("%s instruction count = %d, want %d", entry.label, got, tc.wantCount)
				}
				sum := sha256.Sum256([]byte(instructionFingerprint(entry.spec.Instructions)))
				if got := hex.EncodeToString(sum[:]); got != tc.wantSHA256 {
					t.Fatalf("%s fingerprint = %s, want %s", entry.label, got, tc.wantSHA256)
				}
			}
		})
	}
}

func TestBuildTracepointProgramSpecAllMarshalCleanly(t *testing.T) {
	canarySets := [][]string{nil, {"/opt/traps/canary"}, {"/etc/ld.so.preload"}, distinctCanaries(17)}
	for _, extended := range []bool{false, true} {
		for _, def := range probeDefsFor(extended) {
			for i, canaries := range canarySets {
				spec := buildTracepointProgramSpecWithOptions(def.name, 3, def.eventType, 4242, canaries, extended)
				var buf bytes.Buffer
				if err := spec.Instructions.Marshal(&buf, binary.LittleEndian); err != nil {
					t.Fatalf("marshal %s extended=%v canaries[%d]: %v", def.name, extended, i, err)
				}
				if buf.Len() == 0 {
					t.Fatalf("marshal %s extended=%v canaries[%d]: empty bytecode", def.name, extended, i)
				}
			}
		}
	}
}

func TestBuildTracepointProgramSpecExtendedLeavesOtherEventsUnchanged(t *testing.T) {
	for _, et := range []uint32{RingEventExec, RingEventNetConnect, RingEventPrivEsc, RingEventNetBind} {
		plain := buildTracepointProgramSpecWithOptions("vf_plain", 3, et, 4242, nil, false)
		extended := buildTracepointProgramSpecWithOptions("vf_plain", 3, et, 4242, nil, true)
		if instructionFingerprint(plain.Instructions) != instructionFingerprint(extended.Instructions) {
			t.Fatalf("eventType %d changed when extended probes enabled", et)
		}
	}
}

func TestBuildTracepointProgramSpecNetBindAndConnect(t *testing.T) {
	for _, extended := range []bool{false, true} {
		connect := buildTracepointProgramSpecWithOptions("vf_net", 3, RingEventNetConnect, 4242, []string{"/opt/trap"}, extended)
		for _, sym := range []string{"reserve", "exit", "submit", "discard", "ipv6"} {
			if !hasInstructionSymbol(connect, sym) {
				t.Fatalf("RingEventNetConnect extended=%v missing symbol %q", extended, sym)
			}
		}
		if hasInstructionSymbol(connect, "check_v6") {
			t.Fatalf("RingEventNetConnect extended=%v unexpectedly emitted check_v6", extended)
		}
		for _, ins := range connect.Instructions {
			if ins.OpCode.JumpOp() == asm.JSLT {
				t.Fatalf("RingEventNetConnect extended=%v unexpectedly emitted addrlen check", extended)
			}
		}

		bind := buildTracepointProgramSpecWithOptions("vf_net", 3, RingEventNetBind, 4242, []string{"/opt/trap"}, extended)
		for _, sym := range []string{"reserve", "exit", "submit", "discard", "ipv6", "check_v6"} {
			if !hasInstructionSymbol(bind, sym) {
				t.Fatalf("RingEventNetBind extended=%v missing symbol %q", extended, sym)
			}
		}
		has16, has28 := false, false
		for _, ins := range bind.Instructions {
			if ins.OpCode.JumpOp() == asm.JSLT {
				switch ins.Constant {
				case 16:
					has16 = true
				case 28:
					has28 = true
				}
			}
		}
		if !has16 || !has28 {
			t.Fatalf("RingEventNetBind extended=%v missing addrlen checks (16=%v 28=%v)", extended, has16, has28)
		}
	}
	bind := buildTracepointProgramSpec("vf_bind", 3, RingEventNetBind, 0, nil)
	if !hasInstructionSymbol(bind, "check_v6") {
		t.Fatal("RingEventNetBind missing IPv6 addrlen check label")
	}
}

func TestOpenatExtendedPrefixesWithCanaryCounts(t *testing.T) {
	extendedPaths := []string{
		"/proc/1/ns/mnt",
		"/proc/1/root/bin/sh",
		"/proc/sys/kernel/core_pattern",
		"/sys/kernel/uevent_helper",
		"/sys/fs/cgroup/release_agent",
	}
	preloadRule := openPrefixRule{prefix: "/etc/ld.so.preload\x00", target: "check_write"}
	for _, extended := range []bool{false, true} {
		for _, count := range []int{0, 16, 17} {
			spec := buildTracepointProgramSpecWithOptions("vf_open", 3, RingEventFileOpen, 4242, distinctCanaries(count), extended)
			rules := parseOpenPrefixRules(spec.Instructions)
			if len(rules) == 0 {
				t.Fatalf("extended=%v count=%d parsed no prefix rules", extended, count)
			}
			targets := make(map[string]string, len(rules))
			index := make(map[string]int, len(rules))
			preloadPresent := false
			hasCheckWriteRule := false
			for i, rule := range rules {
				if _, exists := targets[rule.prefix]; !exists {
					targets[rule.prefix] = rule.target
					index[rule.prefix] = i
				}
				if rule == preloadRule {
					preloadPresent = true
				}
				if rule.target == "check_write" {
					hasCheckWriteRule = true
					if rule != preloadRule {
						t.Fatalf("extended=%v count=%d unexpected check_write prefix %q", extended, count, rule.prefix)
					}
				}
			}
			if extended {
				if !preloadPresent || !hasCheckWriteRule {
					t.Fatalf("extended=true count=%d missing preload check_write rule", count)
				}
				if !hasInstructionSymbol(spec, "check_write") {
					t.Fatalf("extended=true count=%d missing check_write block", count)
				}
				if !hasOpenatFlagCapture(spec) {
					t.Fatalf("extended=true count=%d missing openat flags capture into RingRecord", count)
				}
			} else {
				if preloadPresent || hasCheckWriteRule {
					t.Fatalf("extended=false count=%d unexpectedly includes preload write filter", count)
				}
				if hasInstructionSymbol(spec, "check_write") {
					t.Fatalf("extended=false count=%d unexpectedly includes check_write block", count)
				}
				if hasOpenatFlagCapture(spec) {
					t.Fatalf("extended=false count=%d unexpectedly captures openat flags", count)
				}
			}
			for _, p := range extendedOpenatPrefixes {
				_, present := index[p]
				if extended {
					if !present {
						t.Fatalf("extended=%v count=%d missing prefix %q", extended, count, p)
					}
					if targets[p] != "reserve" {
						t.Fatalf("extended=%v count=%d prefix %q target=%q, want reserve", extended, count, p, targets[p])
					}
				} else if present {
					t.Fatalf("extended=false count=%d unexpectedly includes prefix %q", count, p)
				}
			}
			if count < 17 {
				if targets["/etc/"] != "reserve" {
					t.Fatalf("extended=%v count=%d missing base /etc/ prefix", extended, count)
				}
				for _, rule := range rules {
					if rule.target == "reserve" {
						continue
					}
					if extended && rule == preloadRule {
						continue
					}
					t.Fatalf("extended=%v count=%d unexpected non-reserve prefix %q target %q", extended, count, rule.prefix, rule.target)
				}
				if extended {
					if index[preloadRule.prefix] >= index["/etc/"] {
						t.Fatalf("extended=true count=%d preload rule must precede /etc/", count)
					}
				}
				if got := firstMatchingPrefixTarget(rules, "/etc/ld.so.preload.backup\x00"); got != "reserve" {
					t.Fatalf("extended=%v count=%d /etc/ld.so.preload.backup matched %q, want reserve", extended, count, got)
				}
				wantPreload := "reserve"
				if extended {
					wantPreload = "check_write"
				}
				if got := firstMatchingPrefixTarget(rules, "/etc/ld.so.preload\x00"); got != wantPreload {
					t.Fatalf("extended=%v count=%d /etc/ld.so.preload matched %q, want %s", extended, count, got, wantPreload)
				}
				continue
			}
			if targets["/"] != "reserve" || targets["/proc/"] != "exit" || targets["/sys/"] != "exit" {
				t.Fatalf("extended=%v count=%d unexpected fallback targets: / = %q /proc/ = %q /sys/ = %q",
					extended, count, targets["/"], targets["/proc/"], targets["/sys/"])
			}
			if extended {
				if index[preloadRule.prefix] >= index["/"] {
					t.Fatalf("extended=true count=%d preload rule must precede / fallback", count)
				}
				for _, rule := range rules {
					switch rule.target {
					case "reserve":
					case "exit":
					case "check_write":
						if rule != preloadRule {
							t.Fatalf("extended=true count=%d unexpected check_write rule %q", count, rule.prefix)
						}
					default:
						t.Fatalf("extended=true count=%d unexpected target %q for %q", count, rule.target, rule.prefix)
					}
				}
				procIdx, sysIdx := index["/proc/"], index["/sys/"]
				for _, p := range extendedOpenatPrefixes {
					if index[p] >= procIdx || index[p] >= sysIdx {
						t.Fatalf("extended prefix %q (index %d) must precede /proc/ (%d) and /sys/ (%d)", p, index[p], procIdx, sysIdx)
					}
				}
				for _, p := range extendedPaths {
					if got := firstMatchingPrefixTarget(rules, p+"\x00"); got != "reserve" {
						t.Fatalf("extended path %q matched target %q, want reserve", p, got)
					}
				}
				if got := firstMatchingPrefixTarget(rules, "/etc/ld.so.preload.backup\x00"); got != "reserve" {
					t.Fatalf("extended=true count=%d /etc/ld.so.preload.backup matched %q, want reserve", count, got)
				}
				if got := firstMatchingPrefixTarget(rules, "/etc/ld.so.preload\x00"); got != "check_write" {
					t.Fatalf("extended=true count=%d /etc/ld.so.preload matched %q, want check_write", count, got)
				}
			} else {
				for _, rule := range rules {
					if rule.target == "exit" || rule.target == "reserve" {
						continue
					}
					t.Fatalf("extended=false count=%d unexpected target %q for %q", count, rule.target, rule.prefix)
				}
				for _, p := range extendedPaths {
					if got := firstMatchingPrefixTarget(rules, p+"\x00"); got != "exit" {
						t.Fatalf("default fallback path %q matched target %q, want exit", p, got)
					}
				}
			}
		}
	}

	for _, canary := range []string{"/etc/ld.so.preload", "/etc"} {
		spec := buildTracepointProgramSpecWithOptions("vf_open", 3, RingEventFileOpen, 4242, []string{canary}, true)
		rules := parseOpenPrefixRules(spec.Instructions)
		for i, rule := range rules {
			if rule.target == "check_write" || rule.prefix == preloadRule.prefix {
				t.Fatalf("canary %q unexpectedly emitted preload rule %+v at index %d", canary, rule, i)
			}
		}
		if hasInstructionSymbol(spec, "check_write") {
			t.Fatalf("canary %q unexpectedly emitted check_write block", canary)
		}
		if got := firstMatchingPrefixTarget(rules, "/etc/ld.so.preload\x00"); got != "reserve" {
			t.Fatalf("canary %q route /etc/ld.so.preload to %q, want reserve", canary, got)
		}
	}
}

func interpretCheckWriteTarget(t *testing.T, insns asm.Instructions, flags uint32) string {
	t.Helper()
	symbols, err := insns.SymbolOffsets()
	if err != nil {
		t.Fatalf("symbol offsets: %v", err)
	}
	pc, ok := symbols["check_write"]
	if !ok {
		t.Fatal("missing check_write symbol")
	}
	regs := make(map[asm.Register]uint64)
	jumpTarget := func(ins asm.Instruction) string {
		ref := ins.Reference()
		if ref == "" {
			t.Fatalf("jump without reference: %v", ins)
		}
		if _, ok := symbols[ref]; !ok {
			t.Fatalf("jump references unknown symbol %q", ref)
		}
		return ref
	}
	for steps := 0; steps < 64; steps++ {
		if pc < 0 || pc >= len(insns) {
			t.Fatalf("pc %d out of range", pc)
		}
		ins := insns[pc]
		switch cls := ins.OpCode.Class(); cls {
		case asm.LdXClass:
			if ins.OpCode.Mode() != asm.MemMode || ins.Dst != asm.R1 || ins.Src != asm.R7 || ins.Offset != 32 {
				t.Fatalf("unexpected load at pc %d: %v", pc, ins)
			}
			regs[ins.Dst] = uint64(flags)
			pc++
		case asm.ALU64Class, asm.ALUClass:
			var src uint64
			if ins.OpCode.Source() == asm.RegSource {
				src = regs[ins.Src]
			} else {
				src = uint64(ins.Constant)
			}
			switch op := ins.OpCode.ALUOp(); op {
			case asm.Mov:
				regs[ins.Dst] = src
			case asm.And:
				regs[ins.Dst] &= src
			default:
				t.Fatalf("unsupported ALU op %v at pc %d", op, pc)
			}
			if cls == asm.ALUClass {
				regs[ins.Dst] &= 0xffffffff
			}
			pc++
		case asm.JumpClass:
			op := ins.OpCode.JumpOp()
			if op == asm.Ja {
				return jumpTarget(ins)
			}
			var rhs uint64
			if ins.OpCode.Source() == asm.RegSource {
				rhs = regs[ins.Src]
			} else {
				rhs = uint64(ins.Constant)
			}
			lhs := regs[ins.Dst]
			taken := false
			switch op {
			case asm.JEq:
				taken = lhs == rhs
			case asm.JNE:
				taken = lhs != rhs
			case asm.JGT:
				taken = lhs > rhs
			case asm.JGE:
				taken = lhs >= rhs
			case asm.JLT:
				taken = lhs < rhs
			case asm.JLE:
				taken = lhs <= rhs
			default:
				t.Fatalf("unsupported jump op %v at pc %d", op, pc)
			}
			if taken {
				return jumpTarget(ins)
			}
			pc++
		default:
			t.Fatalf("unsupported class %v at pc %d: %v", cls, pc, ins)
		}
	}
	t.Fatal("check_write interpreter exceeded step limit")
	return ""
}

func TestExtendedOpenatCheckWriteBytecode(t *testing.T) {
	spec := buildTracepointProgramSpecWithOptions("vf_check_write", 3, RingEventFileOpen, 4242, nil, true)
	cases := []struct {
		name  string
		flags uint32
		want  string
	}{
		{"O_RDONLY", 0, "exit"},
		{"O_WRONLY", unix.O_WRONLY, "reserve"},
		{"O_RDWR", unix.O_RDWR, "reserve"},
		{"O_CREAT", unix.O_CREAT, "reserve"},
		{"O_TRUNC", unix.O_TRUNC, "reserve"},
		{"O_PATH", unix.O_PATH, "exit"},
		{"O_PATH|O_WRONLY", unix.O_PATH | unix.O_WRONLY, "exit"},
		{"O_ACCMODE", unix.O_ACCMODE, "exit"},
	}
	for _, tc := range cases {
		if got := interpretCheckWriteTarget(t, spec.Instructions, tc.flags); got != tc.want {
			t.Errorf("%s flags=%#x target=%q, want %q", tc.name, tc.flags, got, tc.want)
		}
	}
}

func TestProbeDefsForExtendedProbes(t *testing.T) {
	defaultDefs := probeDefsFor(false)
	for _, def := range defaultDefs {
		if def.name == "sys_enter_bind" {
			t.Fatal("default probeDefsFor must not include sys_enter_bind")
		}
	}
	extendedDefs := probeDefsFor(true)
	if len(extendedDefs) != len(defaultDefs)+1 {
		t.Fatalf("extended defs = %d, want %d", len(extendedDefs), len(defaultDefs)+1)
	}
	found := false
	for _, def := range extendedDefs {
		if def.name == "sys_enter_bind" {
			found = true
			if def.group != "syscalls" || def.eventType != RingEventNetBind {
				t.Fatalf("unexpected bind probe def: %+v", def)
			}
		}
	}
	if !found {
		t.Fatal("extended probeDefsFor missing sys_enter_bind")
	}
	for _, def := range probeDefs {
		if def.name == "sys_enter_bind" {
			t.Fatal("global probeDefs was mutated")
		}
	}
}

func TestSecurityRelevantPathExtendedMarkers(t *testing.T) {
	for _, path := range []string{
		"/sys/fs/cgroup/release_agent",
		"/sys/fs/cgroup/notify_on_release",
		"/proc/1/ns/mnt",
		"/proc/1/root/etc/passwd",
		"/proc/sys/kernel/core_pattern",
		"/sys/kernel/uevent_helper",
	} {
		if !securityRelevantPath(path) {
			t.Errorf("securityRelevantPath(%q) = false, want true", path)
		}
	}
	if securityRelevantPath("/tmp/benign.txt") {
		t.Error("securityRelevantPath matched benign path")
	}
}

func TestSecurityRelevantOpenEvent(t *testing.T) {
	writeFlags := OpenFlagWrOnly | OpenFlagCreat
	cases := []struct {
		name     string
		path     string
		flags    uint32
		extended bool
		want     bool
	}{
		{"security relevant path", "/proc/1/ns/mnt", 0, false, true},
		{"preload write extended", "/etc/ld.so.preload", writeFlags, true, true},
		{"preload read extended", "/etc/ld.so.preload", 0, true, false},
		{"preload write not extended", "/etc/ld.so.preload", writeFlags, false, false},
		{"preload O_PATH", "/etc/ld.so.preload", OpenFlagWrOnly | OpenFlagPath, true, false},
		{"cron write extended", "/etc/cron.d/job", writeFlags, true, true},
		{"cron read extended", "/etc/cron.d/job", 0, true, false},
		{"rc.local write extended", "/etc/rc.local", OpenFlagRdWr, true, true},
		{"systemd write extended", "/etc/systemd/system/x.service", writeFlags, true, true},
		{"benign write extended", "/tmp/file", writeFlags, true, false},
		{"relative preload", "etc/ld.so.preload", writeFlags, true, false},
	}
	for _, tc := range cases {
		if got := securityRelevantOpenEvent(tc.path, tc.flags, tc.extended); got != tc.want {
			t.Errorf("%s: securityRelevantOpenEvent(%q, %#x, %v) = %v, want %v", tc.name, tc.path, tc.flags, tc.extended, got, tc.want)
		}
	}
}

func tracepointFieldOffset(format, field string) (int, bool) {
	for _, line := range strings.Split(format, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "field:") || !strings.Contains(line, " "+field+";") {
			continue
		}
		idx := strings.Index(line, "offset:")
		if idx < 0 {
			continue
		}
		rest := line[idx+len("offset:"):]
		if end := strings.IndexByte(rest, ';'); end >= 0 {
			rest = rest[:end]
		}
		v, err := strconv.Atoi(strings.TrimSpace(rest))
		if err == nil {
			return v, true
		}
	}
	return 0, false
}

func TestParseOnlineCPUs(t *testing.T) {
	valid := []struct {
		raw  string
		want []int
	}{
		{"0\n", []int{0}},
		{"0-3", []int{0, 1, 2, 3}},
		{"0,2-4,7\n", []int{0, 2, 3, 4, 7}},
		{"2-3,0-1,2", []int{0, 1, 2, 3}},
	}
	for _, tc := range valid {
		got, err := parseOnlineCPUs(tc.raw)
		if err != nil {
			t.Fatalf("parseOnlineCPUs(%q) unexpected error: %v", tc.raw, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("parseOnlineCPUs(%q) = %v, want %v", tc.raw, got, tc.want)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("parseOnlineCPUs(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		}
	}
	for _, bad := range []string{"", " ", " 0\n", "0 \n", "0\n\n", "00", "01", "-0", "+0", "+1", "-1", "0--0", "0-+2", "0 - 2", "0, 1-2\n", "0-1 ,2\n", "0-1,\t2-3\n", "0-1,\n2-3\n", "0-1-2", "3-1", "0,,2", "abc", "0-70000"} {
		if got, err := parseOnlineCPUs(bad); err == nil {
			t.Fatalf("parseOnlineCPUs(%q) = %v, want error", bad, got)
		}
	}
}

func TestReadOnlineCPUsFailClosed(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "online")
	if err := os.WriteFile(validPath, []byte("0,2-3\n"), 0o600); err != nil {
		t.Fatalf("write valid online file: %v", err)
	}
	got, err := readOnlineCPUs(validPath)
	if err != nil {
		t.Fatalf("readOnlineCPUs(valid) unexpected error: %v", err)
	}
	want := []int{0, 2, 3}
	if len(got) != len(want) || got[0] != 0 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("readOnlineCPUs(valid) = %v, want %v", got, want)
	}

	if _, err := readOnlineCPUs(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("readOnlineCPUs(missing) succeeded, want error")
	}
	for name, content := range map[string]string{"empty": "", "malformed": "3-1\n"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s file: %v", name, err)
		}
		if _, err := readOnlineCPUs(p); err == nil {
			t.Fatalf("readOnlineCPUs(%s) succeeded, want error", name)
		}
	}
}

func allowedGateCPUs() ([]int, error) {
	const maxCPUs = 65536
	var (
		set   unix.CPUSetDynamic
		limit int
		err   error
	)
	for size := 1024; size <= maxCPUs; size *= 2 {
		set = unix.NewCPUSet(size)
		err = unix.SchedGetaffinityDynamic(0, set)
		if err == nil {
			limit = size
			break
		}
		if !errors.Is(err, unix.EINVAL) {
			return nil, fmt.Errorf("sched_getaffinity: %w", err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sched_getaffinity (up to %d CPUs): %w", maxCPUs, err)
	}
	var allowed []int
	for cpu := 0; cpu < limit; cpu++ {
		if set.IsSet(cpu) {
			allowed = append(allowed, cpu)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("sched_getaffinity returned empty CPU set")
	}
	if len(allowed) == 1 {
		return allowed, nil
	}
	return []int{allowed[0], allowed[len(allowed)-1]}, nil
}

func TestExtendedOpenatRealKernelGate(t *testing.T) {
	if os.Getenv("VULNFROG_EBPF_KERNEL_TEST") != "1" {
		t.Skip("set VULNFROG_EBPF_KERNEL_TEST=1 to run real-kernel eBPF openat probe gate")
	}
	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		t.Skipf("unsupported architecture %s for sys_enter_openat flags offset check", runtime.GOARCH)
	}
	formatPath := "/sys/kernel/tracing/events/syscalls/sys_enter_openat/format"
	format, err := os.ReadFile(formatPath)
	if err != nil {
		formatPath = "/sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format"
		format, err = os.ReadFile(formatPath)
	}
	if err != nil {
		t.Fatalf("read sys_enter_openat tracepoint format: %v", err)
	}
	filenameOffset, ok := tracepointFieldOffset(string(format), "filename")
	if !ok {
		t.Fatalf("filename field not found in %s:\n%s", formatPath, string(format))
	}
	if filenameOffset != 24 {
		t.Fatalf("sys_enter_openat filename offset = %d, want 24\n%s", filenameOffset, string(format))
	}
	offset, ok := tracepointFieldOffset(string(format), "flags")
	if !ok {
		t.Fatalf("flags field not found in %s:\n%s", formatPath, string(format))
	}
	if offset != 32 {
		t.Fatalf("sys_enter_openat flags offset = %d, want 32\n%s", offset, string(format))
	}

	_ = rlimit.RemoveMemlock()
	rbMap, err := ebpf.NewMap(newRingBufMapSpec())
	if err != nil {
		t.Fatalf("create ring buffer map: %v", err)
	}
	defer rbMap.Close()

	var (
		progs []*ebpf.Program
		links []io.Closer
	)
	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
		for _, p := range progs {
			_ = p.Close()
		}
	}()
	selfPID := uint32(os.Getpid())
	for _, def := range probeDefsFor(true) {
		spec := buildTracepointProgramSpecWithOptions(def.name, rbMap.FD(), def.eventType, selfPID, nil, true)
		prog, err := ebpf.NewProgram(spec)
		if err != nil {
			t.Fatalf("load %s/%s: %v", def.group, def.name, err)
		}
		progs = append(progs, prog)
		l, err := attachTracepoint(def.group, def.name, prog)
		if err != nil {
			t.Fatalf("attach %s/%s: %v", def.group, def.name, err)
		}
		links = append(links, l)
	}
	reader, err := ringbuf.NewReader(rbMap)
	if err != nil {
		t.Fatalf("open ring buffer reader: %v", err)
	}

	var (
		mu              sync.Mutex
		totalEvents     int
		decodeErrs      int
		byKind          = map[string]int{}
		trackedTargets  = map[string]bool{}
		targetEvents    = map[string][]models.RuntimeEvent{}
		childEvents     []models.RuntimeEvent
		fileOpenSamples []string
		flushedSeq      uint64
		readErr         error
		childPID        uint32
		readerWG        sync.WaitGroup
	)
	wakeCh := make(chan struct{}, 1)
	notify := func() {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}

	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		var rec ringbuf.Record
		for {
			if err := reader.ReadInto(&rec); err != nil {
				if errors.Is(err, ringbuf.ErrFlushed) {
					mu.Lock()
					flushedSeq++
					mu.Unlock()
					notify()
					continue
				}
				if !errors.Is(err, ringbuf.ErrClosed) {
					mu.Lock()
					readErr = err
					mu.Unlock()
					notify()
				}
				return
			}
			evt, err := DecodeRingRecord(rec.RawSample)
			if err != nil {
				mu.Lock()
				decodeErrs++
				mu.Unlock()
				continue
			}
			mu.Lock()
			totalEvents++
			byKind[evt.Kind]++
			if evt.Kind == models.RuntimeKindFileOpen && trackedTargets[evt.FilePath] {
				targetEvents[evt.FilePath] = append(targetEvents[evt.FilePath], evt)
				notify()
			}
			if childPID != 0 && evt.PID == childPID && len(childEvents) < 16 {
				childEvents = append(childEvents, evt)
			}
			if evt.Kind == models.RuntimeKindFileOpen && len(fileOpenSamples) < 10 {
				fileOpenSamples = append(fileOpenSamples, fmt.Sprintf("pid=%d path=%q flags=%#x comm=%q", evt.PID, evt.FilePath, evt.OpenFlags, evt.Comm))
			}
			mu.Unlock()
		}
	}()
	defer func() {
		_ = reader.Close()
		readerWG.Wait()
	}()

	flushAndDrain := func(timer *time.Timer) {
		mu.Lock()
		before := flushedSeq
		mu.Unlock()
		if err := reader.Flush(); err != nil {
			t.Fatalf("flush ring buffer: %v", err)
		}
		for {
			mu.Lock()
			done := flushedSeq > before
			err := readErr
			mu.Unlock()
			if err != nil {
				t.Fatalf("read ring buffer during flush: %v", err)
			}
			if done {
				return
			}
			select {
			case <-wakeCh:
			case <-timer.C:
				t.Fatal("timed out waiting for ring buffer flush")
			}
		}
	}

	gateCPUs, err := allowedGateCPUs()
	if err != nil {
		t.Fatalf("discover allowed gate CPUs: %v", err)
	}
	expected := make(map[string]uint32, len(gateCPUs))
	for _, cpu := range gateCPUs {
		target := fmt.Sprintf("/tmp/vf-openat-gate-%d-c%d-%d", os.Getpid(), cpu, time.Now().UnixNano())
		defer os.Remove(target)

		mu.Lock()
		trackedTargets[target] = true
		childEvents = nil
		childPID = 0
		mu.Unlock()

		cmd := exec.Command(os.Args[0], "-test.run=^TestExtendedOpenatRealKernelGateChild$", "-test.count=1")
		cmd.Env = append(os.Environ(),
			"VULNFROG_EBPF_KERNEL_GATE_PATH="+target,
			"VULNFROG_EBPF_KERNEL_GATE_CPU="+strconv.Itoa(cpu),
		)
		var childOut bytes.Buffer
		cmd.Stdout = &childOut
		cmd.Stderr = &childOut
		if err := cmd.Start(); err != nil {
			t.Fatalf("cpu %d: start child openat process: %v", cpu, err)
		}
		pid := uint32(cmd.Process.Pid)
		expected[target] = pid
		mu.Lock()
		childPID = pid
		mu.Unlock()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("cpu %d: child openat process failed: %v\n%s", cpu, err, childOut.String())
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("cpu %d: child openat process did not create %s: %v\n%s", cpu, target, err, childOut.String())
		}

		timer := time.NewTimer(5 * time.Second)
		matched := false
		for !matched {
			mu.Lock()
			matchCount := 0
			for _, evt := range targetEvents[target] {
				if evt.PID == pid {
					matchCount++
				}
			}
			err := readErr
			mu.Unlock()
			if err != nil {
				timer.Stop()
				t.Fatalf("cpu %d: read ring buffer: %v", cpu, err)
			}
			if matchCount > 0 {
				flushAndDrain(timer)
				mu.Lock()
				var matches []models.RuntimeEvent
				for _, evt := range targetEvents[target] {
					if evt.PID == pid {
						matches = append(matches, evt)
					}
				}
				mu.Unlock()
				if len(matches) != 1 {
					timer.Stop()
					t.Fatalf("cpu %d: captured %d openat events for pid %d target %s, want 1", cpu, len(matches), pid, target)
				}
				want := uint32(unix.O_WRONLY | unix.O_CREAT)
				if matches[0].OpenFlags&want != want {
					timer.Stop()
					t.Fatalf("cpu %d: captured OpenFlags = %#x, want bits %#x", cpu, matches[0].OpenFlags, want)
				}
				matched = true
				break
			}
			select {
			case <-wakeCh:
			case <-timer.C:
				kernelRaw, _ := os.ReadFile("/proc/sys/kernel/osrelease")
				cpus, cpusErr := onlineCPUs()
				mu.Lock()
				tot := totalEvents
				decErrs := decodeErrs
				kinds := make(map[string]int, len(byKind))
				for k, v := range byKind {
					kinds[k] = v
				}
				tgtCount := len(targetEvents[target])
				childSamples := make([]string, 0, len(childEvents))
				for _, ce := range childEvents {
					childSamples = append(childSamples, fmt.Sprintf("kind=%s path=%q flags=%#x comm=%q", ce.Kind, ce.FilePath, ce.OpenFlags, ce.Comm))
				}
				openSamples := append([]string(nil), fileOpenSamples...)
				mu.Unlock()
				t.Fatalf(
					"cpu %d: timed out waiting for child pid %d openat event for %s (arch=%s kernel=%q pageSize=%d onlineCPUs=%v onlineCPUsErr=%v totalEvents=%d decodeErrs=%d byKind=%v targetEvents=%d childEvents=%v fileOpenSamples=%v childOut=%q)\nformat:\n%s",
					cpu,
					pid,
					target,
					runtime.GOARCH,
					strings.TrimSpace(string(kernelRaw)),
					os.Getpagesize(),
					cpus,
					cpusErr,
					tot,
					decErrs,
					kinds,
					tgtCount,
					childSamples,
					openSamples,
					strings.TrimSpace(childOut.String()),
					strings.TrimSpace(string(format)),
				)
			}
		}
		timer.Stop()
	}

	finalTimer := time.NewTimer(5 * time.Second)
	flushAndDrain(finalTimer)
	finalTimer.Stop()

	mu.Lock()
	var dupMsg string
	for target, pid := range expected {
		count := 0
		for _, evt := range targetEvents[target] {
			if evt.PID == pid {
				count++
			}
		}
		if count != 1 {
			dupMsg = fmt.Sprintf("captured %d openat events for pid %d target %s, want 1", count, pid, target)
			break
		}
	}
	mu.Unlock()
	if dupMsg != "" {
		t.Fatal(dupMsg)
	}
}

func TestExtendedOpenatRealKernelGateChild(t *testing.T) {
	target := os.Getenv("VULNFROG_EBPF_KERNEL_GATE_PATH")
	if target == "" {
		t.Skip("helper process for TestExtendedOpenatRealKernelGate")
	}
	rawCPU := os.Getenv("VULNFROG_EBPF_KERNEL_GATE_CPU")
	cpu, err := strconv.Atoi(rawCPU)
	if err != nil || cpu < 0 || cpu >= 65536 {
		t.Fatalf("invalid VULNFROG_EBPF_KERNEL_GATE_CPU=%q", rawCPU)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	set := unix.NewCPUSet(max(1024, cpu+1))
	set.Set(cpu)
	if err := unix.SchedSetaffinityDynamic(0, set); err != nil {
		t.Fatalf("pin child to cpu %d: %v", cpu, err)
	}
	fd, err := unix.Open(target, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open %s: %v", target, err)
	}
	_ = unix.Close(fd)
}
