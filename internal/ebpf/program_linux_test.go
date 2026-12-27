//go:build linux

package ebpf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
		{"fileopen_nil", RingEventFileOpen, nil, 589, "7c16ee15d966d6234133f7f12970128260574e30b24566e1b8a037534224757f"},
		{"fileopen_canary", RingEventFileOpen, []string{"/opt/traps/canary"}, 606, "0a804f0c216f7a15d49acdfeb0f88feff0fe301f89ada018cb995e5b4ae85285"},
		{"fileopen_many17", RingEventFileOpen, distinctCanaries(17), 554, "03d98249d432679162b4f9eb32eb5bb7e43007e94106e7114921f8d96133b245"},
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
	for _, extended := range []bool{false, true} {
		for _, count := range []int{0, 16, 17} {
			spec := buildTracepointProgramSpecWithOptions("vf_open", 3, RingEventFileOpen, 4242, distinctCanaries(count), extended)
			rules := parseOpenPrefixRules(spec.Instructions)
			if len(rules) == 0 {
				t.Fatalf("extended=%v count=%d parsed no prefix rules", extended, count)
			}
			targets := make(map[string]string, len(rules))
			index := make(map[string]int, len(rules))
			for i, rule := range rules {
				if _, exists := targets[rule.prefix]; !exists {
					targets[rule.prefix] = rule.target
					index[rule.prefix] = i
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
					if rule.target != "reserve" {
						t.Fatalf("extended=%v count=%d unexpected non-reserve prefix %q target %q", extended, count, rule.prefix, rule.target)
					}
				}
				continue
			}
			if targets["/"] != "reserve" || targets["/proc/"] != "exit" || targets["/sys/"] != "exit" {
				t.Fatalf("extended=%v count=%d unexpected fallback targets: / = %q /proc/ = %q /sys/ = %q",
					extended, count, targets["/"], targets["/proc/"], targets["/sys/"])
			}
			if extended {
				procIdx, sysIdx := index["/proc/"], index["/sys/"]
				for _, p := range extendedOpenatPrefixes {
					if index[p] >= procIdx || index[p] >= sysIdx {
						t.Fatalf("extended prefix %q (index %d) must precede /proc/ (%d) and /sys/ (%d)", p, index[p], procIdx, sysIdx)
					}
				}
				for _, p := range extendedPaths {
					if got := firstMatchingPrefixTarget(rules, p); got != "reserve" {
						t.Fatalf("extended path %q matched target %q, want reserve", p, got)
					}
				}
			} else {
				for _, p := range extendedPaths {
					if got := firstMatchingPrefixTarget(rules, p); got != "exit" {
						t.Fatalf("default fallback path %q matched target %q, want exit", p, got)
					}
				}
			}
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
