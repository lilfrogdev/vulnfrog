//go:build linux

package ebpf

import (
	"strconv"
	"testing"
)

func TestBuildTracepointProgramSpecLinuxFilters(t *testing.T) {
	for _, et := range []uint32{RingEventExec, RingEventNetConnect, RingEventPrivEsc, RingEventFileOpen} {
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
