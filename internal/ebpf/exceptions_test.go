package ebpf

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestExceptionValidationAndMatching(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.FixedZone("local", -8*3600))
	hours := 2
	exp := now.Add(2 * time.Hour)
	uid := uint32(0)
	raw := models.RuntimeException{
		RuleID: " RUNTIME-MEMFD-EXEC ", Reason: " maintenance ", ExeGlob: " /dev/shm/hstgr.*/f ",
		ParentExe: " /usr/sbin/qemu-ga ", CgroupUnit: " qemu-guest-agent.service ", UID: &uid,
		ArgsExact: " check status ", ExpiresAt: &exp, HostIDs: []string{" h ", "h", "h2"},
		HostTags: map[string]string{" role ": " kvm ", "present": ""},
	}
	exceptions, err := ValidateRuntimeExceptions([]models.RuntimeException{raw}, &hours, now)
	if err != nil {
		t.Fatal(err)
	}
	ex := exceptions[0]
	if !strings.HasPrefix(ex.ID, "rex_") || ex.Reason != "maintenance" || ex.RuleID != RuleMemfdExec ||
		ex.ExpiresAt.Location() != time.UTC || !slices.Equal(ex.HostIDs, []string{"h", "h2"}) || ex.HostTags["role"] != "kvm" {
		t.Fatalf("unexpected normalization: %+v", ex)
	}
	if raw.HostIDs[0] != " h " || raw.HostTags[" role "] != " kvm " || exp.Location() == time.UTC {
		t.Fatal("validation mutated input")
	}
	evt := models.RuntimeEvent{Exe: "/dev/shm/hstgr.aB1234/f", Args: "check status", AncestorExes: []string{"/bin/sh", "/usr/sbin/qemu-ga"}, CgroupUnit: "qemu-guest-agent.service"}
	tags := map[string]string{"role": "kvm", "present": "yes"}
	match := func(event models.RuntimeEvent, at time.Time, host string, tags map[string]string) bool {
		t.Helper()
		got, ok := MatchRuntimeException(&event, RuleMemfdExec, host, tags, exceptions, at)
		return ok && got == &exceptions[0]
	}
	if !match(evt, now, "h", tags) || match(evt, exp, "h", tags) || match(evt, exp.Add(time.Second), "h", tags) ||
		match(evt, now, "other", tags) || match(evt, now, "h", map[string]string{"role": "kvm"}) ||
		match(evt, now, "h", map[string]string{"role": "other", "present": ""}) {
		t.Fatal("exception scope or expiry was not enforced")
	}
	for name, change := range map[string]func(*models.RuntimeEvent){
		"uid":      func(e *models.RuntimeEvent) { e.UID = 1 },
		"cgroup":   func(e *models.RuntimeEvent) { e.CgroupUnit = "" },
		"ancestor": func(e *models.RuntimeEvent) { e.AncestorExes = []string{"/usr/sbin/qemu-ga (deleted)"} },
		"path":     func(e *models.RuntimeEvent) { e.Exe = "/dev/shm/hstgr.a/f/f" },
		"unclean":  func(e *models.RuntimeEvent) { e.Exe = "/dev/shm/hstgr.x/../f" },
		"args":     func(e *models.RuntimeEvent) { e.Args += " extra" },
	} {
		bad := evt
		change(&bad)
		if match(bad, now, "h", tags) {
			t.Errorf("matched changed %s", name)
		}
	}
	evt.AncestorExes = nil
	evt.ParentExe = "/usr/sbin/qemu-ga"
	if !match(evt, now, "h2", tags) {
		t.Fatal("direct parent did not match")
	}
	for _, suffix := range []string{truncatedCmdlineMarker, "\n", strings.Repeat("a", maxProcCmdlineBytes)} {
		evt.Args = "check status" + suffix
		exceptions[0].ArgsExact = evt.Args
		if match(evt, now, "h", tags) {
			t.Errorf("matched unsafe args with suffix length %d", len(suffix))
		}
	}
}

func TestExceptionRejectsWeakScopes(t *testing.T) {
	uid := uint32(0)
	now := time.Now()
	for _, glob := range []string{"/dev/shm/*", "/dev/shm/", "/tmp/run", "/memfd:task", "/memfd*", "/*/run", "/[dt]mp/run", "/d?v/sh*/x", "/?emfd:*"} {
		ex := models.RuntimeException{RuleID: RuleProcessMasquerade, Reason: "job", ExeGlob: glob}
		if _, err := ValidateRuntimeExceptions([]models.RuntimeException{ex}, nil, now); err == nil || !strings.Contains(err.Error(), "uid") {
			t.Errorf("expected high-risk gate for %q, got %v", glob, err)
		}
	}
	base := models.RuntimeException{RuleID: RuleMemfdExec, Reason: "job", ExeGlob: "/dev/shm/*", UID: &uid, CgroupUnit: "job.service", HostIDs: []string{"h"}}
	evt := models.RuntimeEvent{CgroupUnit: "job.service", Exe: "/dev/shm/task", ParentExe: "/tmp/agent"}
	for name, change := range map[string]func(*models.RuntimeException){
		"missing provenance": func(e *models.RuntimeException) { e.CgroupUnit = "" },
		"untrusted parent":   func(e *models.RuntimeException) { e.CgroupUnit = ""; e.ParentExe = "/tmp/agent" },
		"missing uid":        func(e *models.RuntimeException) { e.UID = nil },
		"missing host":       func(e *models.RuntimeException) { e.HostIDs = nil },
		"memfd without glob": func(e *models.RuntimeException) { e.ExeGlob = ""; e.HostIDs = nil },
		"canary":             func(e *models.RuntimeException) { e.RuleID = RuleCanaryAccess },
		"chain":              func(e *models.RuntimeException) { e.RuleID = RuleAgenticAttackChain },
		"unknown rule":       func(e *models.RuntimeException) { e.RuleID = "unknown" },
		"no predicates": func(e *models.RuntimeException) {
			e.RuleID = RuleSuspiciousDNS
			e.UID = nil
			e.CgroupUnit = ""
			e.ExeGlob = ""
		},
	} {
		ex := base
		change(&ex)
		if _, err := ValidateRuntimeExceptions([]models.RuntimeException{ex}, nil, now); err == nil {
			t.Errorf("accepted %s", name)
		}
		if _, ok := MatchRuntimeException(&evt, ex.RuleID, "h", nil, []models.RuntimeException{ex}, now); ok {
			t.Errorf("matched unvalidated %s", name)
		}
	}
	base.CgroupUnit, base.ParentExe = "", "/usr/sbin/agent"
	base.HostIDs, base.HostTags = nil, map[string]string{"prod": ""}
	if _, err := ValidateRuntimeExceptions([]models.RuntimeException{base}, nil, now); err != nil {
		t.Fatalf("trusted parent and tag scope rejected: %v", err)
	}
}

func TestExceptionInvalidFieldsAndLimits(t *testing.T) {
	now := time.Now()
	hours := 1
	later := now.Add(time.Hour + time.Nanosecond)
	base := models.RuntimeException{ID: "job", RuleID: RuleCredentialAccess, Reason: "job", ExeGlob: "/usr/bin/job"}
	reject := func(label string, list []models.RuntimeException, limit *int) {
		t.Helper()
		if result, err := ValidateRuntimeExceptions(list, limit, now); err == nil || result != nil {
			t.Errorf("%s yielded %d exceptions and error %v", label, len(result), err)
		}
	}
	for field, invalid := range map[string][]string{
		"id":     {"a b", "x\n", strings.Repeat("x", 65)},
		"reason": {" ", "a\x00b", strings.Repeat("x", 513)},
		"glob":   {"x", "*", "/*", "/**", "/usr/../bin/*", "/x/bad[", "/x/\x7f"},
		"unit":   {"a/b", "a?", "*", "a[0]", "a b", strings.Repeat("x", 129)},
		"parent": {"/usr/bin/../bin/job", "/home/user/job"},
		"host":   {" ", "id\t"},
		"tag":    {" ", "x\n"},
	} {
		for _, value := range invalid {
			bad := base
			switch field {
			case "id":
				bad.ID = value
			case "reason":
				bad.Reason = value
			case "glob":
				bad.ExeGlob = value
			case "unit":
				bad.CgroupUnit = value
			case "parent":
				bad.ParentExe = value
			case "host":
				bad.HostIDs = []string{value}
			case "tag":
				bad.HostTags = map[string]string{value: ""}
			}
			reject(field+" "+value, []models.RuntimeException{bad}, nil)
		}
	}
	dup := base
	dup.ID = " JOB "
	reject("duplicate", []models.RuntimeException{base, dup}, nil)
	reject("missing expiration", []models.RuntimeException{base}, &hours)
	for _, expiry := range []time.Time{now, now.Add(-time.Second), later} {
		bad := base
		bad.ExpiresAt = &expiry
		reject("expiration", []models.RuntimeException{bad}, &hours)
	}
	list := make([]models.RuntimeException, MaxRuntimeExceptions+1)
	for i := range list {
		list[i] = base
		list[i].ID = fmt.Sprint(i)
	}
	reject("count", list, nil)
	bad := base
	bad.HostTags = make(map[string]string)
	for i := range 65 {
		bad.HostIDs = append(bad.HostIDs, fmt.Sprint(i))
	}
	reject("host count", []models.RuntimeException{bad}, nil)
	bad.HostIDs = nil
	for i := range 33 {
		bad.HostTags[fmt.Sprint(i)] = ""
	}
	reject("tag count", []models.RuntimeException{bad}, nil)
}

func TestKnownProviderAgentRequiresAllFactors(t *testing.T) {
	const exe = "/dev/shm/hstgr.aB1234/f"
	const args = " --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"
	base := models.RuntimeEvent{Kind: models.RuntimeKindExec, Exe: exe, Args: exe + args, CgroupUnit: "qemu-guest-agent.service",
		AncestorExes: []string{"/bin/sh", "/usr/bin/timeout", "/usr/sbin/qemu-ga"}}
	if got, ok := MatchKnownProviderAgent(&base); !ok || got != "hostinger-kvm-monitor" {
		t.Fatalf("known provider = %q, %v", got, ok)
	}
	if _, ok := MatchKnownProviderAgent(nil); ok {
		t.Fatal("nil matched provider")
	}
	for name, change := range map[string]func(*models.RuntimeEvent){
		"kind":             func(e *models.RuntimeEvent) { e.Kind = models.RuntimeKindFileOpen },
		"uid":              func(e *models.RuntimeEvent) { e.UID = 1000 },
		"wrong unit":       func(e *models.RuntimeEvent) { e.CgroupUnit = "other.service" },
		"empty unit":       func(e *models.RuntimeEvent) { e.CgroupUnit = "" },
		"missing ancestor": func(e *models.RuntimeEvent) { e.AncestorExes = nil; e.ParentExe = "/usr/sbin/qemu-ga" },
		"fake ancestor":    func(e *models.RuntimeEvent) { e.AncestorExes = []string{"/tmp/qemu-ga"} },
		"deleted ancestor": func(e *models.RuntimeEvent) { e.AncestorExes = []string{"/usr/sbin/qemu-ga (deleted)"} },
		"deleted exe":      func(e *models.RuntimeEvent) { e.ExeDeleted = true },
		"wrong path":       func(e *models.RuntimeEvent) { e.Exe = "/dev/shm/hstgr.12345_/f"; e.Args = e.Exe + args },
		"extra arg":        func(e *models.RuntimeEvent) { e.Args += " --extra" },
		"truncated":        func(e *models.RuntimeEvent) { e.Args += truncatedCmdlineMarker },
		"control":          func(e *models.RuntimeEvent) { e.Args += "\n" },
	} {
		bad := base
		change(&bad)
		if nameOut, ok := MatchKnownProviderAgent(&bad); ok || nameOut != "" {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestMemfdExecFingerprintTarget(t *testing.T) {
	const valid = "/dev/shm/hstgr.AB0123/f"
	for _, exe := range []string{"/dev/shm/hstgr.12345/f", "/dev/shm/hstgr.1234567/f", "/dev/shm/hstgr.1234é/f", "/dev/shm/hstgr.abc-def/f", valid + "/.", "/dev/shm/other/f", "/memfd:task"} {
		if IsHostingerKVMMonitorPath(exe) || NormalizeMemfdExecFingerprintTarget(models.RuntimeEvent{Exe: exe}) != exe {
			t.Errorf("collapsed unrelated path %q", exe)
		}
	}
	for _, tc := range []struct {
		evt  models.RuntimeEvent
		want string
	}{
		{models.RuntimeEvent{Exe: " " + valid + " "}, "/dev/shm/hstgr.*/f"},
		{models.RuntimeEvent{Args: valid + " --top 15"}, "/dev/shm/hstgr.*/f"},
		{models.RuntimeEvent{Args: "/dev/shm/unique -a"}, "/dev/shm/unique"},
		{models.RuntimeEvent{Exe: "/bin/sh", Args: valid}, "/bin/sh"},
		{models.RuntimeEvent{Args: "worker -a", Comm: " worker "}, "comm:worker"},
		{models.RuntimeEvent{Kind: models.RuntimeKindExec}, models.RuntimeKindExec},
	} {
		if got := NormalizeMemfdExecFingerprintTarget(tc.evt); got != tc.want {
			t.Errorf("fingerprint = %q, want %q", got, tc.want)
		}
	}
}

func TestRuntimeExceptionDeterministicIDAndMaxHoursCheck(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	uid := uint32(0)
	base := models.RuntimeException{
		RuleID: RuleMemfdExec, ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid,
		CgroupUnit: "qemu-guest-agent.service", HostIDs: []string{"h2", "h1"},
		HostTags: map[string]string{"env": "prod", "role": "kvm"}, Reason: "provider monitor",
	}
	first, err := ValidateRuntimeExceptions([]models.RuntimeException{base}, nil, now)
	if err != nil {
		t.Fatalf("first validate: %v", err)
	}
	second, err := ValidateRuntimeExceptions([]models.RuntimeException{base}, nil, now)
	if err != nil {
		t.Fatalf("second validate: %v", err)
	}
	if first[0].ID == "" || first[0].ID != second[0].ID {
		t.Fatalf("non-deterministic ids: %q vs %q", first[0].ID, second[0].ID)
	}
	max24 := 24
	if err := ValidateExistingRuntimeExceptionsForMaxHours(first, &max24, now); err == nil {
		t.Fatal("accepted non-expiring exception after max_suppression_hours set")
	}
	tooLong := now.Add(48 * time.Hour)
	first[0].ExpiresAt = &tooLong
	if err := ValidateExistingRuntimeExceptionsForMaxHours(first, &max24, now); err == nil {
		t.Fatal("accepted exception exceeding max_suppression_hours")
	}
	inRange := now.Add(12 * time.Hour)
	first[0].ExpiresAt = &inRange
	if err := ValidateExistingRuntimeExceptionsForMaxHours(first, &max24, now); err != nil {
		t.Fatalf("rejected in-range exception: %v", err)
	}
	expired := now.Add(-time.Hour)
	first[0].ExpiresAt = &expired
	if err := ValidateExistingRuntimeExceptionsForMaxHours(first, &max24, now); err != nil {
		t.Fatalf("rejected already-expired exception: %v", err)
	}
}
