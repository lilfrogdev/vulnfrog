package collectors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestParseDeletedSharedLibs(t *testing.T) {
	t.Parallel()
	input := `55f0d1e2a000-55f0d1e2c000 r--p 00000000 08:01 131072 /usr/bin/bash
7f8b7c000000-7f8b7c021000 r-xp 00000000 08:01 131075 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f8b7c021000-7f8b7c023000 r--p 00000000 08:01 131075 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f8b7c023000-7f8b7c025000 rw-p 00000000 08:01 131075 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f8b7c025000-7f8b7c027000 r-xp 00000000 08:01 131076 /lib/x86_64-linux-gnu/libc.so.6 (deleted)
7f8b7c027000-7f8b7c029000 r-xp 00000000 08:01 131077 /opt/My App/lib/libfoo.so.1 (deleted)
7f8b7c029000-7f8b7c02b000 r-xp 00000000 08:01 131078 /usr/lib/libz.so.1;notes (deleted)
7f8b7c02b000-7f8b7c02d000 r-xp 00000000 08:01 131079 /usr/lib/libcurrent.so.2
7f8b7c02d000-7f8b7c02f000 r-xp 00000000 08:01 131080 /memfd:libjitsi.so.1 (deleted)
7f8b7c02f000-7f8b7c031000 r-xp 00000000 08:01 131081 /dev/shm/libshm.so.1 (deleted)
7f8b7c031000-7f8b7c033000 r-xp 00000000 08:01 131082 /tmp/libtmp.so.1 (deleted)
7f8b7c033000-7f8b7c035000 r-xp 00000000 08:01 131083 /var/tmp/libvartmp.so.1 (deleted)
7f8b7c035000-7f8b7c037000 r-xp 00000000 08:01 131084 /var/log/app.log (deleted)
7f8b7c037000-7f8b7c039000 r-xp 00000000 08:01 131085 /dev/zero (deleted)
7f8b7c039000-7f8b7c03b000 rw-p 00000000 00:00 0
7f8b7c03b000-7f8b7c03d000 rw-p 00000000 00:00 0 [heap]
7f8b7c03d000-7f8b7c03f000 rw-p 00000000 00:00 0 [stack]
7f8b7c03f000-7f8b7c041000 r-xp 00000000 00:00 0 [vdso]
anon_inode:dmabuf (deleted)
`

	got := ParseDeletedSharedLibs(strings.NewReader(input))
	want := []string{
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/opt/My App/lib/libfoo.so.1",
		"/usr/lib/libz.so.1",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseDeletedSharedLibs() = %#v, want %#v", got, want)
	}
}

func TestParseDeletedSharedLibsEmptyAndNil(t *testing.T) {
	t.Parallel()
	if got := ParseDeletedSharedLibs(nil); got != nil {
		t.Fatalf("nil reader = %#v, want nil", got)
	}
	if got := ParseDeletedSharedLibs(strings.NewReader("")); got != nil {
		t.Fatalf("empty input = %#v, want nil", got)
	}
	if got := ParseDeletedSharedLibs(strings.NewReader("not a maps file\n")); got != nil {
		t.Fatalf("garbage input = %#v, want nil", got)
	}
}

func TestParseDeletedSharedLibsLibCap(t *testing.T) {
	t.Parallel()
	var input strings.Builder
	for i := range 20 {
		fmt.Fprintf(&input, "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/lib%02d.so.1 (deleted)\n", i)
	}

	got := ParseDeletedSharedLibs(strings.NewReader(input.String()))
	if len(got) != staleLibsMaxLibsPerProc {
		t.Fatalf("len = %d, want %d", len(got), staleLibsMaxLibsPerProc)
	}
	want := make([]string, 0, staleLibsMaxLibsPerProc)
	for i := range staleLibsMaxLibsPerProc {
		want = append(want, fmt.Sprintf("/usr/lib/lib%02d.so.1", i))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestParseDeletedSharedLibsMapsByteCap(t *testing.T) {
	t.Parallel()
	var input strings.Builder
	filler := "7f0000000000-7f0000001000 r-xp 00000000 08:01 100 /usr/lib/libfiller.so.1\n"
	for input.Len() <= staleLibsMaxMapsBytes {
		input.WriteString(filler)
	}
	input.WriteString("7f0000002000-7f0000003000 r-xp 00000000 08:01 101 /usr/lib/libpastcap.so.1 (deleted)\n")

	if got := ParseDeletedSharedLibs(strings.NewReader(input.String())); got != nil {
		t.Fatalf("got %#v, want nil beyond byte cap", got)
	}
}

func TestParseDeletedSharedLibsLongLine(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("a", staleLibsMaxLineBytes+1) + "\n" +
		"7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libafter.so.1 (deleted)\n"

	// A line beyond the scanner limit stops the scan without panicking.
	if got := ParseDeletedSharedLibs(strings.NewReader(input)); got != nil {
		t.Fatalf("got %#v, want nil", got)
	}
}

func TestCorrelateStaleLibraries(t *testing.T) {
	t.Parallel()
	raw := []models.StaleLibraryProcess{
		{PID: 200, DeletedLibs: []string{"/usr/lib/libredis.so.6"}},
		{PID: 100, DeletedLibs: []string{"/usr/lib/libssl.so.3", "/usr/lib/libssl.so.3"}},
		{PID: 300, Comm: "vulnfrog-agent", DeletedLibs: []string{"/usr/local/lib/libagent.so"}},
		{PID: 400, Service: "vulnfrog-agent", DeletedLibs: []string{"/usr/lib/libskip.so"}},
		{PID: 500, Comm: "nolibs"},
	}
	procs := []models.ProcessInfo{
		{PID: 100, Comm: "nginx", User: "www-data"},
		{PID: 200, Comm: "redis-server", User: "redis"},
		{PID: 300, Comm: "vulnfrog-agent", User: "root"},
	}
	services := []models.ServiceInfo{
		{Unit: "nginx.service"},
		{Unit: "redis.service", PID: 200},
	}
	ports := []models.ListeningSocket{
		{Protocol: "tcp", Port: 8080, PID: 100},
		{Protocol: "tcp", Port: 80, PID: 100},
		{Protocol: "tcp", Port: 80, PID: 100},
		{Protocol: "tcp", Port: 6379, PID: 200},
		{Protocol: "tcp", Port: 9000},
	}

	got := CorrelateStaleLibraries(raw, procs, services, ports)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2: %#v", len(got), got)
	}

	first := got[0]
	if first.PID != 100 || first.Comm != "nginx" || first.User != "www-data" || first.Service != "nginx.service" {
		t.Fatalf("first entry = %#v", first)
	}
	if !slices.Equal(first.ListeningPorts, []int{80, 8080}) {
		t.Fatalf("first ports = %#v", first.ListeningPorts)
	}
	if !slices.Equal(first.DeletedLibs, []string{"/usr/lib/libssl.so.3"}) {
		t.Fatalf("first libs = %#v", first.DeletedLibs)
	}

	second := got[1]
	if second.PID != 200 || second.Comm != "redis-server" || second.User != "redis" || second.Service != "redis.service" {
		t.Fatalf("second entry = %#v", second)
	}
	if !slices.Equal(second.ListeningPorts, []int{6379}) {
		t.Fatalf("second ports = %#v", second.ListeningPorts)
	}
}

func TestCorrelateStaleLibrariesProcessCap(t *testing.T) {
	t.Parallel()
	raw := make([]models.StaleLibraryProcess, 0, 100)
	for pid := 1; pid <= 100; pid++ {
		raw = append(raw, models.StaleLibraryProcess{
			PID:         pid,
			Comm:        "proc",
			DeletedLibs: []string{"/usr/lib/libcommon.so.1"},
		})
	}

	got := CorrelateStaleLibraries(raw, nil, nil, nil)
	if len(got) != staleLibsMaxProcesses {
		t.Fatalf("len = %d, want %d", len(got), staleLibsMaxProcesses)
	}
	for i, entry := range got {
		if entry.PID != i+1 {
			t.Fatalf("entry %d PID = %d, want %d", i, entry.PID, i+1)
		}
	}
}

func TestCorrelateStaleLibrariesLibCapAndEmpty(t *testing.T) {
	t.Parallel()
	libs := make([]string, 0, 20)
	for i := range 20 {
		libs = append(libs, fmt.Sprintf("/usr/lib/lib%02d.so.1", 19-i))
	}
	raw := []models.StaleLibraryProcess{{PID: 7, Comm: "proc", DeletedLibs: libs}}

	got := CorrelateStaleLibraries(raw, nil, nil, nil)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if len(got[0].DeletedLibs) != staleLibsMaxLibsPerProc {
		t.Fatalf("libs len = %d, want %d", len(got[0].DeletedLibs), staleLibsMaxLibsPerProc)
	}
	if got[0].DeletedLibs[0] != "/usr/lib/lib00.so.1" {
		t.Fatalf("first lib = %q", got[0].DeletedLibs[0])
	}

	if CorrelateStaleLibraries(nil, nil, nil, nil) != nil {
		t.Fatal("empty raw should return nil")
	}
}

const staleLibsTestMaps = "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libssl.so.3 (deleted)\n"

func writeStaleLibsProc(t *testing.T, root string, pid int, comm, maps string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if comm != "" {
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if maps != "" {
		if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(maps), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCollectStaleLibrariesFromProcMissingRoot(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "no-proc")
	if _, err := collectStaleLibrariesFromProc(context.Background(), missing, 1, nil, nil, nil); err == nil {
		t.Fatal("missing proc root should return an error")
	}
}

func TestCollectStaleLibrariesFromProcMapsPermissionDenied(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permission modes")
	}

	t.Run("all unreadable", func(t *testing.T) {
		root := t.TempDir()
		writeStaleLibsProc(t, root, 100, "svc", staleLibsTestMaps)
		denyMapsRead(t, root, 100)

		got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
		if got != nil {
			t.Fatalf("entries = %+v, want nil", got)
		}
		if status := statusOf(t, err); status != models.CollectorStatusUnavailable {
			t.Fatalf("status = %q, want %q", status, models.CollectorStatusUnavailable)
		}
	})

	t.Run("partial", func(t *testing.T) {
		root := t.TempDir()
		writeStaleLibsProc(t, root, 100, "svc", staleLibsTestMaps)
		writeStaleLibsProc(t, root, 101, "denied", staleLibsTestMaps)
		denyMapsRead(t, root, 101)

		got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
		if status := statusOf(t, err); status != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want %q", status, models.CollectorStatusPartial)
		}
		if len(got) != 1 || got[0].PID != 100 {
			t.Fatalf("entries = %+v, want only PID 100", got)
		}
	})

	t.Run("healthy majority with denied minority", func(t *testing.T) {
		root := t.TempDir()
		for pid := 100; pid < 105; pid++ {
			writeStaleLibsProc(t, root, pid, "svc", staleLibsTestMaps)
		}
		for pid := 105; pid < 107; pid++ {
			writeStaleLibsProc(t, root, pid, "denied", staleLibsTestMaps)
			denyMapsRead(t, root, pid)
		}

		got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 5 {
			t.Fatalf("entries = %+v, want 5 readable processes", got)
		}
	})

	t.Run("only empty kernel maps readable", func(t *testing.T) {
		root := t.TempDir()
		for pid := 100; pid < 102; pid++ {
			dir := filepath.Join(root, strconv.Itoa(pid))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "comm"), []byte("kthread\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for pid := 102; pid < 104; pid++ {
			writeStaleLibsProc(t, root, pid, "denied", staleLibsTestMaps)
			denyMapsRead(t, root, pid)
		}

		got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
		if got != nil {
			t.Fatalf("entries = %+v, want nil", got)
		}
		if status := statusOf(t, err); status != models.CollectorStatusUnavailable {
			t.Fatalf("status = %q, want %q", status, models.CollectorStatusUnavailable)
		}
	})
}

func TestCollectStaleLibrariesFromProcKernelMapsDoNotInflateCoverage(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permission modes")
	}
	root := t.TempDir()
	for pid := 100; pid < 150; pid++ {
		writeStaleLibsProc(t, root, pid, "kworker/0:0", "")
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for pid := 150; pid < 152; pid++ {
		writeStaleLibsProc(t, root, pid, "svc", staleLibsTestMaps)
	}
	for pid := 152; pid < 155; pid++ {
		writeStaleLibsProc(t, root, pid, "denied", staleLibsTestMaps)
		denyMapsRead(t, root, pid)
	}

	got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
	if status := statusOf(t, err); status != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusPartial)
	}
	if len(got) != 2 {
		t.Fatalf("entries = %+v, want 2 readable processes", got)
	}
}

func TestCollectStaleLibrariesFromProcNoReadableUserSpaceMaps(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for pid := 100; pid < 103; pid++ {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte("kthread\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
	if got != nil {
		t.Fatalf("entries = %+v, want nil", got)
	}
	if status := statusOf(t, err); status != models.CollectorStatusUnavailable {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusUnavailable)
	}
}

func TestCollectStaleLibrariesFromProcScannerError(t *testing.T) {
	t.Parallel()
	longLine := strings.Repeat("a", staleLibsMaxLineBytes+1) + "\n"

	root := t.TempDir()
	writeStaleLibsProc(t, root, 100, "svc", longLine)
	writeStaleLibsProc(t, root, 101, "svc", staleLibsTestMaps)

	got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
	if status := statusOf(t, err); status != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusPartial)
	}
	if len(got) != 1 || got[0].PID != 101 {
		t.Fatalf("entries = %+v, want only PID 101", got)
	}

	onlyBadRoot := t.TempDir()
	writeStaleLibsProc(t, onlyBadRoot, 100, "svc", longLine)
	got, err = collectStaleLibrariesFromProc(context.Background(), onlyBadRoot, 1, nil, nil, nil)
	if got != nil {
		t.Fatalf("entries = %+v, want nil", got)
	}
	if status := statusOf(t, err); status != models.CollectorStatusUnavailable {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusUnavailable)
	}
}

func TestCollectStaleLibrariesFromProcEmptyProcUnavailable(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
	if got != nil {
		t.Fatalf("entries = %+v, want nil", got)
	}
	if status := statusOf(t, err); status != models.CollectorStatusUnavailable {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusUnavailable)
	}
}

func TestCollectStaleLibrariesFromProcOversizedMapsPartial(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	line := "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/libfiller.so.1\n"
	var maps strings.Builder
	for maps.Len() <= staleLibsMaxMapsBytes {
		maps.WriteString(line)
	}
	writeStaleLibsProc(t, root, 100, "svc", maps.String())

	got, err := collectStaleLibrariesFromProc(context.Background(), root, 1, nil, nil, nil)
	if len(got) != 0 {
		t.Fatalf("entries = %+v, want none", got)
	}
	if status := statusOf(t, err); status != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusPartial)
	}
}

func denyMapsRead(t *testing.T, root string, pid int) {
	t.Helper()
	mapsPath := filepath.Join(root, strconv.Itoa(pid), "maps")
	if err := os.Chmod(mapsPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(mapsPath, 0o644) })
}

func TestStaleLibsScanPIDsPrioritizesTrackedThenNumeric(t *testing.T) {
	t.Parallel()
	names := []string{"100", "20", "3", "2", "not-a-pid"}
	got, capped := staleLibsScanPIDs(names, 7, []models.ProcessInfo{{PID: 100}}, []models.ListeningSocket{{PID: 30}})
	if want := []int{100, 2, 3, 20}; !slices.Equal(got, want) {
		t.Fatalf("scan pids = %v, want %v", got, want)
	}
	if capped {
		t.Fatal("small PID set should not be capped")
	}
}

func TestCollectStaleLibrariesFromProcPrioritizesAndBounds(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const selfPID = 42
	const agentPID = 43
	portPID := staleLibsMaxScannedPIDs + 5
	procPID := staleLibsMaxScannedPIDs + 9

	for pid := 1; pid <= staleLibsMaxScannedPIDs; pid++ {
		comm := "idle"
		if pid == selfPID {
			comm = "self"
		}
		if pid == agentPID {
			comm = "vulnfrog-agent"
		}
		writeStaleLibsProc(t, root, pid, comm, "")
	}
	writeStaleLibsProc(t, root, selfPID, "self", staleLibsTestMaps)
	writeStaleLibsProc(t, root, agentPID, "vulnfrog-agent", staleLibsTestMaps)
	writeStaleLibsProc(t, root, portPID, "redis-server", staleLibsTestMaps)
	writeStaleLibsProc(t, root, procPID, "java", staleLibsTestMaps)

	procs := []models.ProcessInfo{{PID: procPID, Comm: "java"}}
	ports := []models.ListeningSocket{{Protocol: "tcp", Port: 6379, PID: portPID}}

	got, err := collectStaleLibrariesFromProc(context.Background(), root, selfPID, procs, nil, ports)
	if status := statusOf(t, err); status != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want %q", status, models.CollectorStatusPartial)
	}
	if len(got) != 2 {
		t.Fatalf("stale entries = %+v, want the two prioritized PIDs", got)
	}
	if got[0].PID != portPID || got[0].Comm != "redis-server" {
		t.Fatalf("first entry = %+v, want comm fallback for port PID", got[0])
	}
	if got[1].PID != procPID || got[1].Comm != "java" {
		t.Fatalf("second entry = %+v, want tracked proc PID", got[1])
	}
}

func TestCorrelateStaleLibrariesPrioritizesListeningDaemonsUnderCap(t *testing.T) {
	t.Parallel()
	raw := make([]models.StaleLibraryProcess, 0, staleLibsMaxProcesses+10)
	for pid := 100; pid < 100+staleLibsMaxProcesses+5; pid++ {
		raw = append(raw, models.StaleLibraryProcess{
			PID:         pid,
			Comm:        "worker",
			DeletedLibs: []string{"/usr/lib/libssl.so.3"},
		})
	}
	highListeningPID := 99999
	raw = append(raw, models.StaleLibraryProcess{
		PID:         highListeningPID,
		Comm:        "nginx",
		DeletedLibs: []string{"/usr/lib/libssl.so.3"},
	})
	ports := []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: highListeningPID, Public: true}}

	got := CorrelateStaleLibraries(raw, nil, nil, ports)
	if len(got) != staleLibsMaxProcesses {
		t.Fatalf("len(got) = %d, want %d", len(got), staleLibsMaxProcesses)
	}
	found := false
	for _, item := range got {
		if item.PID == highListeningPID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("high-PID listening daemon %d was dropped by %d-process cap", highListeningPID, staleLibsMaxProcesses)
	}
}
