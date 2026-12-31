//go:build linux

package collectors

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestParseProcessListPrioritizesListenersDaemonsAndKernelThreads(t *testing.T) {
	t.Run("listener beyond row cap", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("PID PPID USER COMMAND COMMAND\n")
		for i := 0; i < maxProcesses+5; i++ {
			fmt.Fprintf(&b, "%d 1 root proc%d proc%d\n", 1000+i, i, i)
		}
		b.WriteString("9000 1 root listener /usr/bin/listener\n")
		b.WriteString("bad line\n")

		result := parseProcessList(b.String(), false, listenerPIDSet([]models.ListeningSocket{{PID: 9000}}))
		if len(result.Processes) != maxProcesses {
			t.Fatalf("processes len = %d, want %d", len(result.Processes), maxProcesses)
		}
		if !result.RowTruncated {
			t.Fatal("RowTruncated = false, want true")
		}
		if result.Malformed != 1 {
			t.Fatalf("Malformed = %d, want 1", result.Malformed)
		}
		if result.Processes[0].PID != 9000 || result.Processes[0].Comm != "listener" {
			t.Fatalf("listener beyond row 500 not prioritized: %+v", result.Processes[0])
		}
	})

	t.Run("daemons before normal and kernel threads last", func(t *testing.T) {
		output := strings.Join([]string{
			"PID PPID USER COMMAND COMMAND",
			"50 1 root late /usr/bin/late",
			"500 2 root worker [worker]",
			"40 1 root sshd /usr/sbin/sshd -D",
			"30 1 root [hidden] /usr/bin/hidden",
			"10 1 root early /usr/bin/early",
			"2 0 root kthreadd [kthreadd]",
		}, "\n")
		result := parseProcessList(output, false, nil)
		if result.RowTruncated {
			t.Fatal("RowTruncated = true for small list")
		}
		gotPIDs := make([]int, 0, len(result.Processes))
		for _, proc := range result.Processes {
			gotPIDs = append(gotPIDs, proc.PID)
		}
		wantPIDs := []int{30, 40, 10, 50, 2, 500}
		if fmt.Sprint(gotPIDs) != fmt.Sprint(wantPIDs) {
			t.Fatalf("priority order = %v, want %v", gotPIDs, wantPIDs)
		}
	})
}

func TestInspectProcessExesFromProcIdentityAndNamespace(t *testing.T) {
	procRoot := t.TempDir()
	selfPID := 1000
	writeProcSymlink(t, procRoot, selfPID, "ns/pid", "pid:[100]")

	makeProc := func(pid int, comm string, ppid int, start uint64, exeTarget, nsTarget, cgroup string) {
		t.Helper()
		dir := filepath.Join(procRoot, fmt.Sprint(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		writeProcStatFile(t, procRoot, pid, comm, ppid, start)
		if exeTarget != "" {
			writeProcSymlink(t, procRoot, pid, "exe", exeTarget)
		}
		if nsTarget != "" {
			writeProcSymlink(t, procRoot, pid, "ns/pid", nsTarget)
		}
		if cgroup != "" {
			if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o600); err != nil {
				t.Fatalf("write cgroup: %v", err)
			}
		}
	}

	makeProc(10, "myapp", 42, 1111, "/usr/bin/myapp", "pid:[100]", "0::/system.slice/myapp.service\n")
	makeProc(11, "gone", 1, 2222, "/usr/bin/gone (deleted)", "pid:[100]", "0::/system.slice/gone.service\n")
	makeProc(12, "payload", 1, 3333, "/memfd:payload (deleted)", "pid:[100]", "0::/\n")
	makeProc(13, "container", 1, 4444, "/usr/bin/container", "pid:[200]", "0::/\n")
	makeProc(14, "dockered", 1, 5555, "/usr/bin/dockered", "", "0::/system.slice/docker-abcdef123456.scope\n")
	makeProc(15, "unverified", 1, 6666, "/usr/bin/unverified", "", "0::/system.slice/unverified.service\n")
	makeProc(16, "vanished", 1, 7777, "", "pid:[100]", "0::/\n")
	makeProc(17, "zeroticks", 1, 0, "/usr/bin/zero", "pid:[100]", "0::/\n")
	makeProc(2, "kthreadd", 0, 8888, "", "pid:[100]", "0::/\n")
	makeProc(18, "deniedlike", 1, 9999, "", "", "")
	// Remove stat for pid 18 so the stat read fails stale.
	if err := os.Remove(filepath.Join(procRoot, "18", "stat")); err != nil {
		t.Fatalf("remove stat: %v", err)
	}

	procs := []models.ProcessInfo{
		{PID: 10, PPID: 1, Comm: "wrong", User: "root"},
		{PID: 11, PPID: 1, Comm: "gone", User: "root"},
		{PID: 12, PPID: 1, Comm: "payload", User: "root"},
		{PID: 13, PPID: 1, Comm: "container", User: "root"},
		{PID: 14, PPID: 1, Comm: "dockered", User: "root"},
		{PID: 15, PPID: 1, Comm: "unverified", User: "root"},
		{PID: 16, PPID: 1, Comm: "vanished", User: "root"},
		{PID: 17, PPID: 1, Comm: "zeroticks", User: "root"},
		{PID: 2, PPID: 0, Comm: "kthreadd", User: "root"},
		{PID: 18, PPID: 1, Comm: "deniedlike", User: "root"},
	}
	truncated, canceled := inspectProcessExesFromProc(context.Background(), procRoot, selfPID, procs, nil, 50)
	if truncated {
		t.Fatal("unexpected truncation")
	}
	if canceled {
		t.Fatal("unexpected cancellation")
	}
	byPID := map[int]models.ProcessInfo{}
	for _, proc := range procs {
		byPID[proc.PID] = proc
	}

	normal := byPID[10]
	if normal.Exe != "/usr/bin/myapp" || normal.StartTimeTicks != 1111 || normal.PPID != 42 || normal.Comm != "myapp" {
		t.Fatalf("normal process enrichment wrong: %+v", normal)
	}
	if !normal.NamespaceObserved || normal.InContainerNS {
		t.Fatalf("normal namespace classification wrong: %+v", normal)
	}
	requireExeObservation(t, normal, models.ObservationStatePresent, "", "")

	deleted := byPID[11]
	if deleted.Exe != "/usr/bin/gone" || !deleted.ExeDeleted || deleted.ExeMemfd {
		t.Fatalf("deleted exe handling wrong: %+v", deleted)
	}
	requireExeObservation(t, deleted, models.ObservationStatePresent, "", "")

	memfd := byPID[12]
	if memfd.Exe != "/memfd:payload" || !memfd.ExeMemfd || !memfd.ExeDeleted {
		t.Fatalf("memfd exe handling wrong: %+v", memfd)
	}
	requireExeObservation(t, memfd, models.ObservationStatePresent, "", "")

	containerNS := byPID[13]
	if !containerNS.InContainerNS || !containerNS.NamespaceObserved {
		t.Fatalf("pid namespace mismatch not classified: %+v", containerNS)
	}
	dockerCgroup := byPID[14]
	if !dockerCgroup.InContainerNS || !dockerCgroup.NamespaceObserved {
		t.Fatalf("docker cgroup not classified: %+v", dockerCgroup)
	}
	unverified := byPID[15]
	if unverified.InContainerNS || unverified.NamespaceObserved {
		t.Fatalf("unverified namespace must not report observed: %+v", unverified)
	}
	vanished := byPID[16]
	if vanished.Exe != "" || vanished.StartTimeTicks != 0 {
		t.Fatalf("vanished exe kept enriched data: %+v", vanished)
	}
	requireExeObservation(t, vanished, models.ObservationStateUnknown, models.ObservationReasonStale, "")

	zeroTicks := byPID[17]
	requireExeObservation(t, zeroTicks, models.ObservationStateUnknown, models.ObservationReasonStale, "pid_start_time_unverified_or_changed")

	kernelThread := byPID[2]
	if kernelThread.StartTimeTicks != 8888 {
		t.Fatalf("kernel thread start ticks = %d, want 8888", kernelThread.StartTimeTicks)
	}
	requireExeObservation(t, kernelThread, models.ObservationStateAbsent, "", "kernel_thread")

	missingStat := byPID[18]
	requireExeObservation(t, missingStat, models.ObservationStateUnknown, models.ObservationReasonStale, "")
}

func requireExeObservation(t *testing.T, proc models.ProcessInfo, state, reason, detail string) {
	t.Helper()
	obs := proc.ExeObservation
	if obs == nil {
		t.Fatalf("process %d missing exe observation", proc.PID)
	}
	if obs.State != state || obs.Reason != reason || obs.Detail != detail {
		t.Fatalf("process %d observation = %+v, want state=%q reason=%q detail=%q", proc.PID, obs, state, reason, detail)
	}
	if obs.SchemaVersion != models.CurrentObservationSchemaVersion || obs.ObservedAt == nil || obs.ObservedAt.IsZero() {
		t.Fatalf("process %d observation metadata invalid: %+v", proc.PID, obs)
	}
	if err := models.ValidateObservation(*obs); err != nil {
		t.Fatalf("process %d observation invalid: %v", proc.PID, err)
	}
}

func TestInspectProcessExesFromProcCapAndPIDReuse(t *testing.T) {
	t.Run("inspection cap", func(t *testing.T) {
		procRoot := t.TempDir()
		writeProcSymlink(t, procRoot, 1000, "ns/pid", "pid:[100]")
		for _, pid := range []int{10, 11, 12} {
			dir := filepath.Join(procRoot, fmt.Sprint(pid))
			if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			writeProcStatFile(t, procRoot, pid, "app", 1, uint64(pid))
			writeProcSymlink(t, procRoot, pid, "exe", "/usr/bin/app")
			writeProcSymlink(t, procRoot, pid, "ns/pid", "pid:[100]")
		}
		procs := []models.ProcessInfo{{PID: 10}, {PID: 11}, {PID: 12}}
		truncated, canceled := inspectProcessExesFromProc(context.Background(), procRoot, 1000, procs, nil, 2)
		if !truncated {
			t.Fatal("cap exceeded but truncated = false")
		}
		if canceled {
			t.Fatal("unexpected cancellation")
		}
		requireExeObservation(t, procs[0], models.ObservationStatePresent, "", "")
		requireExeObservation(t, procs[1], models.ObservationStatePresent, "", "")
		requireExeObservation(t, procs[2], models.ObservationStateUnknown, models.ObservationReasonTruncated, "")
	})

	t.Run("pid reuse detected between stat reads", func(t *testing.T) {
		procRoot := t.TempDir()
		writeProcSymlink(t, procRoot, 1000, "ns/pid", "pid:[100]")
		dir := filepath.Join(procRoot, "555")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		writeProcStatFile(t, procRoot, 555, "app", 1, 100)
		writeProcSymlink(t, procRoot, 555, "exe", "/usr/bin/app")
		cgroupPath := filepath.Join(dir, "cgroup")
		if err := syscall.Mkfifo(cgroupPath, 0o600); err != nil {
			t.Fatalf("mkfifo cgroup: %v", err)
		}
		go func() {
			f, err := os.OpenFile(cgroupPath, os.O_WRONLY, 0)
			if err != nil {
				return
			}
			if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(procStatLine(555, "app", 1, 200)), 0o600); err != nil {
				_ = f.Close()
				return
			}
			_, _ = f.WriteString("0::/\n")
			_ = f.Close()
		}()
		procs := []models.ProcessInfo{{PID: 555, PPID: 1, Comm: "app"}}
		type inspectResult struct {
			truncated bool
			canceled  bool
		}
		done := make(chan inspectResult, 1)
		go func() {
			truncated, canceled := inspectProcessExesFromProc(context.Background(), procRoot, 1000, procs, nil, 10)
			done <- inspectResult{truncated: truncated, canceled: canceled}
		}()
		select {
		case got := <-done:
			if got.truncated || got.canceled {
				t.Fatalf("unexpected truncation/cancellation: %+v", got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("inspection PID reuse check timed out")
		}
		if procs[0].StartTimeTicks != 0 || procs[0].Exe != "" || procs[0].ExeDeleted || procs[0].ExeMemfd {
			t.Fatalf("pid reuse did not discard enriched fields: %+v", procs[0])
		}
		requireExeObservation(t, procs[0], models.ObservationStateUnknown, models.ObservationReasonStale, "pid_start_time_unverified_or_changed")
	})
}

func TestInspectProcessExesFromProcCancellation(t *testing.T) {
	procRoot := t.TempDir()
	writeProcSymlink(t, procRoot, 1000, "ns/pid", "pid:[100]")
	for _, pid := range []int{10, 11} {
		dir := filepath.Join(procRoot, fmt.Sprint(pid))
		if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		writeProcStatFile(t, procRoot, pid, "app", 1, uint64(pid))
		writeProcSymlink(t, procRoot, pid, "exe", "/usr/bin/app")
		writeProcSymlink(t, procRoot, pid, "ns/pid", "pid:[100]")
	}
	procs := []models.ProcessInfo{{PID: 10}, {PID: 11}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	truncated, canceled := inspectProcessExesFromProc(ctx, procRoot, 1000, procs, nil, 10)
	if truncated {
		t.Fatal("unexpected truncation on cancellation")
	}
	if !canceled {
		t.Fatal("canceled = false, want true")
	}
	for _, proc := range procs {
		if proc.Exe != "" || proc.ExeDeleted || proc.ExeMemfd {
			t.Fatalf("canceled process kept exe data: %+v", proc)
		}
		requireExeObservation(t, proc, models.ObservationStateUnknown, models.ObservationReasonPartial, "process exe inspection canceled")
	}
}

type cancelDuringInspectionContext struct {
	context.Context
	checks   int
	cancelAt int
}

func (c *cancelDuringInspectionContext) Done() <-chan struct{} { return nil }

func (c *cancelDuringInspectionContext) Err() error {
	c.checks++
	if c.checks >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

func TestCollectProcessesInspectionCancellationPartialStatus(t *testing.T) {
	withFakePS(t, "#!/bin/sh\ncat <<'EOF'\nPID PPID USER COMMAND COMMAND\n1 0 root init init\n1 0 root second second\nEOF\n")
	ctx := &cancelDuringInspectionContext{Context: context.Background(), cancelAt: 2}
	procs, err := collectProcessesWithOptions(ctx, processCollectOptions{ProcessExeInspection: true})
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("err = %v, want collector status error", err)
	}
	if statusErr.status != models.CollectorStatusPartial || statusErr.truncated {
		t.Fatalf("status = %q truncated = %v, want partial non-truncated", statusErr.status, statusErr.truncated)
	}
	if statusErr.observation == nil || statusErr.observation.State != models.ObservationStateUnknown ||
		statusErr.observation.Reason != models.ObservationReasonPartial ||
		statusErr.observation.SchemaVersion != models.CurrentObservationSchemaVersion ||
		statusErr.observation.ObservedAt == nil || statusErr.observation.ObservedAt.IsZero() {
		t.Fatalf("observation = %+v, want unknown/partial with metadata", statusErr.observation)
	}
	if len(procs) != 2 {
		t.Fatalf("processes len = %d, want 2", len(procs))
	}
	requireExeObservation(t, procs[1], models.ObservationStateUnknown, models.ObservationReasonPartial, "process exe inspection canceled")
}

func procStatLine(pid int, comm string, ppid int, start uint64) string {
	return fmt.Sprintf("%d (%s) S %d 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, comm, ppid, start)
}

func writeProcStatFile(t *testing.T, procRoot string, pid int, comm string, ppid int, start uint64) {
	t.Helper()
	dir := filepath.Join(procRoot, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir proc dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(procStatLine(pid, comm, ppid, start)), 0o600); err != nil {
		t.Fatalf("write stat: %v", err)
	}
}

func writeProcSymlink(t *testing.T, procRoot string, pid int, rel, target string) {
	t.Helper()
	path := filepath.Join(procRoot, fmt.Sprint(pid), rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir symlink parent: %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("symlink %s: %v", path, err)
	}
}

func withFakePS(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ps")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ps: %v", err)
	}
	original := safeBinDirs
	safeBinDirs = []string{dir}
	t.Cleanup(func() { safeBinDirs = original })
}

func TestCollectProcessesWithOptionsPrioritizesListenerBeforeTruncation(t *testing.T) {
	var script strings.Builder
	script.WriteString("#!/bin/sh\ncat <<'EOF'\nPID PPID USER COMMAND COMMAND\n")
	for i := 0; i < maxProcesses+5; i++ {
		fmt.Fprintf(&script, "%d 1 root proc%d proc%d\n", 1000+i, i, i)
	}
	script.WriteString("9000 1 root listener /usr/bin/listener\n")
	script.WriteString("EOF\n")
	withFakePS(t, script.String())
	procs, err := collectProcessesWithOptions(context.Background(), processCollectOptions{
		Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 8080, PID: 9000}},
	})
	if len(procs) != maxProcesses {
		t.Fatalf("processes len = %d, want %d", len(procs), maxProcesses)
	}
	if procs[0].PID != 9000 {
		t.Fatalf("listener PID not prioritized by collection options: %+v", procs[0])
	}
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) || !statusErr.truncated || statusErr.observation == nil ||
		statusErr.observation.Reason != models.ObservationReasonTruncated {
		t.Fatalf("err = %v, want truncated observation", err)
	}
}

func TestCollectProcessesPropagatesTruncationObservations(t *testing.T) {
	t.Run("row count truncation", func(t *testing.T) {
		var script strings.Builder
		script.WriteString("#!/bin/sh\ncat <<'EOF'\nPID PPID USER COMMAND COMMAND\n")
		for i := 0; i < maxProcesses+5; i++ {
			fmt.Fprintf(&script, "%d 1 root proc%d proc%d\n", 1000+i, i, i)
		}
		script.WriteString("EOF\n")
		withFakePS(t, script.String())
		procs, err := collectProcessesWithOptions(context.Background(), processCollectOptions{})
		if len(procs) != maxProcesses {
			t.Fatalf("processes len = %d, want %d", len(procs), maxProcesses)
		}
		var statusErr collectorStatusError
		if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial || !statusErr.truncated {
			t.Fatalf("err = %v, want partial truncated status error", err)
		}
		if statusErr.observation == nil || statusErr.observation.State != models.ObservationStateUnknown ||
			statusErr.observation.Reason != models.ObservationReasonTruncated ||
			statusErr.observation.SchemaVersion != models.CurrentObservationSchemaVersion ||
			statusErr.observation.ObservedAt == nil || statusErr.observation.ObservedAt.IsZero() {
			t.Fatalf("observation = %+v, want unknown/truncated with observed_at", statusErr.observation)
		}
	})

	t.Run("malformed lines partial", func(t *testing.T) {
		withFakePS(t, "#!/bin/sh\ncat <<'EOF'\nPID PPID USER COMMAND COMMAND\n1 0 root init init\nbad line\nEOF\n")
		procs, err := collectProcessesWithOptions(context.Background(), processCollectOptions{})
		if len(procs) != 1 {
			t.Fatalf("processes = %+v, want 1 valid process", procs)
		}
		var statusErr collectorStatusError
		if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial || statusErr.truncated {
			t.Fatalf("err = %v, want non-truncated partial status error", err)
		}
		if statusErr.observation == nil || statusErr.observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("observation = %+v, want unknown/partial", statusErr.observation)
		}
	})

	t.Run("byte truncation truncated", func(t *testing.T) {
		withFakePS(t, "#!/bin/sh\nyes '1 0 root x y' | head -c 4200000\n")
		_, err := collectProcessesWithOptions(context.Background(), processCollectOptions{})
		var statusErr collectorStatusError
		if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial || !statusErr.truncated {
			t.Fatalf("err = %v, want partial truncated status error", err)
		}
		if !strings.Contains(err.Error(), "process output truncated") {
			t.Fatalf("err = %v, want byte truncation message", err)
		}
		if statusErr.observation == nil || statusErr.observation.Reason != models.ObservationReasonTruncated {
			t.Fatalf("observation = %+v, want unknown/truncated", statusErr.observation)
		}
	})

	t.Run("inspection cap truncated", func(t *testing.T) {
		self := os.Getpid()
		script := fmt.Sprintf("#!/bin/sh\ncat <<'EOF'\nPID PPID USER COMMAND COMMAND\n1 0 root init init\n%d 0 root app app\nEOF\n", self)
		withFakePS(t, script)
		procs, err := collectProcessesWithOptions(context.Background(), processCollectOptions{
			ProcessExeInspection: true,
			MaxInspect:           1,
		})
		if len(procs) != 2 {
			t.Fatalf("processes len = %d, want 2", len(procs))
		}
		var statusErr collectorStatusError
		if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial || !statusErr.truncated {
			t.Fatalf("err = %v, want partial truncated status error", err)
		}
		if statusErr.observation == nil || statusErr.observation.Reason != models.ObservationReasonTruncated {
			t.Fatalf("observation = %+v, want unknown/truncated", statusErr.observation)
		}
		requireExeObservation(t, procs[1], models.ObservationStateUnknown, models.ObservationReasonTruncated, "")
	})
}
