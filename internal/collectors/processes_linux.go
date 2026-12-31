//go:build linux

package collectors

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxProcStatBytes    = 4 << 10
	maxProcCgroupBytes  = 4 << 10
	maxProcessExeRunes  = 512
	maxProcessCommRunes = 256
)

const procStartTimeStaleDetail = "pid_start_time_unverified_or_changed"

type procStatInfo struct {
	ppid  int
	comm  string
	start uint64
}

func parseProcStat(content string) (procStatInfo, error) {
	openIdx := strings.IndexByte(content, '(')
	closeIdx := strings.LastIndexByte(content, ')')
	if openIdx < 0 || closeIdx <= openIdx {
		return procStatInfo{}, errors.New("malformed proc stat")
	}
	comm := content[openIdx+1 : closeIdx]
	fields := strings.Fields(content[closeIdx+1:])
	if len(fields) < 20 {
		return procStatInfo{}, errors.New("malformed proc stat")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return procStatInfo{}, err
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return procStatInfo{}, err
	}
	return procStatInfo{ppid: ppid, comm: comm, start: start}, nil
}

func readProcFileBounded(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func readProcStat(path string) (procStatInfo, error) {
	data, err := readProcFileBounded(path, maxProcStatBytes)
	if err != nil {
		return procStatInfo{}, err
	}
	return parseProcStat(string(data))
}

func newExeObservation(state, reason, detail string, now time.Time) *models.Observation {
	observedAt := now
	return &models.Observation{
		State:         state,
		Reason:        reason,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &observedAt,
		Detail:        detail,
	}
}

func clearProcessExeData(proc *models.ProcessInfo) {
	proc.Exe = ""
	proc.ExeDeleted = false
	proc.ExeMemfd = false
}

func processReasonForReadError(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return models.ObservationReasonDenied
	case errors.Is(err, fs.ErrNotExist):
		return models.ObservationReasonStale
	default:
		return models.ObservationReasonPartial
	}
}

func readContainerNamespaceIndicators(procRoot string, pid, selfPID int, selfPidNS string, selfPidNSOK bool) (inContainerNS, observed bool) {
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if selfPidNSOK {
		if pidNS, err := os.Readlink(filepath.Join(pidDir, "ns", "pid")); err == nil {
			if pidNS != selfPidNS {
				inContainerNS = true
			}
			observed = true
		}
	}
	if cgroup, err := readProcFileBounded(filepath.Join(pidDir, "cgroup"), maxProcCgroupBytes); err == nil {
		lower := strings.ToLower(string(cgroup))
		for _, segment := range []string{"docker-", "/docker/", "cri-containerd-", "crio-", "libpod-", "kubepods", "/lxc/"} {
			if strings.Contains(lower, segment) {
				inContainerNS = true
				observed = true
				break
			}
		}
	}
	return inContainerNS, observed
}

func inspectProcessExesFromProc(ctx context.Context, procRoot string, selfPID int, procs []models.ProcessInfo, ports []models.ListeningSocket, maxInspect int) (truncated bool, canceled bool) {
	_ = ports
	if maxInspect <= 0 {
		maxInspect = defaultMaxProcessExeInspect
	}
	now := time.Now().UTC()
	if selfPID <= 0 {
		selfPID = os.Getpid()
	}
	selfPidNS, selfPidNSErr := os.Readlink(filepath.Join(procRoot, strconv.Itoa(selfPID), "ns", "pid"))
	selfPidNSOK := selfPidNSErr == nil

	for i := range procs {
		proc := &procs[i]
		if ctx != nil && ctx.Err() != nil {
			for j := i; j < len(procs); j++ {
				clearProcessExeData(&procs[j])
				procs[j].ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "process exe inspection canceled", now)
			}
			return truncated, true
		}
		if i >= maxInspect {
			truncated = true
			proc.StartTimeTicks = 0
			proc.InContainerNS = false
			proc.NamespaceObserved = false
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonTruncated, "", now)
			continue
		}

		pidDir := filepath.Join(procRoot, strconv.Itoa(proc.PID))
		statPath := filepath.Join(pidDir, "stat")
		before, err := readProcStat(statPath)
		if err != nil {
			proc.StartTimeTicks = 0
			proc.InContainerNS = false
			proc.NamespaceObserved = false
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, processReasonForReadError(err), "", now)
			continue
		}
		if before.start == 0 {
			proc.StartTimeTicks = 0
			proc.InContainerNS = false
			proc.NamespaceObserved = false
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, procStartTimeStaleDetail, now)
			continue
		}

		link, linkErr := os.Readlink(filepath.Join(pidDir, "exe"))
		if linkErr != nil {
			if errors.Is(linkErr, fs.ErrPermission) {
				inContainerNS, observed := readContainerNamespaceIndicators(procRoot, proc.PID, selfPID, selfPidNS, selfPidNSOK)
				after, afterErr := readProcStat(statPath)
				if afterErr != nil || after.start == 0 || after.start != before.start {
					proc.StartTimeTicks = 0
					proc.InContainerNS = false
					proc.NamespaceObserved = false
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, procStartTimeStaleDetail, now)
					continue
				}
				proc.StartTimeTicks = before.start
				proc.PPID = before.ppid
				proc.Comm = sanitizeBoundedText(before.comm, maxProcessCommRunes)
				proc.InContainerNS = inContainerNS
				proc.NamespaceObserved = observed
				clearProcessExeData(proc)
				proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonDenied, "", now)
				continue
			}
			if errors.Is(linkErr, fs.ErrNotExist) {
				check, statErr := readProcStat(statPath)
				proc.StartTimeTicks = 0
				proc.InContainerNS = false
				proc.NamespaceObserved = false
				switch {
				case statErr != nil && errors.Is(statErr, fs.ErrNotExist):
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, "", now)
				case statErr != nil:
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)
				case check.start == 0:
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, procStartTimeStaleDetail, now)
				case check.start != before.start:
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, procStartTimeStaleDetail, now)
				case proc.PID == 2 || check.ppid == 2:
					proc.StartTimeTicks = before.start
					proc.PPID = before.ppid
					proc.Comm = sanitizeBoundedText(before.comm, maxProcessCommRunes)
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateAbsent, "", "kernel_thread", now)
				default:
					clearProcessExeData(proc)
					proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, "", now)
				}
				continue
			}
			proc.StartTimeTicks = 0
			proc.InContainerNS = false
			proc.NamespaceObserved = false
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)
			continue
		}

		inContainerNS, observed := readContainerNamespaceIndicators(procRoot, proc.PID, selfPID, selfPidNS, selfPidNSOK)
		after, afterErr := readProcStat(statPath)
		if afterErr != nil || after.start == 0 || after.start != before.start {
			proc.StartTimeTicks = 0
			proc.InContainerNS = false
			proc.NamespaceObserved = false
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonStale, procStartTimeStaleDetail, now)
			continue
		}
		proc.StartTimeTicks = before.start
		proc.PPID = before.ppid
		proc.Comm = sanitizeBoundedText(before.comm, maxProcessCommRunes)
		proc.InContainerNS = inContainerNS
		proc.NamespaceObserved = observed

		deleted := strings.HasSuffix(link, " (deleted)")
		cleanPath := strings.TrimSuffix(link, " (deleted)")
		memfd := strings.HasPrefix(cleanPath, "memfd:") || strings.Contains(cleanPath, "/memfd:") ||
			strings.HasPrefix(link, "memfd:") || strings.Contains(link, "/memfd:")
		exe := sanitizeBoundedText(cleanPath, maxProcessExeRunes)
		if exe == "" {
			clearProcessExeData(proc)
			proc.ExeObservation = newExeObservation(models.ObservationStateUnknown, models.ObservationReasonPartial, "", now)
			continue
		}
		proc.Exe = exe
		proc.ExeDeleted = deleted
		proc.ExeMemfd = memfd
		proc.ExeObservation = newExeObservation(models.ObservationStatePresent, "", "", now)
	}
	return truncated, false
}

func inspectProcessExesPlatform(ctx context.Context, procs []models.ProcessInfo, ports []models.ListeningSocket, maxInspect int) (bool, error) {
	truncated, canceled := inspectProcessExesFromProc(ctx, "/proc", os.Getpid(), procs, ports, maxInspect)
	if canceled {
		err := context.Canceled
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		return truncated, statusErrorWithObservation(models.CollectorStatusPartial, err, processObservation(models.ObservationReasonPartial, time.Now().UTC()))
	}
	return truncated, nil
}
