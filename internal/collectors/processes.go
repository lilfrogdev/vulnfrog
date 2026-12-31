package collectors

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxProcesses                = 500
	maxProcessArgs              = 512
	maxServices                 = 500
	maxCommandOutputBytes       = 4 << 20
	maxProcessExeInspect        = 500
	defaultMaxProcessExeInspect = 500
)

// Maps systemd service base names to matching process command names.
var serviceProcessAliases = map[string][]string{
	"ssh":          {"sshd"},
	"sshd":         {"ssh"},
	"postgresql":   {"postgres", "postmaster"},
	"postgres":     {"postgresql"},
	"redis":        {"redis-server"},
	"redis-server": {"redis"},
	"mysql":        {"mysqld"},
	"mariadb":      {"mariadbd", "mysqld"},
	"apache2":      {"httpd"},
	"httpd":        {"apache2"},
	"docker":       {"dockerd"},
	"dockerd":      {"docker"},
	"cron":         {"crond"},
	"crond":        {"cron"},
	"rsyslog":      {"rsyslogd"},
	"rsyslogd":     {"rsyslog"},
}

var highValueProcessComms = map[string]struct{}{
	"sshd": {}, "systemd": {}, "systemd-journal": {}, "systemd-udevd": {},
	"cron": {}, "crond": {}, "redis-server": {}, "nginx": {}, "postgres": {},
	"mysqld": {}, "mariadbd": {}, "dockerd": {}, "containerd": {}, "kubelet": {},
	"rsyslogd": {}, "auditd": {}, "dbus-daemon": {},
}

type processListParseResult struct {
	Processes    []models.ProcessInfo
	Malformed    int
	RowTruncated bool
}

func isKernelThreadIdentity(pid, ppid int) bool {
	return pid == 2 || ppid == 2
}

func isPrioritizedProcess(pid, ppid int, comm string) bool {
	if isKernelThreadIdentity(pid, ppid) {
		return false
	}
	comm = strings.TrimSpace(comm)
	if len(comm) > 2 && strings.HasPrefix(comm, "[") && strings.HasSuffix(comm, "]") {
		return true
	}
	_, ok := highValueProcessComms[strings.ToLower(comm)]
	return ok
}

func listenerPIDSet(ports []models.ListeningSocket) map[int]struct{} {
	pids := make(map[int]struct{})
	for _, socket := range ports {
		if socket.PID > 0 {
			pids[socket.PID] = struct{}{}
		}
	}
	return pids
}

// ParseProcessList parses `ps -eo pid,ppid,user,comm,args` output, stripping process arguments.
func ParseProcessList(output string) []models.ProcessInfo {
	return ParseProcessListWithOptions(output, false)
}

// ParseProcessListWithOptions parses `ps` output, optionally retaining scrubbed arguments.
func ParseProcessListWithOptions(output string, retainArgs bool) []models.ProcessInfo {
	return parseProcessList(output, retainArgs, nil).Processes
}

func parseProcessList(output string, retainArgs bool, listenerPIDs map[int]struct{}) processListParseResult {
	result := processListParseResult{Processes: []models.ProcessInfo{}}
	type processCandidate struct {
		pid      int
		ppid     int
		user     string
		comm     string
		rawArgs  string
		priority int
	}
	parsed := []processCandidate{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		var fields [4]string
		count := 0
		args := line
		for field := range strings.FieldsSeq(line) {
			fields[count] = field
			count++
			args = args[strings.Index(args, field)+len(field):]
			if count == len(fields) {
				break
			}
		}
		if count < len(fields) {
			result.Malformed++
			continue
		}
		if fields[0] == "PID" && fields[1] == "PPID" {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			result.Malformed++
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			result.Malformed++
			continue
		}
		priority := 2
		if _, ok := listenerPIDs[pid]; ok {
			priority = 0
		} else if isPrioritizedProcess(pid, ppid, fields[3]) {
			priority = 1
		} else if isKernelThreadIdentity(pid, ppid) {
			priority = 3
		}
		parsed = append(parsed, processCandidate{
			pid:      pid,
			ppid:     ppid,
			user:     fields[2],
			comm:     fields[3],
			rawArgs:  strings.TrimSpace(args),
			priority: priority,
		})
	}
	sort.SliceStable(parsed, func(i, j int) bool {
		if parsed[i].priority != parsed[j].priority {
			return parsed[i].priority < parsed[j].priority
		}
		return parsed[i].pid < parsed[j].pid
	})
	if len(parsed) > maxProcesses {
		result.RowTruncated = true
		parsed = parsed[:maxProcesses]
	}
	result.Processes = make([]models.ProcessInfo, 0, len(parsed))
	for _, p := range parsed {
		rawArgs := p.rawArgs
		if retainArgs {
			rawArgs = strings.Join(strings.Fields(rawArgs), " ")
		}
		result.Processes = append(result.Processes, models.ProcessInfo{
			PID:  p.pid,
			PPID: p.ppid,
			User: p.user,
			Comm: p.comm,
			Args: SummarizeProcessArgs(p.comm, rawArgs, retainArgs),
		})
	}
	return result
}

// ParseSystemdServices parses `systemctl list-units --type=service --no-legend` output.
func ParseSystemdServices(output string) []models.ServiceInfo {
	services := []models.ServiceInfo{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "\u25cf") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "\u25cf"))
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		unit := fields[0]
		if !strings.HasSuffix(unit, ".service") {
			continue
		}
		service := models.ServiceInfo{
			Unit:        unit,
			ActiveState: fields[2],
		}
		if len(fields) > 3 {
			service.SubState = fields[3]
		}
		if len(fields) > 4 {
			service.Description = strings.Join(fields[4:], " ")
		}
		services = append(services, service)
		if len(services) >= maxServices {
			break
		}
	}
	return services
}

// CorrelateServicesWithProcesses fills PID/Process/User by matching unit names to processes.
func CorrelateServicesWithProcesses(services []models.ServiceInfo, procs []models.ProcessInfo) []models.ServiceInfo {
	correlated := make([]models.ServiceInfo, len(services))
	copy(correlated, services)

	byComm := map[string]models.ProcessInfo{}
	for _, proc := range procs {
		key := strings.ToLower(strings.TrimSpace(proc.Comm))
		if key == "" {
			continue
		}
		if existing, ok := byComm[key]; !ok || proc.PID < existing.PID {
			byComm[key] = proc
		}
	}

	for i, service := range correlated {
		base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(service.Unit), ".service"))
		if at := strings.IndexByte(base, '@'); at >= 0 {
			base = base[:at]
		}
		if base == "" {
			continue
		}
		candidates := append([]string{base, base + "d"}, serviceProcessAliases[base]...)
		for _, candidate := range candidates {
			proc, ok := byComm[candidate]
			if !ok {
				continue
			}
			correlated[i].PID = proc.PID
			correlated[i].Process = proc.Comm
			correlated[i].User = proc.User
			break
		}
	}
	return correlated
}

type processCollectOptions struct {
	RetainArgs           bool
	Ports                []models.ListeningSocket
	ProcessExeInspection bool
	MaxInspect           int
}

func processObservation(reason string, now time.Time) *models.Observation {
	observedAt := now
	return &models.Observation{
		State:         models.ObservationStateUnknown,
		Reason:        reason,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &observedAt,
	}
}

func CollectProcesses(ctx context.Context) ([]models.ProcessInfo, error) {
	return collectProcesses(ctx, false)
}

func collectProcesses(ctx context.Context, retainArgs bool) ([]models.ProcessInfo, error) {
	return collectProcessesWithOptions(ctx, processCollectOptions{RetainArgs: retainArgs})
}

func collectProcessesWithOptions(ctx context.Context, opts processCollectOptions) ([]models.ProcessInfo, error) {
	var out cappedBuffer
	out.remaining = maxCommandOutputBytes
	cmd := commandContext(ctx, "ps", "-eo", "pid,ppid,user,comm,args")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return []models.ProcessInfo{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("ps failed: %w", err))
	}
	parsed := parseProcessList(out.String(), opts.RetainArgs, listenerPIDSet(opts.Ports))
	processes := parsed.Processes
	var inspectionErr error
	inspectionTruncated := false
	if opts.ProcessExeInspection {
		maxInspect := opts.MaxInspect
		if maxInspect <= 0 {
			maxInspect = maxProcessExeInspect
		}
		inspectionTruncated, inspectionErr = inspectProcessExesPlatform(ctx, processes, opts.Ports, maxInspect)
	}
	if inspectionErr != nil {
		return processes, inspectionErr
	}
	now := time.Now().UTC()
	if out.truncated || parsed.RowTruncated || inspectionTruncated {
		var reasons []string
		if out.truncated {
			reasons = append(reasons, "process output truncated")
		}
		if parsed.RowTruncated {
			reasons = append(reasons, fmt.Sprintf("process list truncated at %d", maxProcesses))
		}
		if inspectionTruncated {
			reasons = append(reasons, "process exe inspection truncated")
		}
		return processes, truncatedStatusErrorWithObservation(
			models.CollectorStatusPartial,
			errors.New(strings.Join(reasons, "; ")),
			processObservation(models.ObservationReasonTruncated, now),
		)
	}
	if parsed.Malformed > 0 {
		return processes, statusErrorWithObservation(
			models.CollectorStatusPartial,
			fmt.Errorf("process output contained %d malformed line(s)", parsed.Malformed),
			processObservation(models.ObservationReasonPartial, now),
		)
	}
	return processes, nil
}

func CollectServices(ctx context.Context) ([]models.ServiceInfo, error) {
	if _, found := lookupSafeBinary("systemctl"); !found {
		return []models.ServiceInfo{}, statusError(models.CollectorStatusUnsupported, errors.New("systemctl not found"))
	}

	var out cappedBuffer
	out.remaining = maxCommandOutputBytes
	cmd := commandContext(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return []models.ServiceInfo{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("systemctl failed: %w", err))
	}
	services := ParseSystemdServices(out.String())
	if out.truncated {
		return services, statusError(models.CollectorStatusPartial, errors.New("systemctl output truncated"))
	}
	return services, nil
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count >= limit {
			return s[:i]
		}
		count++
	}
	return s
}
