package collectors

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxProcesses          = 500
	maxProcessArgs        = 512
	maxServices           = 500
	maxCommandOutputBytes = 4 << 20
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

// ParseProcessList parses `ps -eo pid,ppid,user,comm,args` output, stripping process arguments.
func ParseProcessList(output string) []models.ProcessInfo {
	return ParseProcessListWithOptions(output, false)
}

// ParseProcessListWithOptions parses `ps` output, optionally retaining scrubbed arguments.
func ParseProcessListWithOptions(output string, retainArgs bool) []models.ProcessInfo {
	processes := []models.ProcessInfo{}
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
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		rawArgs := strings.TrimSpace(args)
		if retainArgs {
			rawArgs = strings.Join(strings.Fields(rawArgs), " ")
		}
		processes = append(processes, models.ProcessInfo{
			PID:  pid,
			PPID: ppid,
			User: fields[2],
			Comm: fields[3],
			Args: SummarizeProcessArgs(fields[3], rawArgs, retainArgs),
		})
		if len(processes) >= maxProcesses {
			break
		}
	}
	return processes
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

func CollectProcesses(ctx context.Context) ([]models.ProcessInfo, error) {
	return collectProcesses(ctx, false)
}

func collectProcesses(ctx context.Context, retainArgs bool) ([]models.ProcessInfo, error) {
	var out cappedBuffer
	out.remaining = maxCommandOutputBytes
	cmd := commandContext(ctx, "ps", "-eo", "pid,ppid,user,comm,args")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return []models.ProcessInfo{}, statusError(models.CollectorStatusUnavailable, fmt.Errorf("ps failed: %w", err))
	}
	processes := ParseProcessListWithOptions(out.String(), retainArgs)
	if out.truncated {
		return processes, statusError(models.CollectorStatusPartial, errors.New("process output truncated"))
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
