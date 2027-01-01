//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const behavioralBurstPerSecond = 30

type platformState struct {
	mu            sync.Mutex
	wg            sync.WaitGroup
	rbMap         *ebpf.Map
	kdropMap      *ebpf.Map
	progs         []*ebpf.Program
	links         []io.Closer
	reader        *ringbuf.Reader
	lastTelemetry time.Time
	burstWindow   time.Time
	burstCount    int
}

type probeDef struct {
	group     string
	name      string
	eventType uint32
}

var probeDefs = []probeDef{
	{group: "sched", name: "sched_process_exec", eventType: RingEventExec},
	{group: "syscalls", name: "sys_enter_openat", eventType: RingEventFileOpen},
	{group: "syscalls", name: "sys_enter_connect", eventType: RingEventNetConnect},
	{group: "syscalls", name: "sys_enter_setuid", eventType: RingEventPrivEsc},
}

var extendedProbeDefs = []probeDef{
	{group: "syscalls", name: "sys_enter_bind", eventType: RingEventNetBind},
}

func probeDefsFor(extended bool) []probeDef {
	if !extended {
		return probeDefs
	}
	defs := make([]probeDef, 0, len(probeDefs)+len(extendedProbeDefs))
	defs = append(defs, probeDefs...)
	defs = append(defs, extendedProbeDefs...)
	return defs
}

func probeKernelPlatform() KernelInfo {
	info := KernelInfo{OS: runtime.GOOS}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.KernelVersion = strings.TrimSpace(string(raw))
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		info.BTFAvailable = true
	}
	if !info.BTFAvailable {
		info.Reason = "kernel BTF not found at /sys/kernel/btf/vmlinux; the runtime sensor needs CONFIG_DEBUG_INFO_BTF"
		return info
	}

	memlockErr := rlimit.RemoveMemlock()
	if err := features.HaveMapType(ebpf.RingBuf); err != nil {
		if isPermissionError(err) {
			info.Reason = permissionReason(err)
		} else {
			info.Reason = fmt.Sprintf("ring buffer maps are not supported by this kernel (requires Linux 5.8+): %v", err)
		}
		return info
	}
	info.RingBufOK = true
	info.Supported = true
	if memlockErr != nil && isPermissionError(memlockErr) {
		info.Reason = "memlock limit could not be raised; grant CAP_BPF and CAP_PERFMON via a systemd drop-in if probes fail to load: " + memlockErr.Error()
	}
	return info
}

func (s *Sensor) startPlatform(ctx context.Context) error {
	info := probeKernelPlatform()
	if !info.Supported {
		s.markUnavailableInfo(info.Reason, info)
		return nil
	}

	rbMap, err := ebpf.NewMap(newRingBufMapSpec())
	if err != nil {
		reason := fmt.Sprintf("create ring buffer map: %v", err)
		if isPermissionError(err) {
			reason = permissionReason(err)
		}
		s.markUnavailableInfo(reason, info)
		return nil
	}
	kdropMap, kdropErr := ebpf.NewMap(newKernelDropMapSpec())
	kdropFD := -1
	if kdropErr == nil {
		kdropFD = kdropMap.FD()
	}

	var (
		progs        []*ebpf.Program
		links        []io.Closer
		attached     []string
		failedProbes []string
	)
	for _, def := range probeDefsFor(s.opts.EnableExtendedProbes) {
		spec := buildTracepointProgramSpecFull(def.name, rbMap.FD(), kdropFD, def.eventType, uint32(os.Getpid()), s.opts.CanaryPaths, s.opts.EnableExtendedProbes)
		prog, err := ebpf.NewProgram(spec)
		if err != nil {
			failedProbes = append(failedProbes, fmt.Sprintf("%s/%s: %v", def.group, def.name, err))
			continue
		}
		l, err := attachTracepoint(def.group, def.name, prog)
		if err != nil {
			_ = prog.Close()
			failedProbes = append(failedProbes, fmt.Sprintf("%s/%s: %v", def.group, def.name, err))
			continue
		}
		progs = append(progs, prog)
		links = append(links, l)
		attached = append(attached, def.group+"/"+def.name)
	}

	if len(attached) == 0 {
		closeProbeResources(links, progs, nil, rbMap, kdropMap)
		reason := "no tracepoint probes could be attached"
		if len(failedProbes) > 0 {
			reason = strings.Join(failedProbes, "; ")
		}
		s.markUnavailableInfo(reason, info)
		return nil
	}

	reader, err := ringbuf.NewReader(rbMap)
	if err != nil {
		closeProbeResources(links, progs, nil, rbMap, kdropMap)
		s.markUnavailableInfo(fmt.Sprintf("open ring buffer reader: %v", err), info)
		return nil
	}

	s.plat.mu.Lock()
	s.plat.rbMap = rbMap
	s.plat.kdropMap = kdropMap
	s.plat.progs = progs
	s.plat.links = links
	s.plat.reader = reader
	s.plat.mu.Unlock()
	if kdropMap != nil {
		s.setKernelDropReader(func() int64 {
			s.plat.mu.Lock()
			defer s.plat.mu.Unlock()
			if s.plat.kdropMap == nil {
				return 0
			}
			var perCPU []uint64
			if err := s.plat.kdropMap.Lookup(uint32(0), &perCPU); err != nil {
				return 0
			}
			var total int64
			for _, v := range perCPU {
				if v > uint64(math.MaxInt64)-uint64(total) {
					return math.MaxInt64
				}
				total += int64(v)
			}
			return total
		})
	}

	s.setStatus(func(st *models.RuntimeSensorStatus) {
		st.Enabled = s.opts.Enabled
		st.Active = true
		st.Mode = models.RuntimeModeCoreEBPF
		st.KernelVersion = info.KernelVersion
		st.BTFAvailable = info.BTFAvailable
		st.ProbesAttached = append([]string(nil), attached...)
		st.Reason = info.Reason
		if len(failedProbes) > 0 {
			partial := "partial probe load failures: " + strings.Join(failedProbes, "; ")
			if st.Reason != "" {
				st.Reason = st.Reason + "; " + partial
			} else {
				st.Reason = partial
			}
		}
	})

	s.plat.wg.Add(1)
	go s.readLoop(ctx, reader)
	return nil
}

func (s *Sensor) readLoop(ctx context.Context, reader *ringbuf.Reader) {
	defer s.plat.wg.Done()

	stopWatcher := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = reader.Close()
		case <-stopWatcher:
		}
	}()
	defer close(stopWatcher)

	var rec ringbuf.Record
	procBuf := make([]byte, 4096)
	selfPID := uint32(os.Getpid())
	resolvCache := newResolvConfCache("/etc/resolv.conf")
	passwdCoalescer := newPasswdOpenCoalescer(passwdCoalesceWindow, passwdCoalesceMaxEntries)
	rfcFilter := newRFC6724ProbeFilter(rfc6724Holdback, rfc6724BurstSpread, rfc6724MaxPending)
	emitEvent := func(evt models.RuntimeEvent) {
		var evalCtx EvalContext
		if evt.Kind == models.RuntimeKindNetConnect && evt.DestPort == 53 && IsPublicIP(evt.DestIP) {
			evalCtx.HostDNSResolvers = resolvCache.Nameservers()
		}
		action := classifySensorEventWithContext(&evt, selfPID, s.opts.CanaryPaths, evalCtx)
		if action == sensorActionAlert || action == sensorActionBehavioral {
			if evt.PPID > 1 {
				enrichAncestorsWithBuf(s.opts.ProcRoot, &evt, procBuf)
			}
		}
		switch action {
		case sensorActionAlert:
			RedactRuntimeEvent(&evt)
			s.Enqueue(evt)
		case sensorActionBehavioral:
			if s.allowBehavioralBurst() {
				RedactRuntimeEvent(&evt)
				s.Enqueue(evt)
			} else {
				s.recordRateLimited(1)
			}
		case sensorActionBaseline:
			if s.allowBaseline() {
				RedactRuntimeEvent(&evt)
				s.Enqueue(evt)
			}
		}
	}
	for {
		if deadline, ok := rfcFilter.NextDeadline(); ok {
			// Add 1ms so epoll_wait millisecond truncation does not wake before holdback expiry.
			reader.SetDeadline(deadline.Add(time.Millisecond))
		} else {
			reader.SetDeadline(time.Time{})
		}
		err := reader.ReadInto(&rec)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				for _, expired := range rfcFilter.FlushExpired(time.Now()) {
					emitEvent(expired)
				}
				continue
			}
			for _, pending := range rfcFilter.FlushAll() {
				emitEvent(pending)
			}
			if !errors.Is(err, ringbuf.ErrClosed) && ctx.Err() == nil && !s.isStopped() {
				s.setStatus(func(st *models.RuntimeSensorStatus) {
					st.Active = false
					st.Mode = models.RuntimeModeUnavailable
					st.Reason = err.Error()
				})
			}
			return
		}
		evt, err := DecodeRingRecord(rec.RawSample)
		if err != nil {
			s.eventsDropped.Add(1)
			continue
		}
		s.eventsCaptured.Add(1)
		now := time.Now()
		// Observe non-53 connects before expiry flush so the inclusive 250ms boundary cancels cleanly.
		if evt.Kind == models.RuntimeKindNetConnect && IsPublicIP(evt.DestIP) && evt.DestPort != 53 && evt.DestPort != 0 {
			rfcFilter.ObserveNon53Connect(evt.PID, evt.DestIP, evt.DestPort, now)
		}
		for _, expired := range rfcFilter.FlushExpired(now) {
			emitEvent(expired)
		}
		switch evt.Kind {
		case models.RuntimeKindFileOpen:
			_, isCanary := matchesNormalizedCanaryPath(evt.FilePath, s.opts.CanaryPaths)
			if !securityRelevantOpenEvent(evt.FilePath, evt.OpenFlags, s.opts.EnableExtendedProbes) && !isCanary && !isPasswdPath(evt.FilePath) {
				continue
			}
			if !isCanary && isPasswdPath(evt.FilePath) && !passwdCoalescer.allow(evt.UID, evt.PID, now) {
				continue
			}
		case models.RuntimeKindNetConnect:
			if !IsPublicIP(evt.DestIP) && !IsBehavioralCandidate(&evt) {
				continue
			}
		case models.RuntimeKindNetBind:
			if evt.DestPort == 0 {
				continue
			}
		case models.RuntimeKindExec, models.RuntimeKindPrivEsc:
		default:
			continue
		}
		podUID := enrichFromProcWithPodUID(s.opts.ProcRoot, &evt, procBuf)
		if s.opts.PodEnricher != nil {
			EnrichPodMetadata(&evt, podUID, s.opts.PodEnricher)
		}
		if evt.Kind == models.RuntimeKindNetConnect && evt.DestPort == 53 && IsPublicIP(evt.DestIP) {
			hostResolvers := resolvCache.Nameservers()
			if isRFC6724ProbeCandidate(&evt, hostResolvers) {
				for _, evicted := range rfcFilter.AddPort53(evt, now) {
					emitEvent(evicted)
				}
				continue
			}
		}
		emitEvent(evt)
	}
}

func securityRelevantPath(path string) bool {
	p := strings.ToLower(path)
	for _, marker := range []string{"shadow", "opasswd", "/.ssh/id_", "docker.sock", "containerd.sock", "release_agent", "notify_on_release", "/proc/1/ns/", "/proc/1/root", "core_pattern", "uevent_helper"} {
		if strings.Contains(p, marker) {
			return true
		}
	}
	return false
}

func securityRelevantOpenEvent(path string, openFlags uint32, extended bool) bool {
	return securityRelevantPath(path) || (extended && isPersistenceWritePath(path, openFlags))
}

func (s *Sensor) allowBaseline() bool {
	s.plat.mu.Lock()
	defer s.plat.mu.Unlock()
	now := time.Now()
	if now.Sub(s.plat.lastTelemetry) < time.Second {
		return false
	}
	s.plat.lastTelemetry = now
	return true
}

// allowBehavioralBurst permits a higher, still bounded, rate for recon/exploit tooling.
func (s *Sensor) allowBehavioralBurst() bool {
	s.plat.mu.Lock()
	defer s.plat.mu.Unlock()
	now := time.Now()
	if s.plat.burstWindow.IsZero() || now.Sub(s.plat.burstWindow) >= time.Second {
		s.plat.burstWindow = now
		s.plat.burstCount = 0
	}
	if s.plat.burstCount >= behavioralBurstPerSecond {
		return false
	}
	s.plat.burstCount++
	return true
}

func (s *Sensor) stopPlatform() error {
	s.freezeKernelDropped()
	s.plat.mu.Lock()
	reader := s.plat.reader
	links := s.plat.links
	progs := s.plat.progs
	rbMap := s.plat.rbMap
	kdropMap := s.plat.kdropMap
	s.plat.reader = nil
	s.plat.links = nil
	s.plat.progs = nil
	s.plat.rbMap = nil
	s.plat.kdropMap = nil
	s.plat.mu.Unlock()

	var firstErr error
	if reader != nil {
		if err := reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			firstErr = err
		}
	}
	s.plat.wg.Wait()
	closeProbeResources(links, progs, nil, rbMap, kdropMap)
	return firstErr
}

func closeProbeResources(links []io.Closer, progs []*ebpf.Program, reader *ringbuf.Reader, rbMap, kdropMap *ebpf.Map) {
	if reader != nil {
		_ = reader.Close()
	}
	for _, l := range links {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, p := range progs {
		if p != nil {
			_ = p.Close()
		}
	}
	if rbMap != nil {
		_ = rbMap.Close()
	}
	if kdropMap != nil {
		_ = kdropMap.Close()
	}
}

type tracepointAttachment struct {
	primary  link.Link
	extraFDs []int
}

func (a *tracepointAttachment) Close() error {
	var errs []error
	// Close extra per-CPU perf FDs before detaching the BPF link so our program's 0 return suppresses perf output.
	for _, fd := range a.extraFDs {
		if err := unix.Close(fd); err != nil && !errors.Is(err, unix.EBADF) {
			errs = append(errs, err)
		}
	}
	a.extraFDs = nil
	if a.primary != nil {
		if err := a.primary.Close(); err != nil {
			errs = append(errs, err)
		}
		a.primary = nil
	}
	return errors.Join(errs...)
}

// attachTracepoint keeps per-CPU perf lists non-empty for sys_enter_* probes on kernels with the 2c2b322acdcc regression.
func attachTracepoint(group, name string, prog *ebpf.Program) (io.Closer, error) {
	primary, err := link.Tracepoint(group, name, prog, nil)
	if err != nil {
		return nil, err
	}
	if group != "syscalls" || !strings.HasPrefix(name, "sys_enter_") {
		return primary, nil
	}
	tid, err := tracepointEventID(group, name)
	if err != nil {
		_ = primary.Close()
		return nil, err
	}
	cpus, err := onlineCPUs()
	if err != nil {
		_ = primary.Close()
		return nil, fmt.Errorf("discover online cpus for %s/%s: %w", group, name, err)
	}
	extraFDs := make([]int, 0, max(0, len(cpus)-1))
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_TRACEPOINT,
		Config:      tid,
		Sample_type: unix.PERF_SAMPLE_RAW,
		Sample:      1,
		Wakeup:      1,
	}
	for _, cpu := range cpus {
		if cpu == 0 {
			continue
		}
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			if errors.Is(err, unix.ENODEV) {
				continue
			}
			for _, openFD := range extraFDs {
				_ = unix.Close(openFD)
			}
			_ = primary.Close()
			return nil, fmt.Errorf("open per-cpu perf tracepoint %s/%s cpu %d: %w", group, name, cpu, err)
		}
		extraFDs = append(extraFDs, fd)
	}
	return &tracepointAttachment{primary: primary, extraFDs: extraFDs}, nil
}

func tracepointEventID(group, name string) (uint64, error) {
	var (
		raw []byte
		err error
	)
	for _, base := range []string{"/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"} {
		raw, err = os.ReadFile(fmt.Sprintf("%s/%s/%s/id", base, group, name))
		if err == nil {
			break
		}
	}
	if err != nil {
		return 0, fmt.Errorf("read tracepoint event id %s/%s: %w", group, name, err)
	}
	tid, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse tracepoint event id %s/%s: %w", group, name, err)
	}
	return tid, nil
}

func onlineCPUs() ([]int, error) {
	return readOnlineCPUs("/sys/devices/system/cpu/online")
}

func readOnlineCPUs(path string) ([]int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	cpus, err := parseOnlineCPUs(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(cpus) == 0 {
		return nil, fmt.Errorf("empty online cpu list in %s", path)
	}
	return cpus, nil
}

func parseCPUIndex(raw string) (int, error) {
	const maxCPUIndex = 65535
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, fmt.Errorf("invalid cpu index %q", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid cpu index %q", raw)
		}
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || v > maxCPUIndex {
		return 0, fmt.Errorf("invalid cpu index %q", raw)
	}
	return int(v), nil
}

func parseOnlineCPUs(raw string) ([]int, error) {
	trimmed := strings.TrimSuffix(raw, "\n")
	if trimmed == "" {
		return nil, errors.New("empty online cpu list")
	}
	seen := make(map[int]struct{})
	for _, part := range strings.Split(trimmed, ",") {
		if part == "" {
			return nil, fmt.Errorf("empty cpu range element in %q", raw)
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := parseCPUIndex(loStr)
			hi, err2 := parseCPUIndex(hiStr)
			if err1 != nil || err2 != nil || hi < lo {
				return nil, fmt.Errorf("invalid cpu range %q", part)
			}
			for cpu := lo; cpu <= hi; cpu++ {
				seen[cpu] = struct{}{}
			}
			continue
		}
		cpu, err := parseCPUIndex(part)
		if err != nil {
			return nil, err
		}
		seen[cpu] = struct{}{}
	}
	cpus := make([]int, 0, len(seen))
	for cpu := range seen {
		cpus = append(cpus, cpu)
	}
	sort.Ints(cpus)
	return cpus, nil
}

func (s *Sensor) markUnavailableInfo(reason string, info KernelInfo) {
	s.setStatus(func(st *models.RuntimeSensorStatus) {
		st.Enabled = s.opts.Enabled
		st.Active = false
		st.Mode = models.RuntimeModeUnavailable
		st.KernelVersion = info.KernelVersion
		st.BTFAvailable = info.BTFAvailable
		st.ProbesAttached = []string{}
		st.Reason = reason
	})
}

func isPermissionError(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

func permissionReason(err error) string {
	return fmt.Sprintf("permission denied probing eBPF capabilities (%v); grant CAP_BPF and CAP_PERFMON, e.g. AmbientCapabilities=CAP_BPF CAP_PERFMON in a systemd drop-in, or run as root", err)
}
