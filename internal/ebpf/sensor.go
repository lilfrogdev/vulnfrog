package ebpf

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	DefaultMaxBufferedEvents = 1000
	DefaultMaxCriticalEvents = 128
)

type KernelInfo struct {
	OS            string
	KernelVersion string
	BTFAvailable  bool
	RingBufOK     bool
	Supported     bool
	Reason        string
}

type SensorOptions struct {
	Enabled              bool
	MaxBuffer            int
	MaxCriticalBuffer    int
	ProcRoot             string
	CanaryPaths          []string
	EnableExtendedProbes bool
	PodEnricher          PodMetadataResolver
}

// Sensor captures runtime events from the kernel and exposes a bounded queue.
type Sensor struct {
	opts SensorOptions
	plat platformState

	lifecycleMu sync.Mutex
	started     bool
	stopped     atomic.Bool

	mu               sync.Mutex
	status           models.RuntimeSensorStatus
	buf              []models.RuntimeEvent
	critBuf          []models.RuntimeEvent
	freshCriticalSeq uint64
	ackedCriticalSeq uint64
	freshCritCount   int
	urgentCh         chan struct{}
	highWaterCh      chan struct{}

	kernelDropMu     sync.Mutex
	kernelDropReader func() int64
	frozenKernelDrop int64

	eventsCaptured    atomic.Int64
	eventsDropped     atomic.Int64
	eventsRateLimited atomic.Uint64
	deliveryDropped   atomic.Int64
}

// ProbeKernel reports whether the local kernel supports the eBPF runtime sensor.
func ProbeKernel() KernelInfo {
	return probeKernelPlatform()
}

func NewSensor(opts SensorOptions) *Sensor {
	if opts.MaxBuffer <= 0 {
		opts.MaxBuffer = DefaultMaxBufferedEvents
	}
	if opts.MaxCriticalBuffer <= 0 {
		opts.MaxCriticalBuffer = DefaultMaxCriticalEvents
	}
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	opts.CanaryPaths = NormalizeCanaryPaths(opts.CanaryPaths)
	s := &Sensor{opts: opts, urgentCh: make(chan struct{}, 1), highWaterCh: make(chan struct{}, 1)}
	s.status = models.RuntimeSensorStatus{
		Enabled:   opts.Enabled,
		Active:    false,
		Mode:      models.RuntimeModeDisabled,
		UpdatedAt: time.Now().UTC(),
	}
	if opts.Enabled {
		s.status.Mode = models.RuntimeModeUnavailable
		s.status.Reason = "eBPF runtime sensor not started"
	}
	return s
}

// Start initializes the platform sensor. It is safe to call more than once.
func (s *Sensor) Start(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.stopped.Load() || s.started {
		return nil
	}
	s.started = true

	if !s.opts.Enabled {
		s.setStatus(func(st *models.RuntimeSensorStatus) {
			st.Enabled = false
			st.Active = false
			st.Mode = models.RuntimeModeDisabled
			st.Reason = "eBPF runtime sensor disabled by configuration"
		})
		return nil
	}
	if err := s.startPlatform(ctx); err != nil {
		s.markUnavailable(err.Error())
		return err
	}
	return nil
}

// Stop tears down the platform sensor. It is safe to call more than once.
func (s *Sensor) Stop() error {
	if s == nil {
		return nil
	}
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.stopped.Load() {
		return nil
	}
	s.stopped.Store(true)
	started := s.started
	s.started = false

	if !started {
		s.setStatus(func(st *models.RuntimeSensorStatus) { st.Active = false })
		return nil
	}
	err := s.stopPlatform()
	s.setStatus(func(st *models.RuntimeSensorStatus) {
		st.Active = false
		if err != nil {
			st.Reason = err.Error()
		}
	})
	return err
}

// Status returns a thread-safe snapshot of the sensor status.
func (s *Sensor) Status() models.RuntimeSensorStatus {
	if s == nil {
		return models.RuntimeSensorStatus{}
	}
	s.mu.Lock()
	st := s.status
	s.mu.Unlock()
	st.EventsCaptured = s.eventsCaptured.Load()
	st.EventsDropped = s.eventsDropped.Load() + s.kernelDroppedTotal()
	st.EventsRateLimited = s.eventsRateLimited.Load()
	st.DeliveryDropped = s.deliveryDropped.Load()
	if st.ProbesAttached == nil {
		st.ProbesAttached = []string{}
	} else {
		st.ProbesAttached = append([]string(nil), st.ProbesAttached...)
	}
	return st
}

func (s *Sensor) recordRateLimited(n uint64) {
	s.eventsRateLimited.Add(n)
}

func (s *Sensor) setKernelDropReader(fn func() int64) {
	s.kernelDropMu.Lock()
	defer s.kernelDropMu.Unlock()
	s.kernelDropReader = fn
}

func (s *Sensor) freezeKernelDropped() {
	s.kernelDropMu.Lock()
	defer s.kernelDropMu.Unlock()
	if s.kernelDropReader != nil {
		s.frozenKernelDrop = max(s.frozenKernelDrop, s.kernelDropReader())
		s.kernelDropReader = nil
	}
}

func (s *Sensor) kernelDroppedTotal() int64 {
	s.kernelDropMu.Lock()
	defer s.kernelDropMu.Unlock()
	if s.kernelDropReader != nil {
		return max(s.frozenKernelDrop, s.kernelDropReader())
	}
	return s.frozenKernelDrop
}

// RecordDeliveryDropped tracks runtime events dropped during shipping separately from capture drops.
func (s *Sensor) RecordDeliveryDropped(n int64) {
	if s == nil || n <= 0 {
		return
	}
	s.deliveryDropped.Add(n)
}

func ensureEventID(evt *models.RuntimeEvent) {
	if evt == nil {
		return
	}
	if evt.ID == "" {
		evt.ID = id.New("rte")
	}
}

func (s *Sensor) signalUrgentLocked() {
	select {
	case s.urgentCh <- struct{}{}:
	default:
	}
}

// Enqueue lets high severity events displace the oldest informational event.
func (s *Sensor) Enqueue(evt models.RuntimeEvent) {
	if s == nil {
		return
	}
	ensureEventID(&evt)
	s.mu.Lock()
	defer s.mu.Unlock()
	if evt.Severity == models.SeverityCritical {
		if s.opts.MaxCriticalBuffer > 0 && len(s.critBuf) >= s.opts.MaxCriticalBuffer {
			s.eventsDropped.Add(1)
			return
		}
		s.critBuf = append(s.critBuf, evt)
		s.freshCriticalSeq++
		s.freshCritCount++
		s.signalUrgentLocked()
		return
	}
	if s.opts.MaxBuffer > 0 && len(s.buf) >= s.opts.MaxBuffer {
		s.eventsDropped.Add(1)
		if models.SeverityRank(evt.Severity) < models.SeverityRank(models.SeverityHigh) {
			return
		}
		i := 0
		for i < len(s.buf) && s.buf[i].Severity != "" && s.buf[i].Severity != models.SeverityInfo {
			i++
		}
		if i == len(s.buf) {
			return
		}
		s.buf = slices.Delete(s.buf, i, i+1)
	}
	s.buf = append(s.buf, evt)
	if s.hasHighWaterLocked() {
		select {
		case s.highWaterCh <- struct{}{}:
		default:
		}
	}
}

// RequeueFailed prepends failed delivery events ahead of buffered events without signaling fresh urgency.
func (s *Sensor) RequeueFailed(events []models.RuntimeEvent) {
	if s == nil || len(events) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var failedCrit, failedNorm []models.RuntimeEvent
	for i := range events {
		evt := events[i]
		ensureEventID(&evt)
		if evt.Severity == models.SeverityCritical {
			failedCrit = append(failedCrit, evt)
		} else {
			failedNorm = append(failedNorm, evt)
		}
	}

	critLimit := s.opts.MaxCriticalBuffer
	if critLimit <= 0 {
		critLimit = DefaultMaxCriticalEvents
	}
	normLimit := s.opts.MaxBuffer
	if normLimit <= 0 {
		normLimit = DefaultMaxBufferedEvents
	}

	if len(failedCrit) > 0 {
		keepFailed := failedCrit
		if len(keepFailed) > critLimit {
			s.deliveryDropped.Add(int64(len(keepFailed) - critLimit))
			keepFailed = keepFailed[:critLimit]
		}
		remaining := critLimit - len(keepFailed)
		keepExisting := s.critBuf
		if len(keepExisting) > remaining {
			s.deliveryDropped.Add(int64(len(keepExisting) - remaining))
			keepExisting = keepExisting[:remaining]
		}
		crit := make([]models.RuntimeEvent, 0, len(keepFailed)+len(keepExisting))
		crit = append(crit, keepFailed...)
		crit = append(crit, keepExisting...)
		s.critBuf = crit
	}

	if len(failedNorm) > 0 {
		keepFailed := failedNorm
		if len(keepFailed) > normLimit {
			s.deliveryDropped.Add(int64(len(keepFailed) - normLimit))
			keepFailed = keepFailed[:normLimit]
		}
		remaining := normLimit - len(keepFailed)
		keepExisting := s.buf
		if len(keepExisting) > remaining {
			s.deliveryDropped.Add(int64(len(keepExisting) - remaining))
			keepExisting = keepExisting[:remaining]
		}
		buf := make([]models.RuntimeEvent, 0, len(keepFailed)+len(keepExisting))
		buf = append(buf, keepFailed...)
		buf = append(buf, keepExisting...)
		s.buf = buf
	}

	remainingFresh := critLimit - len(failedCrit)
	if remainingFresh < 0 {
		remainingFresh = 0
	}
	if s.freshCritCount > remainingFresh {
		s.freshCritCount = remainingFresh
	}
	if s.freshCritCount == 0 {
		s.ackedCriticalSeq = s.freshCriticalSeq
	}
}

// DrainEvents returns all buffered events, critical first, and clears the queue.
func (s *Sensor) DrainEvents() []models.RuntimeEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []models.RuntimeEvent
	if len(s.critBuf) > 0 || len(s.buf) > 0 {
		out = make([]models.RuntimeEvent, 0, len(s.critBuf)+len(s.buf))
		out = append(out, s.critBuf...)
		out = append(out, s.buf...)
	}
	s.critBuf = nil
	s.buf = nil
	s.freshCritCount = 0
	s.ackedCriticalSeq = s.freshCriticalSeq
	return out
}

// HasPendingUrgent reports whether a fresh critical event is buffered and unacknowledged.
func (s *Sensor) HasPendingUrgent() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.freshCriticalSeq > s.ackedCriticalSeq && s.freshCritCount > 0
}

// UrgentNotify returns the buffered urgency notification channel.
func (s *Sensor) UrgentNotify() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.urgentCh
}

func (s *Sensor) hasHighWaterLocked() bool {
	return s.opts.MaxBuffer > 0 && len(s.buf)*4 >= s.opts.MaxBuffer*3
}

func (s *Sensor) HasHighWater() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasHighWaterLocked()
}

func (s *Sensor) HighWaterNotify() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.highWaterCh
}

func (s *Sensor) isStopped() bool {
	return s.stopped.Load()
}

func (s *Sensor) setStatus(mut func(*models.RuntimeSensorStatus)) {
	s.mu.Lock()
	mut(&s.status)
	s.status.UpdatedAt = time.Now().UTC()
	s.mu.Unlock()
}

func (s *Sensor) markUnavailable(reason string) {
	s.setStatus(func(st *models.RuntimeSensorStatus) {
		st.Enabled = s.opts.Enabled
		st.Active = false
		st.Mode = models.RuntimeModeUnavailable
		st.Reason = reason
	})
}
