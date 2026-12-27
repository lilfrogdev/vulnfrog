package ebpf

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const DefaultMaxBufferedEvents = 500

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

	mu     sync.Mutex
	status models.RuntimeSensorStatus
	buf    []models.RuntimeEvent

	eventsCaptured  atomic.Int64
	eventsDropped   atomic.Int64
	deliveryDropped atomic.Int64
}

// ProbeKernel reports whether the local kernel supports the eBPF runtime sensor.
func ProbeKernel() KernelInfo {
	return probeKernelPlatform()
}

func NewSensor(opts SensorOptions) *Sensor {
	if opts.MaxBuffer <= 0 {
		opts.MaxBuffer = DefaultMaxBufferedEvents
	}
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	opts.CanaryPaths = NormalizeCanaryPaths(opts.CanaryPaths)
	s := &Sensor{opts: opts}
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
	st.EventsDropped = s.eventsDropped.Load()
	st.DeliveryDropped = s.deliveryDropped.Load()
	if st.ProbesAttached == nil {
		st.ProbesAttached = []string{}
	} else {
		st.ProbesAttached = append([]string(nil), st.ProbesAttached...)
	}
	return st
}

// RecordDeliveryDropped tracks runtime events dropped during shipping separately from capture drops.
func (s *Sensor) RecordDeliveryDropped(n int64) {
	if s == nil || n <= 0 {
		return
	}
	s.deliveryDropped.Add(n)
}

// Enqueue appends evt to the bounded buffer, dropping it when the buffer is full.
func (s *Sensor) Enqueue(evt models.RuntimeEvent) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opts.MaxBuffer > 0 && len(s.buf) >= s.opts.MaxBuffer {
		s.eventsDropped.Add(1)
		return
	}
	s.buf = append(s.buf, evt)
}

// DrainEvents returns all buffered events and clears the queue.
func (s *Sensor) DrainEvents() []models.RuntimeEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.buf
	s.buf = nil
	return out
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
