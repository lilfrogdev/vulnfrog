package service

import (
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const DefaultStaleSnapshotThreshold = time.Hour

type AdvisoryHealth struct {
	Status        string
	LastRefreshAt *time.Time
	LastError     string
}
type Options struct {
	Store                         store.Store
	LogStore                      logstore.LogStore
	AirgapMode, DisableOSVNetwork bool
	IsKEV                         func(string) bool
	AnalysisPending               func(string, []string) int
	AdvisoryHealth                func() AdvisoryHealth
	StaleSnapshotThreshold        time.Duration
	OutboxLeaseDuration           time.Duration
	OutboxRetryBackoff            time.Duration
	Now                           func() time.Time
	WakeOutbox                    func()
	RuntimeOverseer               *RuntimeWatchdogOverseer
}
type Services struct {
	Fleet   *FleetService
	Host    *HostService
	Finding *FindingService
	Audit   *audit.Service
}

func (s *Services) RuntimeOverseer() *RuntimeWatchdogOverseer {
	if s == nil || s.Fleet == nil {
		return nil
	}
	return s.Fleet.opts.RuntimeOverseer
}

func (s *Services) SetRuntimeOverseer(o *RuntimeWatchdogOverseer) {
	if s == nil {
		return
	}
	if s.Fleet != nil {
		s.Fleet.opts.RuntimeOverseer = o
	}
	if s.Host != nil {
		s.Host.opts.RuntimeOverseer = o
	}
}

func New(opts Options) *Services {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Services{
		Fleet:   &FleetService{opts},
		Host:    &HostService{opts},
		Finding: &FindingService{opts},
		Audit: audit.NewService(audit.ServiceOptions{
			Store:         opts.Store,
			LogStore:      opts.LogStore,
			LeaseDuration: opts.OutboxLeaseDuration,
			RetryBackoff:  opts.OutboxRetryBackoff,
			OnOutboxWake:  opts.WakeOutbox,
			Now:           opts.Now,
		}),
	}
}
