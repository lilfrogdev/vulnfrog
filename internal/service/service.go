package service

import (
	"time"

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
	Store                                   store.Store
	LogStore                                logstore.LogStore
	DemoMode, AirgapMode, DisableOSVNetwork bool
	IsKEV                                   func(string) bool
	AnalysisPending                         func(string, []string) int
	AdvisoryHealth                          func() AdvisoryHealth
	StaleSnapshotThreshold                  time.Duration
	Now                                     func() time.Time
}
type Services struct {
	Fleet   *FleetService
	Host    *HostService
	Finding *FindingService
}

func New(opts Options) *Services {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Services{Fleet: &FleetService{opts}, Host: &HostService{opts}, Finding: &FindingService{opts}}
}
