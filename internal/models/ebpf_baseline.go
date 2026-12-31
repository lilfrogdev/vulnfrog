package models

import "time"

type EBPFBaselineStatus string

const (
	EBPFBaselineStatusLearning  EBPFBaselineStatus = "learning"
	EBPFBaselineStatusCandidate EBPFBaselineStatus = "candidate"
	EBPFBaselineStatusActive    EBPFBaselineStatus = "active"
	EBPFBaselineStatusFrozen    EBPFBaselineStatus = "frozen"

	MaxEBPFBaselineProcessEntries        = 256
	MaxEBPFBaselineEgressEntries         = 256
	MaxEBPFBaselinesPerHost              = 64
	DefaultEBPFBaselineMinObservations   = int64(50)
	DefaultEBPFBaselineMinLearningWindow = 24 * time.Hour
	MaxEBPFBaselineFieldBytes            = 256
)

func ValidEBPFBaselineStatus(s EBPFBaselineStatus) bool {
	switch s {
	case EBPFBaselineStatusLearning, EBPFBaselineStatusCandidate, EBPFBaselineStatusActive, EBPFBaselineStatusFrozen:
		return true
	}
	return false
}

type EBPFBaselineProcessEntry struct {
	Comm           string    `json:"comm"`
	ExePath        string    `json:"exe_path"`
	ParentComm     string    `json:"parent_comm,omitempty"`
	UID            uint32    `json:"uid"`
	ContainerScope string    `json:"container_scope"`
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	Count          int64     `json:"count"`
}

type EBPFBaselineEgressEntry struct {
	Comm        string    `json:"comm"`
	DstPort     uint16    `json:"dst_port"`
	Proto       string    `json:"proto"`
	DstScope    string    `json:"dst_scope"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	Count       int64     `json:"count"`
}

type EBPFBaselineDelta struct {
	ObservationDelta   int64
	CriticalAlertDelta int64
	ProcessDeltas      []EBPFBaselineProcessEntry
	EgressDeltas       []EBPFBaselineEgressEntry
	MinObservations    int64
	MinLearningWindow  time.Duration
	MaxProcessEntries  int
	MaxEgressEntries   int
	MaxProfilesPerHost int
}

type EBPFBaseline struct {
	ID                  string                     `json:"id"`
	WorkspaceID         string                     `json:"workspace_id"`
	HostID              string                     `json:"host_id"`
	WorkloadKey         string                     `json:"workload_key"`
	ContainerScope      string                     `json:"container_scope"`
	Status              EBPFBaselineStatus         `json:"status"`
	ObservationCount    int64                      `json:"observation_count"`
	CriticalAlertCount  int64                      `json:"critical_alert_count"`
	Poisoned            bool                       `json:"poisoned"`
	PoisonedReason      string                     `json:"poisoned_reason,omitempty"`
	Processes           []EBPFBaselineProcessEntry `json:"processes"`
	Egress              []EBPFBaselineEgressEntry  `json:"egress"`
	ProcessesTruncated  bool                       `json:"processes_truncated,omitempty"`
	EgressTruncated     bool                       `json:"egress_truncated,omitempty"`
	FirstObservedAt     time.Time                  `json:"first_observed_at"`
	LastObservedAt      time.Time                  `json:"last_observed_at"`
	LastCriticalAlertAt *time.Time                 `json:"last_critical_alert_at,omitempty"`
	PromotedAt          *time.Time                 `json:"promoted_at,omitempty"`
	PromotedBy          string                     `json:"promoted_by,omitempty"`
	FrozenAt            *time.Time                 `json:"frozen_at,omitempty"`
	FrozenBy            string                     `json:"frozen_by,omitempty"`
	CreatedAt           time.Time                  `json:"created_at"`
	UpdatedAt           time.Time                  `json:"updated_at"`
	RequireExisting     bool                       `json:"-"`
	BatchDelta          *EBPFBaselineDelta         `json:"-"`
}

func (b EBPFBaseline) ObservedSpan() time.Duration {
	if b.FirstObservedAt.IsZero() || b.LastObservedAt.IsZero() {
		return 0
	}
	return max(0, b.LastObservedAt.Sub(b.FirstObservedAt))
}
