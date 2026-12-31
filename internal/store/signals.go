package store

import (
	"context"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	SignalKindRuntimeDetected  = "runtime.detected"
	SignalKindFIMChanged       = "fim.changed"
	SignalKindAttackPathOpened = "attack_path.opened"
	SignalKindCVEKEV           = "cve.kev"
	SignalKindFindingCritical  = "finding.critical"
)

const (
	SignalChangeOpened      = "opened"
	SignalChangeReopened    = "reopened"
	SignalChangeEscalated   = "escalated"
	SignalChangeChanged     = "changed"
	SignalChangeRecurring   = "recurring"
	SignalChangeKEVPromoted = "kev_promoted"
)

const (
	SignalRetentionDuration      = 24 * time.Hour
	SignalMaxPerWorkspaceKind    = 2000
	SignalMaxPerWorkspace        = 10000
	SignalRuntimeRecurrenceQuiet = 30 * time.Minute
	SignalPruneBatchSize         = 500
	DefaultSignalPollLimit       = 50
	MaxSignalPollLimit           = 100
)

type SignalRecord struct {
	RowID        int64
	WorkspaceID  string
	Kind         string
	Seq          int64
	EventID      string
	OccurredAt   time.Time
	HostID       string
	FindingID    string
	Category     models.FindingCategory
	SeverityRank int
	RuleID       string
	ChangeKind   string
}

type WorkspaceSignalQuery struct {
	WorkspaceID     string
	AfterID         string
	Kinds           []string
	HostID          string
	MinSeverityRank int
	Limit           int
}

type WorkspaceSignalPage struct {
	Records     []SignalRecord
	NextAfterID string
	HasMore     bool
}

type SignalNotification struct {
	WorkspaceID string
	Kind        string
	HeadSeq     int64
}

type SignalNotifier interface {
	OnSignalCommitted(fn func(SignalNotification)) func()
}

type SignalHead struct {
	WorkspaceID string
	Kind        string
	HeadSeq     int64
	FloorSeq    int64
}

type SignalQuery struct {
	WorkspaceID     string
	Kind            string
	AfterSeq        int64
	MaxSeq          int64
	HasCursor       bool
	HostID          string
	MinSeverityRank int
	MaxAge          time.Duration
	HasMaxAge       bool
	Now             time.Time
	Limit           int
}

type SignalPage struct {
	Records   []SignalRecord
	HeadSeq   int64
	FloorSeq  int64
	NextSeq   int64
	HasMore   bool
	Truncated bool
}

type SignalReader interface {
	GetSignalHead(ctx context.Context, workspaceID, kind string) (SignalHead, error)
	PollSignals(ctx context.Context, q SignalQuery) (SignalPage, error)
	PruneExpiredSignals(ctx context.Context, now time.Time) (int64, error)
}

func SeverityFromRank(rank int) models.Severity {
	switch rank {
	case 5:
		return models.SeverityCritical
	case 4:
		return models.SeverityHigh
	case 3:
		return models.SeverityMedium
	case 2:
		return models.SeverityLow
	case 1:
		return models.SeverityInfo
	default:
		return ""
	}
}

var builtinSignalRuleIDs = map[string]struct{}{
	"fw-inactive":                      {},
	"fw-default-allow":                 {},
	"exp-sensitive-port":               {},
	"exp-bound-public-firewalled":      {},
	"exp-public-port":                  {},
	"ssh-root-login":                   {},
	"ssh-password-auth":                {},
	"ssh-empty-passwords":              {},
	"docker-privileged":                {},
	"docker-sock-mount":                {},
	"docker-root-user":                 {},
	"docker-host-ns":                   {},
	"tls-expired":                      {},
	"tls-expiring-soon":                {},
	"tls-self-signed":                  {},
	"tls-legacy-protocol":              {},
	"tls-weak-key":                     {},
	"crypto-no-pqc-kex":                {},
	"cve-pkg":                          {},
	"toxic-public-docker-root-or-priv": {},
	"toxic-public-service-cve":         {},
	"toxic-public-ssh-root-password":   {},
	"service-needs-restart":            {},
	"compliance-fips-disabled":         {},
	"compliance-auditd-inactive":       {},
	"compliance-aslr-weak":             {},
	"compliance-mac-disabled":          {},
	"compliance-time-sync-missing":     {},
	"compliance-uid0-extra":            {},
	"compliance-empty-password":        {},
	"compliance-ssh-weak-crypto":       {},
	"compliance-auto-updates-missing":  {},
	"compliance-fapolicyd-inactive":    {},
	"compliance-fapolicyd-permissive":  {},
	"fim-critical-file-changed":        {},
	"fim-ld-so-preload-present":        {},
	"logs-ssh-bruteforce":              {},
	"runtime-reverse-shell":            {},
	"runtime-container-escape":         {},
	"runtime-memfd-exec":               {},
	"runtime-crypto-miner":             {},
	"runtime-credential-access":        {},
	"runtime-unexpected-privesc":       {},
	"runtime-suspicious-outbound":      {},
	"runtime-agentic-recon-burst":      {},
	"runtime-agentic-exploit-loop":     {},
	"runtime-offensive-tooling":        {},
	"runtime-agentic-attack-chain":     {},
	"runtime-canary-access":            {},
}

func IsBuiltinSignalRuleID(ruleID string) bool {
	_, ok := builtinSignalRuleIDs[ruleID]
	return ok
}
