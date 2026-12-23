package models

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

type Reachability string

const (
	Reachable   Reachability = "reachable"
	NotObserved Reachability = "not_observed"
	Unknown     Reachability = "unknown"
)

const (
	ReachabilityStageDeclared      = "declared"
	ReachabilityStagePresent       = "present"
	ReachabilityStageLoaded        = "loaded"
	ReachabilityStageListening     = "listening"
	ReachabilityStageExposed       = "exposed"
	ReachabilityStageRuntimeSignal = "runtime_signal"

	ReachabilityCoverageComplete    = "complete"
	ReachabilityCoveragePartial     = "partial"
	ReachabilityCoverageUnavailable = "unavailable"

	ReachabilityVerdictVersion = "v1"
)

type ReachabilityDecision struct {
	State          Reachability `json:"state"`
	HighestStage   string       `json:"highest_stage"`
	Coverage       string       `json:"coverage"`
	Reasons        []string     `json:"reasons,omitempty"`
	EvidenceHashes []string     `json:"evidence_hashes,omitempty"`
	ObservedAt     time.Time    `json:"observed_at,omitempty"`
	VerdictVersion string       `json:"verdict_version"`
}

type LoadedLibrary struct {
	PID          int    `json:"pid"`
	ProcessStart uint64 `json:"process_start"`
	Device       string `json:"device"`
	Inode        uint64 `json:"inode"`
	BuildID      string `json:"build_id,omitempty"`
	SONAME       string `json:"soname,omitempty"`
	PackageName  string `json:"package_name,omitempty"`
	Version      string `json:"version,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	NamespaceID  string `json:"namespace_id,omitempty"`
	Deleted      bool   `json:"deleted,omitempty"`
	Provenance   string `json:"provenance"`
}

func ValidReachability(r Reachability) bool {
	switch r {
	case Reachable, NotObserved, Unknown:
		return true
	default:
		return false
	}
}

func LoadedLibraryEvidenceHash(lib LoadedLibrary) string {
	h := sha256.New()
	fmt.Fprintf(h, "vulnfrog.loaded_lib.v1\x00%d\x00%d\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%s",
		lib.PID, lib.ProcessStart, lib.Device, lib.Inode,
		lib.BuildID, lib.SONAME, lib.PackageName, lib.Version,
		lib.Architecture, lib.NamespaceID, lib.Deleted, lib.Provenance)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
