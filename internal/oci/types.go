package oci

import (
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	FindingOriginOCIImage = "oci_image"

	CorrelationStatusCorrelated   = "correlated"
	CorrelationStatusUncorrelated = "uncorrelated"
)

type Reference struct {
	Original   string
	Registry   string
	Repository string
	Tag        string
	Digest     string
}

type ClientOptions struct {
	Auth              *AuthStore
	CACertPEM         []byte
	TLSMinVersion     uint16
	AllowPrivate      bool
	AllowLoopback     bool
	TrustedAuthRealms []string
	Timeout           time.Duration
	UserAgent         string
}

type ExtractLimits struct {
	MaxManifestBytes          int64
	MaxConfigBytes            int64
	MaxIndexNestingDepth      int
	MaxLayers                 int
	MaxCompressedLayerBytes   int64
	MaxTotalCompressedBytes   int64
	MaxOuterArchiveBytes      int64
	MaxUncompressedLayerBytes int64
	MaxTotalUncompressedBytes int64
	MaxEntriesPerLayer        int
	MaxTotalEntries           int
	MaxRetainedBytes          int64
	MaxFileBytes              int64
	MaxBinaryBytes            int64
	MaxBinaries               int
	MaxPackages               int
	MaxFindings               int
	MaxWarnings               int
}

type ImageMetadata struct {
	Reference    string            `json:"reference"`
	Registry     string            `json:"registry,omitempty"`
	Repository   string            `json:"repository,omitempty"`
	Digest       string            `json:"digest,omitempty"`
	IndexDigest  string            `json:"index_digest,omitempty"`
	MediaType    string            `json:"media_type,omitempty"`
	OS           string            `json:"os,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	Variant      string            `json:"variant,omitempty"`
	Distro       string            `json:"distro,omitempty"`
	DistroVer    string            `json:"distro_version,omitempty"`
	User         string            `json:"user,omitempty"`
	ExposedPorts []string          `json:"exposed_ports,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	LayerDigests []string          `json:"layer_digests,omitempty"`
	Created      *time.Time        `json:"created,omitempty"`
}

type ImagePackage struct {
	Name               string `json:"name"`
	Version            string `json:"version"`
	Arch               string `json:"arch,omitempty"`
	Ecosystem          string `json:"ecosystem"`
	Manager            string `json:"manager"`
	Source             string `json:"source,omitempty"`
	Origin             string `json:"origin,omitempty"`
	Location           string `json:"location,omitempty"`
	LayerIndex         int    `json:"layer_index"`
	LayerDigest        string `json:"layer_digest,omitempty"`
	DeletedByWhiteout  bool   `json:"deleted_by_whiteout,omitempty"`
	RemovedReason      string `json:"removed_reason,omitempty"`
	RemovedLayerIndex  int    `json:"removed_layer_index,omitempty"`
	RemovedLayerDigest string `json:"removed_layer_digest,omitempty"`
}

type ImageVulnerability struct {
	VulnID            string          `json:"vuln_id"`
	CVEIDs            []string        `json:"cve_ids,omitempty"`
	Aliases           []string        `json:"aliases,omitempty"`
	Severity          models.Severity `json:"severity"`
	Summary           string          `json:"summary,omitempty"`
	FixedVersion      string          `json:"fixed_version,omitempty"`
	FixUnknown        bool            `json:"fix_unknown,omitempty"`
	KEV               bool            `json:"kev,omitempty"`
	EPSSScore         float64         `json:"epss_score,omitempty"`
	EPSSPercentile    float64         `json:"epss_percentile,omitempty"`
	Package           string          `json:"package"`
	Version           string          `json:"version"`
	Ecosystem         string          `json:"ecosystem"`
	Manager           string          `json:"manager"`
	Location          string          `json:"location,omitempty"`
	LayerIndex        int             `json:"layer_index"`
	LayerDigest       string          `json:"layer_digest,omitempty"`
	DeletedByWhiteout bool            `json:"deleted_by_whiteout,omitempty"`
	FindingOrigin     string          `json:"finding_origin,omitempty"`
}

type VEXSuppression struct {
	VulnID        string `json:"vuln_id"`
	Package       string `json:"package"`
	Version       string `json:"version"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

type ScanSummary struct {
	TotalPackages   int `json:"total_packages"`
	RemovedPackages int `json:"removed_packages"`
	TotalVulns      int `json:"total_vulns"`
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Medium          int `json:"medium"`
	Low             int `json:"low"`
	KEVCount        int `json:"kev_count"`
	VEXSuppressed   int `json:"vex_suppressed"`
}

type ContainerCorrelation struct {
	HostID         string `json:"host_id,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	ContainerID    string `json:"container_id"`
	ContainerName  string `json:"container_name,omitempty"`
	Image          string `json:"image,omitempty"`
	ImageDigest    string `json:"image_digest"`
	Platform       string `json:"platform"`
	PlatformSource string `json:"platform_source,omitempty"`
	MatchedDigest  string `json:"matched_digest"`
}

type RunningContainerTarget struct {
	HostID         string `json:"host_id,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	ContainerID    string `json:"container_id"`
	ContainerName  string `json:"container_name,omitempty"`
	State          string `json:"state,omitempty"`
	Image          string `json:"image,omitempty"`
	ImageDigest    string `json:"image_digest,omitempty"`
	Platform       string `json:"platform,omitempty"`
	PlatformSource string `json:"platform_source,omitempty"`
}

type ScanReport struct {
	Image                ImageMetadata          `json:"image"`
	ScannedAt            time.Time              `json:"scanned_at"`
	Complete             bool                   `json:"complete"`
	Partial              bool                   `json:"partial,omitempty"`
	Summary              ScanSummary            `json:"summary"`
	Packages             []ImagePackage         `json:"packages"`
	RemovedPackages      []ImagePackage         `json:"removed_packages,omitempty"`
	Vulnerabilities      []ImageVulnerability   `json:"vulnerabilities"`
	VEXSuppressed        []VEXSuppression       `json:"vex_suppressed,omitempty"`
	Warnings             []string               `json:"warnings,omitempty"`
	FindingOrigin        string                 `json:"finding_origin,omitempty"`
	DigestVerified       bool                   `json:"digest_verified"`
	CorrelationStatus    string                 `json:"correlation_status,omitempty"`
	CorrelationReason    string                 `json:"correlation_reason,omitempty"`
	CorrelatedContainers []ContainerCorrelation `json:"correlated_containers,omitempty"`
	CacheHit             bool                   `json:"cache_hit,omitempty"`
	AdvisoryReevaluated  bool                   `json:"advisory_reevaluated,omitempty"`
	Limitations          []string               `json:"limitations,omitempty"`
}

type ScanOptions struct {
	Platform      string
	Limits        ExtractLimits
	OSV           analyzer.OSVQuerier
	OfflineBundle *analyzer.OfflineBundle
	Offline       bool
	IsKEV         func(cveID string) bool
	EPSS          func(cveID string) (score float64, percentile float64, ok bool)
	VEX           *VEXDocument
	Now           func() time.Time
}

type VEXDocument struct {
	Statements []VEXStatement
}

type VEXStatement struct {
	VulnIDs       []string
	Products      []string
	Status        string
	Justification string
}

func DefaultExtractLimits() ExtractLimits {
	return ExtractLimits{
		MaxManifestBytes:          4 << 20,
		MaxConfigBytes:            4 << 20,
		MaxIndexNestingDepth:      2,
		MaxLayers:                 128,
		MaxCompressedLayerBytes:   256 << 20,
		MaxTotalCompressedBytes:   512 << 20,
		MaxOuterArchiveBytes:      512 << 20,
		MaxUncompressedLayerBytes: 512 << 20,
		MaxTotalUncompressedBytes: 1 << 30,
		MaxEntriesPerLayer:        100000,
		MaxTotalEntries:           500000,
		MaxRetainedBytes:          64 << 20,
		MaxFileBytes:              16 << 20,
		MaxBinaryBytes:            32 << 20,
		MaxBinaries:               64,
		MaxPackages:               10000,
		MaxFindings:               5000,
		MaxWarnings:               200,
	}
}

func APIExtractLimits() ExtractLimits {
	return ExtractLimits{
		MaxManifestBytes:          4 << 20,
		MaxConfigBytes:            4 << 20,
		MaxIndexNestingDepth:      2,
		MaxLayers:                 64,
		MaxCompressedLayerBytes:   64 << 20,
		MaxTotalCompressedBytes:   128 << 20,
		MaxOuterArchiveBytes:      512 << 20,
		MaxUncompressedLayerBytes: 128 << 20,
		MaxTotalUncompressedBytes: 256 << 20,
		MaxEntriesPerLayer:        50000,
		MaxTotalEntries:           200000,
		MaxRetainedBytes:          32 << 20,
		MaxFileBytes:              16 << 20,
		MaxBinaryBytes:            16 << 20,
		MaxBinaries:               32,
		MaxPackages:               10000,
		MaxFindings:               5000,
		MaxWarnings:               200,
	}
}

func normalizeLimits(l ExtractLimits) ExtractLimits {
	d := DefaultExtractLimits()
	if l == (ExtractLimits{}) {
		return d
	}
	fill := func(dst *int64, src int64) {
		if *dst <= 0 {
			*dst = src
		}
	}
	fillInt := func(dst *int, src int) {
		if *dst <= 0 {
			*dst = src
		}
	}
	fill(&l.MaxManifestBytes, d.MaxManifestBytes)
	fill(&l.MaxConfigBytes, d.MaxConfigBytes)
	fillInt(&l.MaxIndexNestingDepth, d.MaxIndexNestingDepth)
	fillInt(&l.MaxLayers, d.MaxLayers)
	fill(&l.MaxCompressedLayerBytes, d.MaxCompressedLayerBytes)
	fill(&l.MaxTotalCompressedBytes, d.MaxTotalCompressedBytes)
	fill(&l.MaxOuterArchiveBytes, d.MaxOuterArchiveBytes)
	fill(&l.MaxUncompressedLayerBytes, d.MaxUncompressedLayerBytes)
	fill(&l.MaxTotalUncompressedBytes, d.MaxTotalUncompressedBytes)
	fillInt(&l.MaxEntriesPerLayer, d.MaxEntriesPerLayer)
	fillInt(&l.MaxTotalEntries, d.MaxTotalEntries)
	fill(&l.MaxRetainedBytes, d.MaxRetainedBytes)
	fill(&l.MaxFileBytes, d.MaxFileBytes)
	fill(&l.MaxBinaryBytes, d.MaxBinaryBytes)
	fillInt(&l.MaxBinaries, d.MaxBinaries)
	fillInt(&l.MaxPackages, d.MaxPackages)
	fillInt(&l.MaxFindings, d.MaxFindings)
	fillInt(&l.MaxWarnings, d.MaxWarnings)
	return l
}
