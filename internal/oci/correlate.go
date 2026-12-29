package oci

import (
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const MaxCorrelatedContainers = 500

const (
	correlationReasonDockerSave = "docker_save_missing_verified_manifest_digest"
	correlationReasonVerified   = "verified_manifest_digest_and_platform_match"
	correlationReasonNoMatch    = "no_matching_running_container_digest_and_platform"
)

func ExtractVerifiedDigest(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Count(raw, "@") > 1 {
		return "", false
	}
	if idx := strings.Index(raw, "@"); idx >= 0 {
		if idx == 0 || idx == len(raw)-1 {
			return "", false
		}
		raw = raw[idx+1:]
	}
	if !ociDigestPattern.MatchString(raw) {
		return "", false
	}
	return raw, true
}

func NormalizeHostPlatform(osName, arch string) (string, bool) {
	osName = strings.ToLower(strings.TrimSpace(osName))
	switch osName {
	case "linux", "darwin", "windows":
	default:
		return "", false
	}
	arch = strings.ToLower(strings.TrimSpace(arch))
	archNorm := ""
	variant := ""
	switch arch {
	case "x86_64", "amd64":
		archNorm = "amd64"
	case "aarch64", "arm64":
		archNorm = "arm64"
	case "i386", "i686", "x86":
		archNorm = "386"
	case "armv7l", "armv7":
		archNorm = "arm"
		variant = "v7"
	case "armv6l", "armv6":
		archNorm = "arm"
		variant = "v6"
	case "armv5l", "armv5":
		archNorm = "arm"
		variant = "v5"
	case "ppc64le":
		archNorm = "ppc64le"
	case "s390x":
		archNorm = "s390x"
	case "riscv64":
		archNorm = "riscv64"
	default:
		return "", false
	}
	platform := NormalizePlatform(osName, archNorm, variant)
	if platform == "" {
		return "", false
	}
	return platform, true
}

func TargetsFromSnapshot(snap models.Snapshot) []RunningContainerTarget {
	platform := ""
	if p, ok := NormalizeHostPlatform(snap.Facts.Host.OS, snap.Facts.Host.Arch); ok {
		platform = p
	}
	targets := make([]RunningContainerTarget, 0, len(snap.Facts.Docker.Containers))
	for _, container := range snap.Facts.Docker.Containers {
		if !strings.EqualFold(strings.TrimSpace(container.State), "running") {
			continue
		}
		target := RunningContainerTarget{
			HostID:        snap.HostID,
			Hostname:      snap.Facts.Host.Hostname,
			ContainerID:   container.ID,
			ContainerName: container.Name,
			State:         strings.TrimSpace(container.State),
			Image:         container.Image,
			ImageDigest:   container.ImageDigest,
			Platform:      platform,
		}
		if platform != "" {
			target.PlatformSource = "host_inferred"
		}
		targets = append(targets, target)
	}
	return targets
}

func CorrelateScanReport(report *ScanReport, containers []RunningContainerTarget) {
	if report == nil {
		return
	}
	report.FindingOrigin = FindingOriginOCIImage
	if !report.DigestVerified {
		report.CorrelationStatus = CorrelationStatusUncorrelated
		if report.CorrelationReason != correlationReasonDockerSave {
			report.CorrelationReason = "unverified_manifest_digest"
		}
		report.CorrelatedContainers = nil
		return
	}
	reportDigest, ok := ExtractVerifiedDigest(report.Image.Digest)
	if !ok {
		report.CorrelationStatus = CorrelationStatusUncorrelated
		report.CorrelationReason = "missing_verified_manifest_digest"
		report.CorrelatedContainers = nil
		return
	}
	indexDigest, _ := ExtractVerifiedDigest(report.Image.IndexDigest)
	reportPlatform := NormalizePlatform(report.Image.OS, report.Image.Arch, report.Image.Variant)
	if reportPlatform == "" {
		report.CorrelationStatus = CorrelationStatusUncorrelated
		report.CorrelationReason = "missing_image_platform"
		report.CorrelatedContainers = nil
		return
	}
	type corrKey struct {
		hostID      string
		containerID string
	}
	matched := map[corrKey]ContainerCorrelation{}
	for _, container := range containers {
		if !strings.EqualFold(strings.TrimSpace(container.State), "running") {
			continue
		}
		containerDigest, ok := ExtractVerifiedDigest(container.ImageDigest)
		if !ok {
			continue
		}
		matchedDigest := ""
		switch {
		case containerDigest == reportDigest:
			matchedDigest = reportDigest
		case indexDigest != "" && containerDigest == indexDigest:
			matchedDigest = indexDigest
		default:
			continue
		}
		platform, err := ParseCanonicalPlatform(container.Platform)
		if err != nil || platform != reportPlatform {
			continue
		}
		key := corrKey{hostID: container.HostID, containerID: container.ContainerID}
		if _, exists := matched[key]; exists {
			continue
		}
		source := strings.TrimSpace(container.PlatformSource)
		if source == "" {
			source = "container_explicit"
		}
		matched[key] = ContainerCorrelation{
			HostID:         container.HostID,
			Hostname:       container.Hostname,
			ContainerID:    container.ContainerID,
			ContainerName:  container.ContainerName,
			Image:          container.Image,
			ImageDigest:    container.ImageDigest,
			Platform:       platform,
			PlatformSource: source,
			MatchedDigest:  matchedDigest,
		}
	}
	if len(matched) == 0 {
		report.CorrelatedContainers = nil
		report.CorrelationStatus = CorrelationStatusUncorrelated
		report.CorrelationReason = correlationReasonNoMatch
		return
	}
	out := make([]ContainerCorrelation, 0, len(matched))
	for _, correlation := range matched {
		out = append(out, correlation)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		if a.ContainerID != b.ContainerID {
			return a.ContainerID < b.ContainerID
		}
		if a.ContainerName != b.ContainerName {
			return a.ContainerName < b.ContainerName
		}
		return a.MatchedDigest < b.MatchedDigest
	})
	if len(out) > MaxCorrelatedContainers {
		out = out[:MaxCorrelatedContainers]
		report.Complete = false
		report.Partial = true
		const msg = "container correlation reached 500-container limit; additional matches were omitted"
		found := false
		for _, w := range report.Warnings {
			if w == msg {
				found = true
				break
			}
		}
		if !found {
			report.Warnings = append(report.Warnings, msg)
		}
	}
	report.CorrelatedContainers = out
	report.CorrelationStatus = CorrelationStatusCorrelated
	report.CorrelationReason = correlationReasonVerified
}
