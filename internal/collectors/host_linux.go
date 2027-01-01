//go:build linux

package collectors

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type directLivepatchFS struct {
	sysRoot  string
	procRoot string
}

func (d directLivepatchFS) path(key string) string {
	switch key {
	case livepatchKeySysfs:
		return filepath.Join(d.sysRoot, "kernel", "livepatch")
	case livepatchKeyKspliceSys:
		return filepath.Join(d.sysRoot, "kernel", "ksplice")
	case livepatchKeyKspliceProc:
		return filepath.Join(d.procRoot, "ksplice")
	case livepatchKeyKpatch:
		return filepath.Join(d.sysRoot, "kernel", "kpatch")
	default:
		return ""
	}
}

func (d directLivepatchFS) ReadDir(key string) ([]fs.DirEntry, error) {
	return os.ReadDir(d.path(key))
}

func (d directLivepatchFS) ReadFile(key, name string, maxBytes int64) ([]byte, bool, error) {
	return readBoundedOSFile(filepath.Join(d.path(key), name), maxBytes)
}

func (d directLivepatchFS) Stat(key string) (fs.FileInfo, error) {
	return os.Stat(d.path(key))
}

func detectKernelLivepatch(sysRoot, procRoot string) *models.KernelLivepatchInfo {
	return detectKernelLivepatchFromFS(directLivepatchFS{sysRoot: sysRoot, procRoot: procRoot})
}

func collectHostKernelFromFS(procRoot, sysRoot string) (kernelVersion, kernelBuild string, livepatch *models.KernelLivepatchInfo, obs *models.Observation) {
	now := time.Now().UTC()
	osrelData, _, osrelErr := readBoundedOSFile(filepath.Join(procRoot, "sys", "kernel", "osrelease"), maxProcVersionBytes)
	versionData, versionTruncated, versionErr := readBoundedOSFile(filepath.Join(procRoot, "version"), maxProcVersionBytes)
	if versionErr == nil && !versionTruncated {
		raw := string(versionData)
		kernelVersion = sanitizeBoundedText(strings.TrimSpace(raw), maxKernelVersionRunes)
		kernelBuild = sanitizeBoundedText(ParseProcVersionBuild(raw), maxKernelBuildRunes)
	}
	livepatch = detectKernelLivepatch(sysRoot, procRoot)

	observedAt := now
	osrelOK := osrelErr == nil && strings.TrimSpace(string(osrelData)) != ""
	versionOK := versionErr == nil && !versionTruncated && strings.TrimSpace(string(versionData)) != ""
	switch {
	case versionTruncated:
		obs = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonTruncated,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	case osrelOK && versionOK:
		obs = &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	case errors.Is(osrelErr, fs.ErrPermission) || errors.Is(versionErr, fs.ErrPermission):
		obs = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonDenied,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	default:
		obs = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonPartial,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	}
	return kernelVersion, kernelBuild, livepatch, obs
}

func collectHostKernelPlatform() (string, string, *models.KernelLivepatchInfo, *models.Observation) {
	return collectHostKernelFromFS("/proc", "/sys")
}

func collectHostDNSResolversPlatform() []string {
	return ebpf.ReadVerifiedResolvConfNameservers("/etc/resolv.conf")
}
