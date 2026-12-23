//go:build linux

package collectors

import (
	"context"
	"fmt"
	"os"
	"syscall"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func CollectLoadedLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo) ([]models.LoadedLibrary, error) {
	return collectLoadedLibrariesFromProc(ctx, "/proc", os.Getpid(), procs, services, ports, packages)
}

func CollectProcessLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo) ProcessLibrariesResult {
	return collectProcessLibrariesFromProc(ctx, "/proc", os.Getpid(), procs, services, ports, packages, defaultLoadedLibsCollectOptions(), true)
}

func statDevMajorMinor(info os.FileInfo) (uint32, uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	dev := uint64(st.Dev)
	major := uint32(((dev >> 8) & 0xfff) | ((dev >> 32) & ^uint64(0xfff)))
	minor := uint32((dev & 0xff) | ((dev >> 12) & ^uint64(0xff)))
	return major, minor, true
}

func statDeviceString(info os.FileInfo) (string, bool) {
	major, minor, ok := statDevMajorMinor(info)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%02x:%02x", major, minor), true
}
