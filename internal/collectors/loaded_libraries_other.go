//go:build !linux

package collectors

import (
	"context"
	"errors"
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func CollectLoadedLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo) ([]models.LoadedLibrary, error) {
	return nil, statusError(models.CollectorStatusUnsupported, errors.New("loaded_libraries collector requires linux"))
}

func CollectProcessLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket, packages []models.PackageInfo) ProcessLibrariesResult {
	unsupported := statusError(models.CollectorStatusUnsupported, errors.New("loaded_libraries collector requires linux"))
	return ProcessLibrariesResult{StaleErr: unsupported, LoadedErr: unsupported}
}

func statDevMajorMinor(os.FileInfo) (uint32, uint32, bool) {
	return 0, 0, false
}

func statDeviceString(os.FileInfo) (string, bool) {
	return "08:01", true
}
