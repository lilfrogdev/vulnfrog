//go:build linux

package collectors

import (
	"context"
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// CollectStaleLibraries scans /proc for processes holding deleted shared libraries.
func CollectStaleLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ([]models.StaleLibraryProcess, error) {
	return collectStaleLibrariesFromProc(ctx, "/proc", os.Getpid(), procs, services, ports)
}
