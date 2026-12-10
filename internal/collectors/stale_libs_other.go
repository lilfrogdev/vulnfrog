//go:build !linux

package collectors

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// CollectStaleLibraries is unsupported outside Linux.
func CollectStaleLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ([]models.StaleLibraryProcess, error) {
	return nil, nil
}
