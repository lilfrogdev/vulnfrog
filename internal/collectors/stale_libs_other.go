//go:build !linux

package collectors

import (
	"context"
	"errors"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// CollectStaleLibraries is unsupported outside Linux.
func CollectStaleLibraries(ctx context.Context, procs []models.ProcessInfo, services []models.ServiceInfo, ports []models.ListeningSocket) ([]models.StaleLibraryProcess, error) {
	return nil, statusError(models.CollectorStatusUnsupported, errors.New("stale library scanning requires linux /proc"))
}
