//go:build !linux

package collectors

import (
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func collectHostKernelPlatform() (string, string, *models.KernelLivepatchInfo, *models.Observation) {
	now := time.Now().UTC()
	return "", "", nil, &models.Observation{
		State:         models.ObservationStateUnknown,
		Reason:        models.ObservationReasonUnsupported,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &now,
	}
}

func collectHostDNSResolversPlatform() []string { return nil }
