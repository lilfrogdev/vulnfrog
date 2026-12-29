//go:build !linux

package collectors

import (
	"context"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func inspectProcessExesPlatform(_ context.Context, procs []models.ProcessInfo, _ []models.ListeningSocket, _ int) (bool, error) {
	now := time.Now().UTC()
	for i := range procs {
		observedAt := now
		procs[i].Exe = ""
		procs[i].ExeDeleted = false
		procs[i].ExeMemfd = false
		procs[i].StartTimeTicks = 0
		procs[i].InContainerNS = false
		procs[i].NamespaceObserved = false
		procs[i].ExeObservation = &models.Observation{
			State:         models.ObservationStateUnknown,
			Reason:        models.ObservationReasonUnsupported,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observedAt,
		}
	}
	return false, statusError(models.CollectorStatusUnsupported, errors.New("process exe inspection unsupported"))
}
