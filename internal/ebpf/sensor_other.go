//go:build !linux

package ebpf

import (
	"context"
	"runtime"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// platformState holds no OS state outside Linux.
type platformState struct{}

func probeKernelPlatform() KernelInfo {
	return KernelInfo{
		OS:        runtime.GOOS,
		Supported: false,
		Reason:    "eBPF runtime sensor requires Linux",
	}
}

func (s *Sensor) startPlatform(_ context.Context) error {
	s.setStatus(func(st *models.RuntimeSensorStatus) {
		st.Enabled = s.opts.Enabled
		st.Active = false
		st.Mode = models.RuntimeModeUnsupportedOS
		st.Reason = "eBPF runtime sensor requires Linux"
	})
	return nil
}

func (s *Sensor) stopPlatform() error {
	s.freezeKernelDropped()
	return nil
}
