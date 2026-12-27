package main

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/config"
)

func TestEBPFExtendedProbesSensorOptions(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultAgentConfig()
	if opts := ebpfSensorOptions(true, cfg); opts.EnableExtendedProbes {
		t.Fatalf("default EnableExtendedProbes = true, want false: %+v", opts)
	}
	cfg.EBPFExtendedProbes = true
	opts := ebpfSensorOptions(true, cfg)
	if !opts.EnableExtendedProbes {
		t.Fatalf("EnableExtendedProbes = false, want true: %+v", opts)
	}
}

func TestNodePostureForcesExtendedProbesOff(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultAgentConfig()
	cfg.EBPFExtendedProbes = true
	cfg.NodePosture = true
	opts := ebpfSensorOptions(true, cfg)
	if opts.EnableExtendedProbes {
		t.Fatalf("node-posture EnableExtendedProbes = true, want false: %+v", opts)
	}
}
