package config

import "testing"

func TestAgentExtendedProbesConfig(t *testing.T) {
	if DefaultAgentConfig().EBPFExtendedProbes {
		t.Fatal("EBPFExtendedProbes = true, want default false")
	}

	cases := map[string]string{
		"flat_wrapped": `
agent:
  ebpf_extended_probes: true
`,
		"flat_direct": `
ebpf_extended_probes: true
`,
		"nested_wrapped": `
agent:
  runtime:
    extended_probes: true
`,
		"nested_direct": `
runtime:
  extended_probes: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatalf("LoadAgentConfig: %v", err)
			}
			if !cfg.EBPFExtendedProbes {
				t.Fatal("EBPFExtendedProbes = false, want true")
			}
		})
	}
}
