package wazuh

func FeatureParityReport() []ParityItem {
	return []ParityItem{
		{
			Capability:   "File Integrity Monitoring (FIM)",
			WazuhFeature: "Syscheck file integrity monitoring",
			VulnfrogCap:  "Pure-Go SHA-256 file integrity snapshots with drift alerts",
			Status:       "full",
			Notes:        "Map Wazuh monitored directories to VulnFrog FIM paths and canary files.",
		},
		{
			Capability:   "Vulnerability Detection (CVE / KEV / EPSS)",
			WazuhFeature: "Vulnerability detector module with CVE feed matching",
			VulnfrogCap:  "CVE, KEV, and EPSS correlation with SLA and exploitability triage",
			Status:       "stronger",
			Notes:        "VulnFrog adds KEV and EPSS prioritization and SLA tracking beyond the Wazuh detector.",
		},
		{
			Capability:   "Auth / Audit / Firewall / Syslog Logs",
			WazuhFeature: "Log collector and decoders for host and network logs",
			VulnfrogCap:  "Universal log ingest for syslog, JSON, Datadog archives, DNS, Suricata, and log store queries",
			Status:       "full",
			Notes:        "Point existing log shippers at VulnFrog ingest and keep the original sources intact.",
		},
		{
			Capability:   "Compliance & Benchmarks (CIS / FedRAMP / STIG / CNSA)",
			WazuhFeature: "SCA policies and compliance checks",
			VulnfrogCap:  "Compliance baselines with FedRAMP, STIG, and CNSA aligned posture tracking",
			Status:       "full",
			Notes:        "Validate baseline mapping against the controls currently reported by Wazuh SCA.",
		},
		{
			Capability:   "Attack Paths & Toxic Combos",
			WazuhFeature: "Correlation rules and alert grouping",
			VulnfrogCap:  "Correlated attack paths, toxic combinations, and exposure context",
			Status:       "stronger",
			Notes:        "VulnFrog correlates exposures, findings, and runtime signals into attack paths.",
		},
		{
			Capability:   "Runtime Kernel Monitoring (Pure-Go eBPF)",
			WazuhFeature: "Rootcheck and audit-based host monitoring",
			VulnfrogCap:  "Pure-Go eBPF runtime sensor for exec, connect, bind, open, and privilege escalation",
			Status:       "stronger",
			Notes:        "Requires Linux amd64 or arm64 with BTF and systemd preflight.",
		},
		{
			Capability:   "Custom Detection Rules / Sigma / Falco",
			WazuhFeature: "Custom decoder and rule XML",
			VulnfrogCap:  "Declarative YAML rules with Sigma and Falco importers and shadow replay",
			Status:       "full",
			Notes:        "Validate imported rules with shadow backtests before enabling alerts.",
		},
		{
			Capability:   "Windows / macOS Endpoint Agent",
			WazuhFeature: "Multi-platform Wazuh agent",
			VulnfrogCap:  "Linux-only VulnFrog endpoint agent",
			Status:       "gap",
			Notes:        "Keep Wazuh or a native EDR agent on Windows and macOS endpoints.",
		},
		{
			Capability:   "Active Response (automated host blocking)",
			WazuhFeature: "Active response scripts that block or react on hosts",
			VulnfrogCap:  "Read-only and advisory detections with wakeups and webhook notifications",
			Status:       "gap",
			Notes:        "VulnFrog is advisory by design; use wakeups or webhooks for response workflows.",
		},
		{
			Capability:   "Custom Wazuh XML Decoders/Rules",
			WazuhFeature: "XML decoder and rule language",
			VulnfrogCap:  "YAML rules, Sigma, and Falco rule formats",
			Status:       "partial",
			Notes:        "Rewrite Wazuh XML decoders and rules as VulnFrog YAML, Sigma, or Falco rules.",
		},
	}
}
