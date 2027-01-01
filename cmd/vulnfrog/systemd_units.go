package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

type serverSystemdUnitOptions struct {
	User               string
	Group              string
	WorkingDirectory   string
	ExecStart          string
	StateDirectory     string
	StateDirectoryMode string
	ProtectHome        string
	Capabilities       string
	ReadWritePaths     string
}

func renderServerSystemdUnit(opts serverSystemdUnitOptions) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Vulnfrog server\n")
	b.WriteString("Documentation=https://github.com/lilfrogdev/vulnfrog\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	if opts.User != "" {
		b.WriteString("User=" + opts.User + "\n")
	}
	if opts.Group != "" {
		b.WriteString("Group=" + opts.Group + "\n")
	}
	b.WriteString("WorkingDirectory=" + opts.WorkingDirectory + "\n")
	b.WriteString("ExecStart=" + opts.ExecStart + "\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5\n")
	b.WriteString("TimeoutStopSec=30\n")
	if opts.StateDirectory != "" {
		b.WriteString("StateDirectory=" + opts.StateDirectory + "\n")
	}
	if opts.StateDirectoryMode != "" {
		b.WriteString("StateDirectoryMode=" + opts.StateDirectoryMode + "\n")
	}
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("PrivateDevices=true\n")
	b.WriteString("ProtectSystem=strict\n")
	protectHome := opts.ProtectHome
	if protectHome == "" {
		protectHome = "true"
	}
	b.WriteString("ProtectHome=" + protectHome + "\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectKernelModules=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("ProtectClock=true\n")
	b.WriteString("ProtectHostname=true\n")
	b.WriteString("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n")
	b.WriteString("RestrictNamespaces=true\n")
	b.WriteString("RestrictRealtime=true\n")
	b.WriteString("RestrictSUIDSGID=true\n")
	b.WriteString("LockPersonality=true\n")
	b.WriteString("RemoveIPC=true\n")
	b.WriteString("CapabilityBoundingSet=" + opts.Capabilities + "\n")
	b.WriteString("AmbientCapabilities=" + opts.Capabilities + "\n")
	b.WriteString("UMask=0077\n")
	b.WriteString("SystemCallArchitectures=native\n")
	b.WriteString("SystemCallFilter=@system-service\n")
	b.WriteString("SystemCallErrorNumber=EPERM\n")
	if opts.ReadWritePaths != "" {
		b.WriteString("ReadWritePaths=" + opts.ReadWritePaths + "\n")
	}
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String()
}

func renderAgentSystemdUnit(binaryPath, configPath, tokenPath, stateDir string) string {
	return fmt.Sprintf(`[Unit]
Description=Vulnfrog agent
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=%s run --config %s --state-file %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=10
TimeoutStopSec=20
StateDirectory=%s
StateDirectoryMode=0750
ReadWritePaths=%s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
UMask=0077
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
`, binaryPath, configPath, tokenPath, filepath.Base(stateDir), stateDir)
}

func renderAgentUpgradeServiceUnit() string {
	return `[Unit]
Description=Vulnfrog agent opt-in auto-upgrade
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/local/bin/vulnfrog-agent upgrade --auto --config /etc/vulnfrog/agent.yaml
TimeoutStartSec=5min
StateDirectory=vulnfrog-agent-upgrade
StateDirectoryMode=0700
ProtectSystem=strict
ReadWritePaths=/usr/local/bin /var/lib/vulnfrog-agent-upgrade
ReadOnlyPaths=/etc/vulnfrog
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
UMask=0077
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
`
}

func renderAgentUpgradeTimerUnit() string {
	return `[Unit]
Description=Vulnfrog agent opt-in auto-upgrade timer
Documentation=https://github.com/lilfrogdev/vulnfrog

[Timer]
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`
}
