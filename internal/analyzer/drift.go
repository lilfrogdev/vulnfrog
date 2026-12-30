package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const driftPackageCap = 12

type addDriftEvent func(kind string, severity models.Severity, title, detail string, metadata map[string]any)

func ComputeDrift(workspaceID string, host models.Host, prev, curr models.Snapshot) []models.DriftEvent {
	return computeDrift(workspaceID, host, prev, curr, curr.CreatedAt, nil)
}

func computeDrift(workspaceID string, host models.Host, prev, curr models.Snapshot, refNow time.Time, carried map[string]bool) []models.DriftEvent {
	now := time.Now().UTC()
	hostname := host.Hostname
	if hostname == "" {
		hostname = curr.Facts.Host.Hostname
	}
	events := make([]models.DriftEvent, 0)
	add := func(kind string, severity models.Severity, title, detail string, metadata map[string]any) {
		events = append(events, models.DriftEvent{
			ID:             id.New("drift"),
			WorkspaceID:    workspaceID,
			HostID:         host.ID,
			Hostname:       hostname,
			PrevSnapshotID: prev.ID,
			CurrSnapshotID: curr.ID,
			Kind:           kind,
			Severity:       severity,
			Title:          title,
			Detail:         detail,
			Metadata:       metadata,
			CreatedAt:      now,
		})
	}

	// Only authoritative current passes against non-partial baselines can prove drift.
	if canDiffCollector(prev.Facts, curr.Facts, "ports") {
		diffPorts(prev.Facts.Ports, curr.Facts.Ports, add)
	}
	if canDiffCollector(prev.Facts, curr.Facts, "firewall") {
		diffFirewall(prev.Facts.Firewall, curr.Facts.Firewall, add)
	}
	if canDiffCollector(prev.Facts, curr.Facts, "ssh") {
		diffSSH(prev.Facts.SSH, curr.Facts.SSH, add)
	}
	if canDiffCollector(prev.Facts, curr.Facts, "docker") {
		diffDocker(prev.Facts.Docker, curr.Facts.Docker, add)
	}
	if canDiffCollector(prev.Facts, curr.Facts, "packages") {
		diffPackages(prev.Facts.Packages, curr.Facts.Packages, add)
	}
	if canDiffCollector(prev.Facts, curr.Facts, "tls") {
		diffTLS(prev.Facts.TLSCerts, curr.Facts.TLSCerts, add)
	}
	if !carried["fim"] && prev.Facts.CollectorAuthoritativeAt("fim", prev.CreatedAt) && triageCollectorAuthoritativeFresh(curr.Facts, &curr, "fim", refNow) {
		events = append(events, fimDriftEvents(workspaceID, host, hostname, prev.ID, curr.ID, fimChangesWithRef(&prev, curr, prev.CreatedAt, refNow), now)...)
	}
	return events
}

func canDiffCollector(prev, curr models.SnapshotFacts, name string) bool {
	return curr.CollectorAuthoritative(name) && prev.CollectorReportFor(name).Status != models.CollectorStatusPartial
}

func diffPorts(prevPorts, currPorts []models.ListeningSocket, add addDriftEvent) {
	prev := socketMap(prevPorts)
	curr := socketMap(currPorts)

	for _, key := range sortedKeys(curr) {
		socket := curr[key]
		old, exists := prev[key]
		if !exists {
			severity := models.SeverityLow
			title := fmt.Sprintf("New listening port %s", key)
			if socket.Public {
				severity = models.SeverityHigh
				title = fmt.Sprintf("New public listening port %s", key)
			}
			add("port_added", severity, title, socketDetail(socket), socketMetadata(socket))
			continue
		}
		if socket.Public && !old.Public {
			add("port_exposure", models.SeverityHigh, fmt.Sprintf("Port %s became publicly bound", key), socketDetail(socket), socketMetadata(socket))
		} else if !socket.Public && old.Public {
			add("port_exposure", models.SeverityInfo, fmt.Sprintf("Port %s is no longer publicly bound", key), socketDetail(socket), socketMetadata(socket))
		}
	}
	for _, key := range sortedKeys(prev) {
		if _, exists := curr[key]; exists {
			continue
		}
		socket := prev[key]
		add("port_removed", models.SeverityInfo, fmt.Sprintf("Listening port %s closed", key), socketDetail(socket), socketMetadata(socket))
	}
}

func diffFirewall(prev, curr models.FirewallPosture, add addDriftEvent) {
	if prev.Active != curr.Active {
		if curr.Active {
			add("firewall_status", models.SeverityInfo, "Host firewall enabled", fmt.Sprintf("Firewall backend %s is now active.", firewallLabel(curr)), map[string]any{"backend": curr.Backend})
		} else {
			add("firewall_status", models.SeverityCritical, "Host firewall disabled", fmt.Sprintf("Firewall backend %s was active and is now inactive.", firewallLabel(prev)), map[string]any{"backend": prev.Backend})
		}
	}
	if prev.Active && curr.Active && !isUnknownInbound(prev.DefaultInbound) && !isUnknownInbound(curr.DefaultInbound) &&
		!strings.EqualFold(strings.TrimSpace(prev.DefaultInbound), strings.TrimSpace(curr.DefaultInbound)) {
		add("firewall_default_policy", models.SeverityHigh,
			"Firewall default inbound policy changed",
			fmt.Sprintf("Default inbound policy changed from %q to %q.", policyLabel(prev.DefaultInbound), policyLabel(curr.DefaultInbound)),
			map[string]any{"previous": prev.DefaultInbound, "current": curr.DefaultInbound})
	}

	prevRules := ruleSet(prev.Rules)
	currRules := ruleSet(curr.Rules)
	added := setDifference(currRules, prevRules)
	removed := setDifference(prevRules, currRules)
	if len(added) > 0 {
		add("firewall_rules", models.SeverityMedium,
			fmt.Sprintf("%d firewall rule(s) added", len(added)),
			strings.Join(added, "; "),
			map[string]any{"count": len(added), "rules": added})
	}
	if len(removed) > 0 {
		add("firewall_rules", models.SeverityMedium,
			fmt.Sprintf("%d firewall rule(s) removed", len(removed)),
			strings.Join(removed, "; "),
			map[string]any{"count": len(removed), "rules": removed})
	}
}

func diffSSH(prev, curr models.SSHConfig, add addDriftEvent) {
	if !prev.Present && !curr.Present {
		return
	}
	if rootRank(curr.PermitRootLogin) > rootRank(prev.PermitRootLogin) {
		add("ssh_config", models.SeverityHigh, "SSH root login was enabled",
			fmt.Sprintf("PermitRootLogin changed from %q to %q.", prev.PermitRootLogin, curr.PermitRootLogin),
			map[string]any{"setting": "permit_root_login", "previous": prev.PermitRootLogin, "current": curr.PermitRootLogin})
	} else if rootRank(curr.PermitRootLogin) < rootRank(prev.PermitRootLogin) {
		add("ssh_config", models.SeverityInfo, "SSH root login was hardened",
			fmt.Sprintf("PermitRootLogin changed from %q to %q.", prev.PermitRootLogin, curr.PermitRootLogin),
			map[string]any{"setting": "permit_root_login", "previous": prev.PermitRootLogin, "current": curr.PermitRootLogin})
	}

	if isYes(curr.PasswordAuthentication) && !isYes(prev.PasswordAuthentication) {
		add("ssh_config", models.SeverityHigh, "SSH password authentication was enabled",
			fmt.Sprintf("PasswordAuthentication changed from %q to %q.", prev.PasswordAuthentication, curr.PasswordAuthentication),
			map[string]any{"setting": "password_authentication", "previous": prev.PasswordAuthentication, "current": curr.PasswordAuthentication})
	} else if !isYes(curr.PasswordAuthentication) && isYes(prev.PasswordAuthentication) {
		add("ssh_config", models.SeverityInfo, "SSH password authentication was disabled",
			fmt.Sprintf("PasswordAuthentication changed from %q to %q.", prev.PasswordAuthentication, curr.PasswordAuthentication),
			map[string]any{"setting": "password_authentication", "previous": prev.PasswordAuthentication, "current": curr.PasswordAuthentication})
	}

	if isYes(curr.PermitEmptyPasswords) && !isYes(prev.PermitEmptyPasswords) {
		add("ssh_config", models.SeverityCritical, "SSH empty passwords were enabled",
			fmt.Sprintf("PermitEmptyPasswords changed from %q to %q.", prev.PermitEmptyPasswords, curr.PermitEmptyPasswords),
			map[string]any{"setting": "permit_empty_passwords", "previous": prev.PermitEmptyPasswords, "current": curr.PermitEmptyPasswords})
	} else if !isYes(curr.PermitEmptyPasswords) && isYes(prev.PermitEmptyPasswords) {
		add("ssh_config", models.SeverityInfo, "SSH empty passwords were disabled",
			fmt.Sprintf("PermitEmptyPasswords changed from %q to %q.", prev.PermitEmptyPasswords, curr.PermitEmptyPasswords),
			map[string]any{"setting": "permit_empty_passwords", "previous": prev.PermitEmptyPasswords, "current": curr.PermitEmptyPasswords})
	}

	if prev.Port != 0 && curr.Port != 0 && prev.Port != curr.Port {
		add("ssh_config", models.SeverityHigh, "SSH port changed",
			fmt.Sprintf("SSH listening port changed from %d to %d.", prev.Port, curr.Port),
			map[string]any{"setting": "port", "previous": prev.Port, "current": curr.Port})
	}
}

func diffDocker(prev, curr models.DockerPosture, add addDriftEvent) {
	prevContainers := containerMap(prev.Containers)
	currContainers := containerMap(curr.Containers)

	for _, key := range sortedKeys(currContainers) {
		container := currContainers[key]
		old, exists := prevContainers[key]
		if !exists {
			severity := containerRiskSeverity(container)
			title := fmt.Sprintf("Docker container %q added", container.Name)
			if severity != models.SeverityInfo {
				title = fmt.Sprintf("Risky Docker container %q added", container.Name)
			}
			add("docker_container", severity, title, containerDetail(container), containerMetadata(container))
			continue
		}
		if !old.DockerSock && container.DockerSock {
			add("docker_posture", models.SeverityCritical, fmt.Sprintf("Container %q gained access to the Docker socket", container.Name), containerDetail(container), containerMetadata(container))
		}
		if !old.Privileged && container.Privileged {
			add("docker_posture", models.SeverityHigh, fmt.Sprintf("Container %q became privileged", container.Name), containerDetail(container), containerMetadata(container))
		}
		if (!old.HostNetwork && container.HostNetwork) || (!old.HostPID && container.HostPID) || (!old.HostIPC && container.HostIPC) {
			add("docker_posture", models.SeverityHigh, fmt.Sprintf("Container %q began sharing host namespaces", container.Name), containerDetail(container), containerMetadata(container))
		}
		if !old.RunningAsRoot && container.RunningAsRoot {
			add("docker_posture", models.SeverityMedium, fmt.Sprintf("Container %q started running as root", container.Name), containerDetail(container), containerMetadata(container))
		}
		if old.DockerSock && !container.DockerSock {
			add("docker_posture", models.SeverityInfo, fmt.Sprintf("Container %q lost access to the Docker socket", container.Name), containerDetail(container), containerMetadata(container))
		}
	}
	for _, key := range sortedKeys(prevContainers) {
		if _, exists := currContainers[key]; exists {
			continue
		}
		container := prevContainers[key]
		add("docker_container", models.SeverityInfo, fmt.Sprintf("Docker container %q removed", container.Name), containerDetail(container), containerMetadata(container))
	}
}

func diffPackages(prevPkgs, currPkgs []models.PackageInfo, add addDriftEvent) {
	prev := packageMap(prevPkgs)
	curr := packageMap(currPkgs)
	var added, removed, upgraded []string

	for _, key := range sortedKeys(curr) {
		pkg := curr[key]
		old, exists := prev[key]
		if !exists {
			added = append(added, fmt.Sprintf("%s %s", pkg.Name, pkg.Version))
			continue
		}
		if old.Version != pkg.Version {
			upgraded = append(upgraded, fmt.Sprintf("%s %s -> %s", pkg.Name, old.Version, pkg.Version))
		}
	}
	for _, key := range sortedKeys(prev) {
		pkg := prev[key]
		if _, exists := curr[key]; exists {
			continue
		}
		removed = append(removed, fmt.Sprintf("%s %s", pkg.Name, pkg.Version))
	}

	total := len(added) + len(removed) + len(upgraded)
	if total == 0 {
		return
	}
	if total > driftPackageCap {
		detail := fmt.Sprintf("%d package(s) added, %d removed, %d upgraded.", len(added), len(removed), len(upgraded))
		add("package_changes", models.SeverityInfo, "Package inventory changed", detail, map[string]any{
			"added_count":     len(added),
			"removed_count":   len(removed),
			"upgraded_count":  len(upgraded),
			"added_sample":    sample(added, 10),
			"removed_sample":  sample(removed, 10),
			"upgraded_sample": sample(upgraded, 10),
		})
		return
	}
	for _, entry := range added {
		add("package_added", models.SeverityInfo, "Package installed", entry, map[string]any{"package": entry})
	}
	for _, entry := range removed {
		add("package_removed", models.SeverityInfo, "Package removed", entry, map[string]any{"package": entry})
	}
	for _, entry := range upgraded {
		add("package_upgraded", models.SeverityInfo, "Package upgraded", entry, map[string]any{"package": entry})
	}
}

func diffTLS(prevCerts, currCerts []models.TLSCertInfo, add addDriftEvent) {
	prev := certMap(prevCerts)
	curr := certMap(currCerts)
	const highDays = 7
	const warnDays = 14

	for _, key := range sortedKeys(curr) {
		cert := curr[key]
		old, exists := prev[key]
		if cert.Expired && (!exists || !old.Expired) {
			add("tls_cert", models.SeverityHigh, "TLS certificate expired", certDetail(cert), certMetadata(cert))
			continue
		}
		if exists && !old.Expired && !cert.Expired {
			if old.DaysRemaining > highDays && cert.DaysRemaining <= highDays {
				add("tls_cert", models.SeverityHigh, "TLS certificate entered the critical expiry window", certDetail(cert), certMetadata(cert))
			} else if old.DaysRemaining > warnDays && cert.DaysRemaining <= warnDays && cert.DaysRemaining > highDays {
				add("tls_cert", models.SeverityMedium, "TLS certificate entered the warning expiry window", certDetail(cert), certMetadata(cert))
			}
		}
	}
}

func socketMap(sockets []models.ListeningSocket) map[string]models.ListeningSocket {
	out := make(map[string]models.ListeningSocket, len(sockets))
	for _, socket := range sockets {
		key := fmt.Sprintf("%s/%d", normalizeProtocol(socket.Protocol), socket.Port)
		if existing, ok := out[key]; ok && existing.Public && !socket.Public {
			continue
		}
		out[key] = socket
	}
	return out
}

func socketDetail(socket models.ListeningSocket) string {
	detail := fmt.Sprintf("%s/%d bound to %s", normalizeProtocol(socket.Protocol), socket.Port, bindLabel(socket.BindAddress))
	if socket.Process != "" {
		detail += " by " + socket.Process
	}
	if socket.ContainerName != "" {
		detail += " in container " + socket.ContainerName
	}
	return detail
}

func socketMetadata(socket models.ListeningSocket) map[string]any {
	metadata := map[string]any{
		"port":         socket.Port,
		"protocol":     normalizeProtocol(socket.Protocol),
		"bind_address": socket.BindAddress,
		"public":       socket.Public,
		"process":      socket.Process,
	}
	if socket.ContainerName != "" {
		metadata["container"] = socket.ContainerName
	}
	return metadata
}

func bindLabel(bind string) string {
	if strings.TrimSpace(bind) == "" {
		return "all interfaces"
	}
	return bind
}

func firewallLabel(posture models.FirewallPosture) string {
	if posture.Backend != "" {
		return posture.Backend
	}
	return "host"
}

func policyLabel(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	return value
}

func isUnknownInbound(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == "" || strings.EqualFold(trimmed, "unknown")
}

func ruleSet(rules []models.FirewallRule) map[string]struct{} {
	out := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		key := fmt.Sprintf("%s %s %s %s from %s",
			strings.ToLower(strings.TrimSpace(rule.Action)),
			strings.ToLower(strings.TrimSpace(rule.Direction)),
			strings.ToLower(strings.TrimSpace(rule.Protocol)),
			strings.TrimSpace(rule.Port),
			strings.TrimSpace(rule.From))
		out[key] = struct{}{}
	}
	return out
}

func setDifference(left, right map[string]struct{}) []string {
	out := make([]string, 0)
	for value := range left {
		if _, ok := right[value]; ok {
			continue
		}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func rootRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes":
		return 2
	case "prohibit-password", "without-password", "forced-commands-only":
		return 1
	case "no":
		return 0
	}
	return -1
}

func containerMap(containers []models.DockerContainer) map[string]models.DockerContainer {
	out := make(map[string]models.DockerContainer, len(containers))
	for _, container := range containers {
		out[containerKey(container)] = container
	}
	return out
}

func containerRiskSeverity(container models.DockerContainer) models.Severity {
	switch {
	case container.DockerSock:
		return models.SeverityCritical
	case container.Privileged, container.HostNetwork, container.HostPID, container.HostIPC:
		return models.SeverityHigh
	case container.RunningAsRoot:
		return models.SeverityMedium
	default:
		return models.SeverityInfo
	}
}

func containerDetail(container models.DockerContainer) string {
	detail := container.Name
	if container.Image != "" {
		detail += " (" + container.Image + ")"
	}
	return detail
}

func containerMetadata(container models.DockerContainer) map[string]any {
	return map[string]any{
		"container_id":    container.ID,
		"container":       container.Name,
		"image":           container.Image,
		"privileged":      container.Privileged,
		"docker_sock":     container.DockerSock,
		"host_network":    container.HostNetwork,
		"host_pid":        container.HostPID,
		"host_ipc":        container.HostIPC,
		"running_as_root": container.RunningAsRoot,
	}
}

func packageMap(pkgs []models.PackageInfo) map[string]models.PackageInfo {
	out := make(map[string]models.PackageInfo, len(pkgs))
	for _, pkg := range pkgs {
		key := strings.ToLower(pkg.Name) + "|" + strings.ToLower(pkg.Arch) + "|" + strings.ToLower(pkg.Ecosystem)
		out[key] = pkg
	}
	return out
}

func certMap(certs []models.TLSCertInfo) map[string]models.TLSCertInfo {
	out := make(map[string]models.TLSCertInfo, len(certs))
	for _, cert := range certs {
		if cert.Error != "" {
			continue
		}
		key := cert.Source + "|" + cert.Target
		if cert.Source == "" && cert.Target == "" {
			key = cert.Subject
		}
		out[key] = cert
	}
	return out
}

func certDetail(cert models.TLSCertInfo) string {
	detail := certLabel(cert)
	if cert.DaysRemaining != 0 || cert.Expired {
		detail += fmt.Sprintf(" expires in %d day(s)", cert.DaysRemaining)
	}
	return detail
}

func certMetadata(cert models.TLSCertInfo) map[string]any {
	return map[string]any{
		"source":         cert.Source,
		"target":         cert.Target,
		"subject":        cert.Subject,
		"days_remaining": cert.DaysRemaining,
		"expired":        cert.Expired,
		"self_signed":    cert.SelfSigned,
	}
}

func sample(values []string, limit int) []string {
	if len(values) <= limit {
		return values
	}
	return values[:limit]
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
