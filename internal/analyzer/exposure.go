package analyzer

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const (
	ExposureScopeUnverifiedFirewall    = "unverified_firewall"
	ExposureScopeMissingIPInventory    = "missing_ip_inventory"
	ExposureScopePrivateBind           = "private_bind"
	ExposureScopeWildcardPrivateHostIP = "wildcard_private_host_ip"
	ExposureScopePublicHostIP          = "public_host_ip"

	ServiceAttributionDaemon          = "daemon"
	ServiceAttributionProxy           = "proxy"
	ServiceAttributionProcessMismatch = "process_mismatch"
	ServiceAttributionPortOnly        = "port_only"

	ExposureLinkageDirect        = "direct"
	ExposureLinkageLoadedLibrary = "loaded_library"
)

var sensitivePortServiceLabels = map[int]string{
	2375:  "Docker API",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	11211: "Memcached",
	27017: "MongoDB",
	5900:  "VNC",
	9200:  "Elasticsearch",
}

var sensitivePortDaemons = map[int][]string{
	2375:  {"dockerd"},
	3306:  {"mysqld", "mariadbd"},
	5432:  {"postgres", "postmaster"},
	6379:  {"redis-server", "valkey-server"},
	11211: {"memcached"},
	27017: {"mongod", "mongos"},
	5900:  {"x11vnc", "xvnc", "x0vncserver", "xtigervnc", "wayvnc", "vncserver", "vino-server"},
	9200:  {"elasticsearch"},
}

var proxyProcessNames = map[string]struct{}{
	"docker-proxy": {},
	"haproxy":      {},
	"envoy":        {},
	"socat":        {},
	"rinetd":       {},
	"stunnel":      {},
	"stunnel4":     {},
	"rootlessport": {},
	"slirp4netns":  {},
	"pasta":        {},
	"kube-proxy":   {},
}

func normalizeDaemonPackageName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".service")
	if index := strings.LastIndex(name, ":"); index > 0 {
		switch name[index+1:] {
		case "amd64", "arm64", "i386", "armhf", "armel", "ppc64el", "s390x", "all", "noarch", "x86_64", "aarch64":
			name = name[:index]
		}
	}
	return name
}

func normalizeProcessName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".service"))
}

func packageBindsSocket(pkgName string, socket models.ListeningSocket, allowContainerName bool, container *models.DockerContainer) bool {
	pkg := normalizeDaemonPackageName(pkgName)
	if pkg == "" {
		return false
	}
	proc := normalizeProcessName(socket.Process)
	if proc != "" && proc == pkg {
		return true
	}
	if daemonPackageMatchesProcess(pkg, proc) {
		return true
	}
	if meshServiceBindsSocket(socket, pkg) {
		return true
	}
	if allowContainerName {
		if strings.EqualFold(strings.TrimSpace(socket.ContainerName), pkg) {
			return true
		}
		if container != nil && strings.EqualFold(strings.TrimSpace(container.Name), pkg) {
			return true
		}
	}
	return false
}

func daemonPackageMatchesProcess(pkg, proc string) bool {
	if pkg == "" || proc == "" {
		return false
	}
	switch pkg {
	case "openssh-server", "openssh":
		return proc == "sshd"
	case "nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras":
		return proc == "nginx"
	case "postgresql", "postgresql-server":
		return proc == "postgres" || proc == "postmaster"
	case "redis-server", "redis":
		return proc == "redis-server"
	case "valkey-server", "valkey":
		return proc == "valkey-server"
	case "mariadb", "mariadb-server":
		return proc == "mariadbd" || proc == "mysqld"
	case "mysql-server", "mysql-community-server":
		return proc == "mysqld"
	case "mongodb-org-server", "mongodb-server", "mongod":
		return proc == "mongod"
	case "mongodb-org-mongos":
		return proc == "mongos"
	case "apache2":
		return proc == "apache2"
	case "httpd":
		return proc == "httpd"
	case "elasticsearch":
		return proc == "elasticsearch"
	case "memcached":
		return proc == "memcached"
	case "haproxy":
		return proc == "haproxy"
	case "caddy":
		return proc == "caddy"
	case "envoy":
		return proc == "envoy"
	case "traefik":
		return proc == "traefik"
	case "docker.io", "docker-ce", "moby-engine", "dockerd":
		return proc == "dockerd"
	case "containerd", "containerd.io":
		return proc == "containerd"
	case "bind9", "named":
		return proc == "named"
	case "postfix":
		return proc == "master" || proc == "smtpd"
	case "dovecot", "dovecot-core", "dovecot-imapd", "dovecot-pop3d":
		return proc == "dovecot"
	case "vsftpd":
		return proc == "vsftpd"
	case "proftpd", "proftpd-core":
		return proc == "proftpd"
	case "samba":
		return proc == "smbd" || proc == "nmbd"
	case "chrony":
		return proc == "chronyd"
	case "squid":
		return proc == "squid"
	case "varnish":
		return proc == "varnishd"
	}
	if strings.HasPrefix(pkg, "postgresql-") && allDigits(strings.TrimPrefix(pkg, "postgresql-")) {
		return proc == "postgres" || proc == "postmaster"
	}
	if strings.HasPrefix(pkg, "mariadb-server-") && numericVersionToken(strings.TrimPrefix(pkg, "mariadb-server-")) {
		return proc == "mariadbd" || proc == "mysqld"
	}
	if strings.HasPrefix(pkg, "mysql-server-") && numericVersionToken(strings.TrimPrefix(pkg, "mysql-server-")) {
		return proc == "mysqld"
	}
	return false
}

func numericVersionToken(value string) bool {
	if value == "" || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	digits := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= '0' && c <= '9' {
			digits = true
			continue
		}
		if c != '.' {
			return false
		}
	}
	return digits
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func exactInstalledPackageTuple(reachIdx *reachabilityIndex, pkgName, pkgVersion, pkgArch string) (string, string, bool) {
	v, a, _, ok := exactInstalledPackageTupleWithCase(reachIdx, pkgName, pkgVersion, pkgArch, false)
	return v, a, ok
}

func exactInstalledPackageTupleWithCase(reachIdx *reachabilityIndex, pkgName, pkgVersion, pkgArch string, caseSensitive bool) (string, string, bool, bool) {
	trimmedName := strings.TrimSpace(pkgName)
	name := strings.ToLower(trimmedName)
	wantVersion := strings.TrimSpace(pkgVersion)
	wantArch := purl.CanonicalArch(pkgArch)
	if name == "" || reachIdx == nil {
		return "", "", false, false
	}
	type pair struct {
		version string
		arch    string
		rpm     bool
	}
	seen := make(map[string]pair)
	for _, p := range reachIdx.packages[name] {
		isRPM := IsRPMEcosystem(p.ecosystem) || IsRPMEcosystem(p.manager)
		if (caseSensitive || isRPM) && p.name != "" && p.name != trimmedName {
			continue
		}
		version := strings.TrimSpace(p.version)
		arch := strings.TrimSpace(p.arch)
		if wantVersion != "" && version != wantVersion {
			continue
		}
		if wantArch != "" && purl.CanonicalArch(arch) != wantArch {
			continue
		}
		key := version + "\x00" + purl.CanonicalArch(arch)
		prev := seen[key]
		seen[key] = pair{version: version, arch: arch, rpm: prev.rpm || isRPM}
	}
	if len(seen) != 1 {
		return "", "", false, false
	}
	for _, pair := range seen {
		if pair.version == "" || pair.arch == "" {
			return "", "", false, false
		}
		return pair.version, pair.arch, caseSensitive || pair.rpm, true
	}
	return "", "", false, false
}

func loadedLibraryPositiveEvidenceValid(snap *models.Snapshot, facts models.SnapshotFacts, now time.Time) bool {
	if snap == nil || now.IsZero() {
		return false
	}
	if !triagePositiveCollectorFresh(facts, snap, "loaded_libraries", now) {
		return false
	}
	rawLib, ok := facts.RawCollectorReport("loaded_libraries")
	if !ok || !rawLoadedReportUsable(rawLib) || rawLib.CollectedAt.IsZero() || !rawReportObservationValid(facts, rawLib, now) {
		return false
	}
	if loadedLibrariesStale(snap, rawLib, true, now) || reportTimestampFuture(rawLib, true, now) {
		return false
	}
	if !snap.CreatedAt.IsZero() && !snap.CreatedAt.Equal(now) {
		if !rawReportObservationValid(facts, rawLib, snap.CreatedAt) || loadedLibrariesStale(snap, rawLib, true, snap.CreatedAt) || reportTimestampFuture(rawLib, true, snap.CreatedAt) {
			return false
		}
	}
	if !rawCollectorAuthoritativeCurrentWithSnap(snap, facts, "packages", now) {
		return false
	}
	if !rawCollectorAuthoritativeCurrentWithSnap(snap, facts, "ports", now) {
		return false
	}
	return true
}

func verifiedLoadedLibrarySockets(snap *models.Snapshot, facts models.SnapshotFacts, fwIdx firewallIndex, reachIdx *reachabilityIndex, now time.Time, pkgName, pkgVersion, pkgArch string) (exposedSockets []models.ListeningSocket, allListeningSockets []models.ListeningSocket, linkedVersion, linkedArch string, loadedByAnyPID bool) {
	return verifiedLoadedLibrarySocketsWithCase(snap, facts, fwIdx, reachIdx, now, pkgName, pkgVersion, pkgArch, false)
}

func verifiedLoadedLibrarySocketsWithCase(snap *models.Snapshot, facts models.SnapshotFacts, fwIdx firewallIndex, reachIdx *reachabilityIndex, now time.Time, pkgName, pkgVersion, pkgArch string, caseSensitive bool) (exposedSockets []models.ListeningSocket, allListeningSockets []models.ListeningSocket, linkedVersion, linkedArch string, loadedByAnyPID bool) {
	if reachIdx == nil {
		reachIdx = newReachabilityIndexWithFirewall(facts, fwIdx)
	}
	fwIdx = reachIdx.fwIdx
	resolvedVersion, resolvedArch, resolvedCaseSens, ok := exactInstalledPackageTupleWithCase(reachIdx, pkgName, pkgVersion, pkgArch, caseSensitive)
	if !ok {
		return nil, nil, "", "", false
	}
	if !loadedLibraryPositiveEvidenceValid(snap, facts, now) {
		return nil, nil, "", "", false
	}
	trimmedPkgName := strings.TrimSpace(pkgName)
	matched := make([]models.LoadedLibrary, 0)
	for _, lib := range reachIdx.libsByPackage[strings.ToLower(trimmedPkgName)] {
		libPkg := strings.TrimSpace(lib.PackageName)
		if resolvedCaseSens {
			if libPkg != trimmedPkgName {
				continue
			}
		} else if !strings.EqualFold(libPkg, trimmedPkgName) {
			continue
		}
		if lib.Deleted || !verifiedOwnershipProvenance(lib.Provenance) {
			continue
		}
		if strings.TrimSpace(lib.Version) != resolvedVersion {
			continue
		}
		if purl.CanonicalArch(lib.Architecture) != purl.CanonicalArch(resolvedArch) {
			continue
		}
		if lib.PID <= 0 || lib.ProcessStart == 0 {
			continue
		}
		if _, inCtrNS := reachIdx.containerNSPIDs[lib.PID]; inCtrNS {
			continue
		}
		matched = append(matched, lib)
	}
	if len(matched) == 0 {
		return nil, nil, "", "", false
	}
	loadedByAnyPID = true
	linkedVersion = resolvedVersion
	linkedArch = resolvedArch
	seen := make(map[string]struct{})
	for _, lib := range matched {
		for _, socket := range reachIdx.portsByPID[lib.PID] {
			if reachIdx.socketIsContainerOwned(socket) {
				continue
			}
			key := listeningSocketSortKey(socket)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			allListeningSockets = append(allListeningSockets, socket)
			if fwIdx.status(socket) == FirewallStatusExposed && (!isMeshVPNSocket(socket) || meshServiceBindsSocket(socket, pkgName)) {
				exposedSockets = append(exposedSockets, socket)
			}
		}
	}
	sort.SliceStable(allListeningSockets, func(i, j int) bool {
		return listeningSocketLess(allListeningSockets[i], allListeningSockets[j])
	})
	sort.SliceStable(exposedSockets, func(i, j int) bool {
		return listeningSocketLess(exposedSockets[i], exposedSockets[j])
	})
	return exposedSockets, allListeningSockets, linkedVersion, linkedArch, loadedByAnyPID
}

func listeningSocketSortKey(socket models.ListeningSocket) string {
	return fmt.Sprintf("%d\x00%s\x00%s\x00%d\x00%s\x00%s", socket.Port, normalizeProtocol(socket.Protocol), socket.BindAddress, socket.PID, socket.ContainerName, socket.ContainerID)
}

func listeningSocketLess(a, b models.ListeningSocket) bool {
	if a.Port != b.Port {
		return a.Port < b.Port
	}
	pa, pb := normalizeProtocol(a.Protocol), normalizeProtocol(b.Protocol)
	if pa != pb {
		return pa < pb
	}
	if a.BindAddress != b.BindAddress {
		return a.BindAddress < b.BindAddress
	}
	return a.PID < b.PID
}

type packageExposureResolution struct {
	socket        models.ListeningSocket
	exposed       bool
	linkage       string
	linkedVersion string
	linkedArch    string
	linkedPkg     *models.PackageInfo
	loaded        bool
}

func resolveHostPackageExposure(snap *models.Snapshot, facts models.SnapshotFacts, fwIdx firewallIndex, reachIdx *reachabilityIndex, now time.Time, pkgName string, installed []models.PackageInfo) packageExposureResolution {
	if reachIdx == nil {
		reachIdx = newReachabilityIndexWithFirewall(facts, fwIdx)
	}
	fwIdx = reachIdx.fwIdx
	var direct []models.ListeningSocket
	for _, socket := range facts.Ports {
		if fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		if reachIdx.socketIsContainerOwned(socket) {
			continue
		}
		if isMeshVPNSocket(socket) && !meshServiceBindsSocket(socket, pkgName) {
			continue
		}
		if packageBindsSocket(pkgName, socket, false, nil) {
			direct = append(direct, socket)
		}
	}
	if len(direct) > 0 {
		sort.SliceStable(direct, func(i, j int) bool { return listeningSocketLess(direct[i], direct[j]) })
		return packageExposureResolution{socket: direct[0], exposed: true, linkage: ExposureLinkageDirect}
	}
	candidates := append([]models.PackageInfo(nil), installed...)
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Version != candidates[j].Version {
			return candidates[i].Version < candidates[j].Version
		}
		if candidates[i].Arch != candidates[j].Arch {
			return candidates[i].Arch < candidates[j].Arch
		}
		if candidates[i].Ecosystem != candidates[j].Ecosystem {
			return candidates[i].Ecosystem < candidates[j].Ecosystem
		}
		return candidates[i].Manager < candidates[j].Manager
	})
	result := packageExposureResolution{}
	for _, candidate := range candidates {
		name := candidate.Name
		if strings.TrimSpace(name) == "" {
			name = pkgName
		}
		caseSens := IsRPMEcosystem(candidate.Ecosystem) || IsRPMEcosystem(candidate.Manager)
		exposed, _, linkedVersion, linkedArch, loaded := verifiedLoadedLibrarySocketsWithCase(snap, facts, fwIdx, reachIdx, now, name, candidate.Version, candidate.Arch, caseSens)
		if loaded {
			candCopy := candidate
			if !result.loaded {
				result.loaded = true
				result.linkage = ExposureLinkageLoadedLibrary
				result.linkedVersion = linkedVersion
				result.linkedArch = linkedArch
				result.linkedPkg = &candCopy
			}
		}
		if len(exposed) > 0 {
			candCopy := candidate
			return packageExposureResolution{
				socket:        exposed[0],
				exposed:       true,
				linkage:       ExposureLinkageLoadedLibrary,
				linkedVersion: linkedVersion,
				linkedArch:    linkedArch,
				linkedPkg:     &candCopy,
				loaded:        true,
			}
		}
	}
	return result
}

func classifySensitivePort(socket models.ListeningSocket, extra map[int]struct{}) (string, string) {
	standard, known := sensitivePortServiceLabels[socket.Port]
	proc := normalizeProcessName(socket.Process)
	if proc == "" {
		return ServiceAttributionPortOnly, standard
	}
	if _, proxy := proxyProcessNames[proc]; proxy {
		return ServiceAttributionProxy, standard
	}
	if known {
		for _, daemon := range sensitivePortDaemons[socket.Port] {
			if proc == daemon {
				return ServiceAttributionDaemon, standard
			}
		}
		return ServiceAttributionProcessMismatch, standard
	}
	if _, custom := extra[socket.Port]; custom {
		return ServiceAttributionDaemon, ""
	}
	return ServiceAttributionProcessMismatch, ""
}

func classifyExposureScope(socket models.ListeningSocket, host models.Host, facts models.SnapshotFacts, fwIdx firewallIndex, now time.Time, requireExposedStatus bool) string {
	return classifyExposureScopeWithOptions(socket, host, facts, fwIdx, now, time.Time{}, nil, requireExposedStatus)
}

func classifyExposureScopeWithOptions(socket models.ListeningSocket, host models.Host, facts models.SnapshotFacts, fwIdx firewallIndex, now, ingestNow time.Time, carried map[string]bool, requireExposedStatus bool) string {
	if !firewallEvidenceVerifiedWithOptions(facts, fwIdx, socket, now, ingestNow, carried, requireExposedStatus) {
		return ExposureScopeUnverifiedFirewall
	}
	if !hostIPInventoryVerifiedWithOptions(facts, now, ingestNow, carried) {
		return ExposureScopeMissingIPInventory
	}
	ips := facts.Host.IPs
	if len(ips) == 0 {
		_, hasHostRep := facts.RawCollectorReport("host")
		if facts.EvidenceSchemaVersion < models.CurrentEvidenceSchemaVersion && !hasHostRep {
			ips = host.IPs
		}
	}
	valid := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		if addr, ok := netutil.ParseAddr(raw); ok {
			valid = append(valid, addr)
		}
	}
	if len(valid) == 0 {
		return ExposureScopeMissingIPInventory
	}
	bind := strings.TrimSpace(socket.BindAddress)
	if !isWildcardBind(bind) {
		addr, ok := netutil.ParseAddr(bind)
		if !ok || !netutil.IsPublicIP(addr.String()) {
			return ExposureScopePrivateBind
		}
	}
	publicHost := false
	for _, addr := range valid {
		if netutil.IsPublicIP(addr.String()) {
			publicHost = true
			break
		}
	}
	if !publicHost {
		return ExposureScopeWildcardPrivateHostIP
	}
	return ExposureScopePublicHostIP
}

func hostIPInventoryVerified(facts models.SnapshotFacts, now time.Time) bool {
	return hostIPInventoryVerifiedWithOptions(facts, now, time.Time{}, nil)
}

func hostIPInventoryVerifiedWithOptions(facts models.SnapshotFacts, now, ingestNow time.Time, carried map[string]bool) bool {
	if carried != nil && carried["host"] {
		return false
	}
	raw, ok := facts.RawCollectorReport("host")
	if !ok {
		return facts.EvidenceSchemaVersion < models.CurrentEvidenceSchemaVersion
	}
	if raw.Observation != nil && raw.Observation.Detail == "downgraded_legacy_snapshot" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(raw.Status)) != models.CollectorStatusComplete ||
		!raw.Authoritative || raw.Truncated || strings.TrimSpace(raw.Error) != "" {
		return false
	}
	if raw.CoverageVersion != 0 && !validCoverageVersion(raw.CoverageVersion) {
		return false
	}
	checkAt := func(ref time.Time) bool {
		if !rawReportObservationValid(facts, raw, ref) {
			return false
		}
		if !ref.IsZero() {
			if raw.CollectedAt.IsZero() {
				return false
			}
			if !raw.StartedAt.IsZero() && (raw.StartedAt.After(raw.CollectedAt) || raw.StartedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(raw.StartedAt) > models.DefaultMaxFreshnessAge) {
				return false
			}
			if raw.CollectedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(raw.CollectedAt) > models.DefaultMaxFreshnessAge {
				return false
			}
		}
		return true
	}
	if !checkAt(now) {
		return false
	}
	if !ingestNow.IsZero() && !ingestNow.Equal(now) && !checkAt(ingestNow) {
		return false
	}
	return true
}

func firewallEvidenceVerified(facts models.SnapshotFacts, fwIdx firewallIndex, socket models.ListeningSocket, now time.Time, requireExposedStatus bool) bool {
	return firewallEvidenceVerifiedWithOptions(facts, fwIdx, socket, now, time.Time{}, nil, requireExposedStatus)
}

func firewallEvidenceVerifiedWithOptions(facts models.SnapshotFacts, fwIdx firewallIndex, socket models.ListeningSocket, now, ingestNow time.Time, carried map[string]bool, requireExposedStatus bool) bool {
	if carried != nil && carried["firewall"] {
		return false
	}
	raw, ok := facts.RawCollectorReport("firewall")
	if !ok {
		return false
	}
	if raw.Observation != nil && raw.Observation.Detail == "downgraded_legacy_snapshot" {
		return false
	}
	if strings.ToLower(strings.TrimSpace(raw.Status)) != models.CollectorStatusComplete ||
		!raw.Authoritative || raw.Truncated || strings.TrimSpace(raw.Error) != "" || !validCoverageVersion(raw.CoverageVersion) {
		return false
	}
	if raw.CollectedAt.IsZero() {
		return false
	}
	checkAt := func(ref time.Time) bool {
		if !rawReportObservationValid(facts, raw, ref) {
			return false
		}
		if !ref.IsZero() {
			if !raw.StartedAt.IsZero() && (raw.StartedAt.After(raw.CollectedAt) || raw.StartedAt.After(ref.Add(models.DefaultMaxClockSkew)) || ref.Sub(raw.StartedAt) > models.DefaultMaxFreshnessAge) {
				return false
			}
			if raw.CollectedAt.After(ref.Add(models.DefaultMaxClockSkew)) {
				return false
			}
			if ref.Sub(raw.CollectedAt) > models.DefaultMaxFreshnessAge {
				return false
			}
		}
		return true
	}
	if !checkAt(now) {
		return false
	}
	if !ingestNow.IsZero() && !ingestNow.Equal(now) && !checkAt(ingestNow) {
		return false
	}
	if !facts.Firewall.Active || !isRecognizedFirewallBackend(facts.Firewall.Backend) {
		return false
	}
	status := fwIdx.status(socket)
	if requireExposedStatus {
		return status == FirewallStatusExposed
	}
	return status == FirewallStatusBlocked || status == FirewallStatusRestricted
}

func isRecognizedFirewallBackend(backend string) bool {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "ufw", "nftables", "nft", "iptables", "firewalld":
		return true
	}
	return false
}

func isWildcardBind(bind string) bool {
	switch strings.TrimSpace(bind) {
	case "", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0":
		return true
	}
	addr, ok := netutil.ParseAddr(bind)
	return ok && addr.IsUnspecified()
}

func exposureScopePrecedence(scope string) int {
	switch scope {
	case ExposureScopeUnverifiedFirewall:
		return 5
	case ExposureScopeMissingIPInventory:
		return 4
	case ExposureScopePrivateBind:
		return 3
	case ExposureScopeWildcardPrivateHostIP:
		return 2
	case ExposureScopePublicHostIP:
		return 1
	default:
		return 5
	}
}

func exposureScopePhrase(scope string) string {
	switch scope {
	case ExposureScopePublicHostIP:
		return "the internet"
	case ExposureScopeUnverifiedFirewall:
		return "the network with unverified host firewall state"
	case ExposureScopeMissingIPInventory:
		return "the network with missing host IP inventory"
	case ExposureScopePrivateBind:
		return "a private bind address"
	case ExposureScopeWildcardPrivateHostIP:
		return "a wildcard address on a non-public host"
	default:
		return "the network"
	}
}

func exposureScopeSummaryPhrase(scope string) string {
	switch scope {
	case ExposureScopePublicHostIP:
		return "exposed to the internet"
	case ExposureScopeUnverifiedFirewall:
		return "exposure unverified (host firewall)"
	case ExposureScopeMissingIPInventory:
		return "exposure unverified (host IP inventory)"
	case ExposureScopePrivateBind:
		return "bound on a private address"
	case ExposureScopeWildcardPrivateHostIP:
		return "bound on a wildcard address of a non-public host"
	default:
		return "exposure unverified"
	}
}

func graphExposurePrefix(scope string) string {
	if scope == ExposureScopePublicHostIP {
		return "Internet-exposed"
	}
	return "Network-exposed"
}

func applyExposureScopeEvidence(evidence map[string]any, scope, status string, requireExposedStatus bool) {
	if evidence == nil {
		return
	}
	evidence["exposure_scope"] = scope
	if requireExposedStatus {
		if scope == ExposureScopePublicHostIP && status == FirewallStatusExposed {
			evidence["upstream_firewall_unverified"] = true
			evidence["exposure_note"] = "host interface has a public IP and host firewall permits inbound access; upstream cloud security groups or network routers are not observable from the host"
		}
		return
	}
	if status == FirewallStatusBlocked || status == FirewallStatusRestricted {
		if scope != ExposureScopeUnverifiedFirewall {
			evidence["exposure_note"] = "host firewall blocks or restricts inbound access to this listener"
		} else {
			evidence["exposure_note"] = "host firewall appears to block or restrict inbound access, but firewall evidence is stale or unverified"
		}
	}
}

func observedListenerName(socket models.ListeningSocket) string {
	if name := strings.TrimSpace(socket.ContainerName); name != "" {
		return name
	}
	if proc := strings.TrimSpace(socket.Process); proc != "" {
		return proc
	}
	return listenerIdentity(socket, "unknown")
}

func listenerIdentity(socket models.ListeningSocket, fallback string) string {
	if proc := strings.TrimSpace(socket.Process); proc != "" {
		return proc
	}
	if isSensitivePort(socket.Port) {
		return fmt.Sprintf("port-%d", socket.Port)
	}
	if name := portServiceName(socket.Port); name != "" {
		return name
	}
	if fallback != "" {
		return fallback
	}
	if socket.Port > 0 {
		return fmt.Sprintf("port-%d", socket.Port)
	}
	return "unknown"
}
