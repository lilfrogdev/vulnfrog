package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	RuleFirewallInactive     = "fw-inactive"
	RuleFirewallDefaultAllow = "fw-default-allow"
	RuleExposureSensitive    = "exp-sensitive-port"
	RuleExposureFirewalled   = "exp-bound-public-firewalled"
	RuleExposurePublicPort   = "exp-public-port"
	RuleSSHRootLogin         = "ssh-root-login"
	RuleSSHPasswordAuth      = "ssh-password-auth"
	RuleSSHEmptyPasswords    = "ssh-empty-passwords"
	RuleDockerPrivileged     = "docker-privileged"
	RuleDockerSockMount      = "docker-sock-mount"
	RuleDockerRootUser       = "docker-root-user"
	RuleDockerHostNamespace  = "docker-host-ns"
	RuleTLSExpired           = "tls-expired"
	RuleTLSExpiringSoon      = "tls-expiring-soon"
	RuleTLSSelfSigned        = "tls-self-signed"
	RuleCVEPackage           = "cve-pkg"
	RuleToxicPublicDocker    = "toxic-public-docker-root-or-priv"
	RuleToxicPublicService   = "toxic-public-service-cve"
	RuleToxicPublicSSH       = "toxic-public-ssh-root-password"
)

type Analyzer struct {
	osv OSVQuerier
}

func New(osv OSVQuerier) *Analyzer {
	return &Analyzer{osv: osv}
}

type AnalysisResult struct {
	Findings      []models.Finding
	AttackSurface []models.AttackSurfaceEntry
	Drift         []models.DriftEvent
	PostureScore  int
	FindingCounts models.SeverityCounts
}

type findingSpec struct {
	RuleID           string
	Category         models.FindingCategory
	Severity         models.Severity
	Title            string
	Description      string
	Evidence         map[string]any
	Remediation      string
	RemediationCmd   string
	ToxicFactors     []string
	CVEIDs           []string
	Port             int
	Service          string
	FingerprintParts []string
}

func Fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:24]
}

func CountOpenFindings(findings []models.Finding) models.SeverityCounts {
	var counts models.SeverityCounts
	for _, finding := range findings {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		switch finding.Severity {
		case models.SeverityCritical:
			counts.Critical++
		case models.SeverityHigh:
			counts.High++
		case models.SeverityMedium:
			counts.Medium++
		case models.SeverityLow:
			counts.Low++
		case models.SeverityInfo:
			counts.Info++
		}
	}
	return counts
}

func ComputePostureScore(counts models.SeverityCounts) int {
	score := 100 - counts.Critical*22 - counts.High*10 - counts.Medium*4 - counts.Low
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func (a *Analyzer) Analyze(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, prev *models.Snapshot, policy models.Policy, suppressions []models.Suppression) AnalysisResult {
	if a == nil {
		a = &Analyzer{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	facts := snap.Facts
	hostname := host.Hostname
	if hostname == "" {
		hostname = facts.Host.Hostname
	}
	findings := make([]models.Finding, 0)

	makeFinding := func(spec findingSpec) models.Finding {
		parts := make([]string, 0, len(spec.FingerprintParts)+2)
		parts = append(parts, host.ID, spec.RuleID)
		parts = append(parts, spec.FingerprintParts...)
		return models.Finding{
			ID:             id.New("fnd"),
			WorkspaceID:    workspaceID,
			HostID:         host.ID,
			Hostname:       hostname,
			SnapshotID:     snap.ID,
			Fingerprint:    Fingerprint(parts...),
			RuleID:         spec.RuleID,
			Category:       spec.Category,
			Severity:       spec.Severity,
			Status:         models.FindingStatusOpen,
			Title:          spec.Title,
			Description:    spec.Description,
			Evidence:       spec.Evidence,
			Remediation:    spec.Remediation,
			RemediationCmd: spec.RemediationCmd,
			ToxicFactors:   spec.ToxicFactors,
			CVEIDs:         spec.CVEIDs,
			Port:           spec.Port,
			Service:        spec.Service,
			FirstSeenAt:    now,
			LastSeenAt:     now,
		}
	}
	add := func(spec findingSpec) models.Finding {
		finding := makeFinding(spec)
		findings = append(findings, finding)
		return finding
	}

	firewall := facts.Firewall
	sockets := groupedSockets(facts.Ports)

	if !firewall.Active {
		severity := models.SeverityHigh
		sensitive := make([]string, 0)
		for _, socket := range sockets {
			if socket.Public && isSensitivePort(socket.Port) {
				sensitive = append(sensitive, fmt.Sprintf("%d/%s", socket.Port, normalizeProtocol(socket.Protocol)))
			}
		}
		if len(sensitive) > 0 {
			severity = models.SeverityCritical
		}
		add(findingSpec{
			RuleID:      RuleFirewallInactive,
			Category:    models.CategoryFirewall,
			Severity:    severity,
			Title:       "Host firewall is inactive",
			Description: "No host firewall is enforcing inbound policy, so every publicly bound service is reachable from the network.",
			Evidence: map[string]any{
				"backend":         firewall.Backend,
				"default_inbound": firewall.DefaultInbound,
				"sensitive_ports": sensitive,
			},
			Remediation:    "Enable the host firewall and deny inbound traffic unless it is explicitly required.",
			RemediationCmd: firewallEnableCommand(firewall.Backend),
		})
	} else if strings.EqualFold(strings.TrimSpace(firewall.DefaultInbound), "allow") {
		add(findingSpec{
			RuleID:      RuleFirewallDefaultAllow,
			Category:    models.CategoryFirewall,
			Severity:    models.SeverityHigh,
			Title:       "Firewall default inbound policy is allow",
			Description: "The firewall is active but permits all inbound traffic by default, which defeats its purpose.",
			Evidence: map[string]any{
				"backend":         firewall.Backend,
				"default_inbound": firewall.DefaultInbound,
				"rule_count":      len(firewall.Rules),
			},
			Remediation:    "Change the default inbound policy to deny, then allow only required ports.",
			RemediationCmd: firewallDefaultDenyCommand(firewall.Backend),
		})
	}

	sshPort := facts.SSH.Port
	if sshPort == 0 {
		sshPort = 22
	}
	sshSocket, sshFound := findSSHSocket(facts.Ports, sshPort)
	sshExposed := sshFound && isPubliclyReachable(sshSocket, firewall)
	passwordAuth := isYes(facts.SSH.PasswordAuthentication)

	for _, socket := range sockets {
		status := firewallStatusFor(socket, firewall)
		if isSensitivePort(socket.Port) {
			service := sensitiveServiceName(socket.Port)
			if socket.Process != "" {
				service = socket.Process
			}
			evidence := exposureEvidence(socket, status, firewall)
			switch status {
			case FirewallStatusExposed:
				add(findingSpec{
					RuleID:           RuleExposureSensitive,
					Category:         models.CategoryExposure,
					Severity:         models.SeverityCritical,
					Title:            fmt.Sprintf("Sensitive service port %d exposed to the internet", socket.Port),
					Description:      fmt.Sprintf("%s is bound publicly on port %d and the firewall permits inbound access, exposing a sensitive service directly to the network.", service, socket.Port),
					Evidence:         evidence,
					Remediation:      "Bind the service to localhost or restrict the port to trusted source addresses.",
					RemediationCmd:   fmt.Sprintf("sudo ufw deny %d/%s", socket.Port, normalizeProtocol(socket.Protocol)),
					Port:             socket.Port,
					Service:          service,
					FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
				})
			case FirewallStatusBlocked, FirewallStatusRestricted:
				severity := models.SeverityLow
				if status == FirewallStatusRestricted {
					severity = models.SeverityMedium
				}
				add(findingSpec{
					RuleID:           RuleExposureFirewalled,
					Category:         models.CategoryExposure,
					Severity:         severity,
					Title:            fmt.Sprintf("Sensitive service port %d is bound publicly but firewalled", socket.Port),
					Description:      fmt.Sprintf("%s listens on a public address on port %d, but the firewall currently limits reachability. A future firewall change would expose it immediately.", service, socket.Port),
					Evidence:         evidence,
					Remediation:      "Bind the service to localhost where possible and keep restrictive firewall rules in place.",
					Port:             socket.Port,
					Service:          service,
					FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
				})
			}
			continue
		}

		if status != FirewallStatusExposed {
			continue
		}
		if socket.Port == sshPort || socket.Port == 22 {
			continue
		}
		if socket.Port == 80 || socket.Port == 443 {
			service := portServiceName(socket.Port)
			add(findingSpec{
				RuleID:           RuleExposurePublicPort,
				Category:         models.CategoryExposure,
				Severity:         models.SeverityLow,
				Title:            fmt.Sprintf("Web port %d exposed to the internet", socket.Port),
				Description:      fmt.Sprintf("Port %d is reachable from the internet. Confirm that public web access is intentional and hardened.", socket.Port),
				Evidence:         exposureEvidence(socket, status, firewall),
				Remediation:      "Restrict the port to trusted networks if public access is not required.",
				Port:             socket.Port,
				Service:          service,
				FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
			})
			continue
		}
		if isWellKnownPort(socket.Port) {
			continue
		}
		service := socket.Process
		if service == "" {
			service = "unknown"
		}
		add(findingSpec{
			RuleID:           RuleExposurePublicPort,
			Category:         models.CategoryExposure,
			Severity:         models.SeverityMedium,
			Title:            fmt.Sprintf("Non-standard port %d exposed to the internet", socket.Port),
			Description:      fmt.Sprintf("Port %d (%s) is reachable from the internet and does not correspond to a standard public service.", socket.Port, service),
			Evidence:         exposureEvidence(socket, status, firewall),
			Remediation:      "Close the port or restrict it to known source addresses.",
			RemediationCmd:   fmt.Sprintf("sudo ufw deny %d/%s", socket.Port, normalizeProtocol(socket.Protocol)),
			Port:             socket.Port,
			Service:          service,
			FingerprintParts: []string{"port", fmt.Sprintf("%d", socket.Port), normalizeProtocol(socket.Protocol)},
		})
	}

	if facts.SSH.Present || sshFound {
		if isYes(facts.SSH.PermitRootLogin) {
			severity := models.SeverityHigh
			if sshExposed && passwordAuth {
				severity = models.SeverityCritical
			}
			add(findingSpec{
				RuleID:      RuleSSHRootLogin,
				Category:    models.CategorySSH,
				Severity:    severity,
				Title:       "SSH permits root login",
				Description: "The SSH daemon allows direct root logins, increasing the impact of a compromised credential.",
				Evidence: map[string]any{
					"permit_root_login":      facts.SSH.PermitRootLogin,
					"password_auth":          facts.SSH.PasswordAuthentication,
					"ssh_publicly_reachable": sshExposed,
					"port":                   sshPort,
				},
				Remediation:      "Set PermitRootLogin to no and use a non-root account with sudo.",
				RemediationCmd:   `sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-root-login"},
			})
		}
		if passwordAuth {
			severity := models.SeverityMedium
			if sshExposed {
				severity = models.SeverityHigh
			}
			add(findingSpec{
				RuleID:      RuleSSHPasswordAuth,
				Category:    models.CategorySSH,
				Severity:    severity,
				Title:       "SSH password authentication is enabled",
				Description: "SSH accepts passwords, which are vulnerable to guessing and replay attacks compared with key-based authentication.",
				Evidence: map[string]any{
					"password_authentication": facts.SSH.PasswordAuthentication,
					"root_login":              facts.SSH.PermitRootLogin,
					"ssh_publicly_reachable":  sshExposed,
					"port":                    sshPort,
				},
				Remediation:      "Disable password authentication and require SSH keys.",
				RemediationCmd:   `sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-password-auth"},
			})
		}
		if isYes(facts.SSH.PermitEmptyPasswords) {
			add(findingSpec{
				RuleID:      RuleSSHEmptyPasswords,
				Category:    models.CategorySSH,
				Severity:    models.SeverityCritical,
				Title:       "SSH permits empty passwords",
				Description: "SSH accounts can authenticate with empty passwords, allowing unauthenticated access.",
				Evidence: map[string]any{
					"permit_empty_passwords": facts.SSH.PermitEmptyPasswords,
					"port":                   sshPort,
				},
				Remediation:      "Set PermitEmptyPasswords to no and audit accounts for empty passwords.",
				RemediationCmd:   `sudo sed -i 's/^#\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
				Port:             sshPort,
				Service:          "ssh",
				FingerprintParts: []string{"ssh-empty-passwords"},
			})
		}
	}

	for _, container := range facts.Docker.Containers {
		key := containerKey(container)
		evidence := map[string]any{
			"container_id":    container.ID,
			"container":       container.Name,
			"image":           container.Image,
			"privileged":      container.Privileged,
			"docker_sock":     container.DockerSock,
			"running_as_root": container.RunningAsRoot,
		}
		if container.Privileged {
			add(findingSpec{
				RuleID:           RuleDockerPrivileged,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityHigh,
				Title:            "Privileged Docker container running",
				Description:      fmt.Sprintf("Container %q runs with extended privileges, weakening container isolation.", container.Name),
				Evidence:         evidence,
				Remediation:      "Remove the privileged flag and grant only the specific capabilities the workload needs.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.DockerSock {
			add(findingSpec{
				RuleID:           RuleDockerSockMount,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityCritical,
				Title:            "Docker container has access to the Docker socket",
				Description:      fmt.Sprintf("Container %q mounts the Docker socket, giving it effective control over the host.", container.Name),
				Evidence:         evidence,
				Remediation:      "Remove the Docker socket mount and use a restricted API proxy if control is required.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.RunningAsRoot {
			add(findingSpec{
				RuleID:           RuleDockerRootUser,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityMedium,
				Title:            "Docker container runs as root",
				Description:      fmt.Sprintf("Container %q runs as the root user, increasing the impact of a container compromise.", container.Name),
				Evidence:         evidence,
				Remediation:      "Set a non-root USER in the container image or via the container runtime.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
		if container.HostNetwork || container.HostPID || container.HostIPC {
			namespaces := make([]string, 0, 3)
			if container.HostNetwork {
				namespaces = append(namespaces, "network")
			}
			if container.HostPID {
				namespaces = append(namespaces, "pid")
			}
			if container.HostIPC {
				namespaces = append(namespaces, "ipc")
			}
			add(findingSpec{
				RuleID:           RuleDockerHostNamespace,
				Category:         models.CategoryDocker,
				Severity:         models.SeverityHigh,
				Title:            "Docker container shares host namespaces",
				Description:      fmt.Sprintf("Container %q shares the host %s namespace, weakening isolation from the host.", container.Name, strings.Join(namespaces, ", ")),
				Evidence:         evidence,
				ToxicFactors:     namespaces,
				Remediation:      "Remove host namespace sharing unless it is strictly required.",
				Service:          container.Name,
				FingerprintParts: []string{"container", key},
			})
		}
	}

	certHighDays, certWarnDays := certWindows(policy)
	for _, cert := range facts.TLSCerts {
		if cert.Error != "" {
			continue
		}
		public := certificateIsPublic(cert, facts.Ports)
		evidence := map[string]any{
			"source":         cert.Source,
			"target":         cert.Target,
			"issuer":         cert.Issuer,
			"days_remaining": cert.DaysRemaining,
			"not_after":      cert.NotAfter.Format(time.RFC3339),
			"expired":        cert.Expired,
			"self_signed":    cert.SelfSigned,
			"public":         public,
		}
		certParts := []string{cert.Source, cert.Target, cert.Subject}
		if cert.Expired || cert.DaysRemaining < 0 {
			add(findingSpec{
				RuleID:           RuleTLSExpired,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityHigh,
				Title:            "TLS certificate is expired",
				Description:      fmt.Sprintf("The certificate for %s is expired, so clients cannot validate the service.", certLabel(cert)),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate.",
				RemediationCmd:   "sudo certbot renew --force-renewal",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		} else if cert.DaysRemaining <= certHighDays {
			add(findingSpec{
				RuleID:           RuleTLSExpiringSoon,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityHigh,
				Title:            "TLS certificate expires soon",
				Description:      fmt.Sprintf("The certificate for %s expires in %d day(s).", certLabel(cert), cert.DaysRemaining),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate before it expires.",
				RemediationCmd:   "sudo certbot renew",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		} else if cert.DaysRemaining <= certWarnDays {
			add(findingSpec{
				RuleID:           RuleTLSExpiringSoon,
				Category:         models.CategoryTLS,
				Severity:         models.SeverityMedium,
				Title:            "TLS certificate expires soon",
				Description:      fmt.Sprintf("The certificate for %s expires in %d day(s).", certLabel(cert), cert.DaysRemaining),
				Evidence:         evidence,
				Remediation:      "Renew and deploy the certificate before it expires.",
				RemediationCmd:   "sudo certbot renew",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		}
		if cert.SelfSigned {
			severity := models.SeverityLow
			if public {
				severity = models.SeverityMedium
			}
			add(findingSpec{
				RuleID:           RuleTLSSelfSigned,
				Category:         models.CategoryTLS,
				Severity:         severity,
				Title:            "TLS certificate is self-signed",
				Description:      fmt.Sprintf("The certificate for %s is self-signed, so clients cannot trust it without a custom trust store.", certLabel(cert)),
				Evidence:         evidence,
				Remediation:      "Replace the self-signed certificate with one from a trusted CA.",
				Service:          cert.Target,
				FingerprintParts: certParts,
			})
		}
	}

	var cveFindings []models.Finding
	if policy.EnableOSV && a.osv != nil && len(facts.Packages) > 0 {
		queryPackages := osvPackagesForHost(facts.Packages, host, facts)
		vulnsByPackage, err := a.osv.QueryBatch(ctx, queryPackages)
		if err == nil && len(vulnsByPackage) > 0 {
			packages := make(map[string]models.PackageInfo, len(facts.Packages))
			for _, pkg := range facts.Packages {
				key := pkgKey(pkg)
				if _, ok := packages[key]; !ok {
					packages[key] = pkg
				}
			}
			keys := make([]string, 0, len(vulnsByPackage))
			for key := range vulnsByPackage {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				vulns := vulnsByPackage[key]
				if len(vulns) == 0 {
					continue
				}
				pkg, ok := packages[key]
				if !ok {
					name, version, _ := strings.Cut(key, "@")
					pkg = models.PackageInfo{Name: name, Version: version}
				}
				severity := highestVulnerabilitySeverity(vulns)
				cveIDs := vulnerabilityCVEIDs(vulns)
				fixed := firstFixedVersion(vulns)
				evidence := map[string]any{
					"package":         pkg.Name,
					"version":         pkg.Version,
					"ecosystem":       pkg.Ecosystem,
					"vulnerabilities": vulnIDs(vulns),
				}
				if fixed != "" {
					evidence["fixed_version"] = fixed
				}
				finding := add(findingSpec{
					RuleID:           RuleCVEPackage,
					Category:         models.CategoryCVE,
					Severity:         severity,
					Title:            fmt.Sprintf("Vulnerable package: %s %s", pkg.Name, pkg.Version),
					Description:      fmt.Sprintf("%s %s has %d known vulnerability(ies), including %s.", pkg.Name, pkg.Version, len(vulns), cappedJoin(cveIDs, 8)),
					Evidence:         evidence,
					Remediation:      fmt.Sprintf("Update %s to a patched version.", pkg.Name),
					RemediationCmd:   packageUpgradeCommand(pkg),
					CVEIDs:           cveIDs,
					Service:          pkg.Name,
					FingerprintParts: []string{"package", strings.ToLower(pkg.Name), strings.ToLower(pkg.Ecosystem)},
				})
				cveFindings = append(cveFindings, finding)
			}
		}
	}

	toxicDockerSeen := make(map[string]struct{})
	for _, socket := range sockets {
		if !isPubliclyReachable(socket, firewall) {
			continue
		}
		container, ok := containerForSocket(socket, facts.Docker.Containers)
		if !ok || (!container.Privileged && !container.DockerSock && !container.RunningAsRoot) {
			continue
		}
		key := containerKey(container)
		if _, seen := toxicDockerSeen[key]; seen {
			continue
		}
		toxicDockerSeen[key] = struct{}{}
		factors := []string{"public_port", "firewall_allows"}
		if container.Privileged {
			factors = append(factors, "privileged")
		}
		if container.DockerSock {
			factors = append(factors, "docker_sock")
		}
		if container.RunningAsRoot {
			factors = append(factors, "root_user")
		}
		add(findingSpec{
			RuleID:      RuleToxicPublicDocker,
			Category:    models.CategoryToxicCombo,
			Severity:    models.SeverityCritical,
			Title:       fmt.Sprintf("Publicly exposed risky Docker container %q", container.Name),
			Description: fmt.Sprintf("Container %q is reachable on public port %d while running with privileges that turn a service compromise into host compromise.", container.Name, socket.Port),
			Evidence: map[string]any{
				"port":            socket.Port,
				"container":       container.Name,
				"container_id":    container.ID,
				"image":           container.Image,
				"privileged":      container.Privileged,
				"docker_sock":     container.DockerSock,
				"running_as_root": container.RunningAsRoot,
			},
			Remediation:      "Remove privileged access and socket mounts, run as a non-root user, and restrict the public port.",
			ToxicFactors:     factors,
			Port:             socket.Port,
			Service:          container.Name,
			FingerprintParts: []string{"container", key, fmt.Sprintf("%d", socket.Port)},
		})
	}

	for _, cve := range cveFindings {
		if models.SeverityRank(cve.Severity) < models.SeverityRank(models.SeverityHigh) {
			continue
		}
		socket, ok := serviceExposureSocket(cve.Service, facts)
		if !ok {
			continue
		}
		factors := []string{"public_exposure", "high_or_critical_cve", "vulnerable_service"}
		add(findingSpec{
			RuleID:      RuleToxicPublicService,
			Category:    models.CategoryToxicCombo,
			Severity:    models.SeverityCritical,
			Title:       fmt.Sprintf("Public service %s has a high or critical vulnerability", cve.Service),
			Description: fmt.Sprintf("%s is reachable through public port %d and has a known high or critical vulnerability (%s).", cve.Service, socket.Port, strings.Join(cve.CVEIDs, ", ")),
			Evidence: map[string]any{
				"package":  cve.Service,
				"port":     socket.Port,
				"cve_ids":  cve.CVEIDs,
				"process":  socket.Process,
				"category": string(models.CategoryCVE),
			},
			Remediation:      "Patch the vulnerable service or restrict public access immediately.",
			ToxicFactors:     factors,
			CVEIDs:           append([]string(nil), cve.CVEIDs...),
			Port:             socket.Port,
			Service:          cve.Service,
			FingerprintParts: []string{"package", strings.ToLower(cve.Service), fmt.Sprintf("%d", socket.Port)},
		})
	}

	if sshExposed && isYes(facts.SSH.PermitRootLogin) && passwordAuth {
		add(findingSpec{
			RuleID:      RuleToxicPublicSSH,
			Category:    models.CategoryToxicCombo,
			Severity:    models.SeverityCritical,
			Title:       "Public SSH allows root password login",
			Description: "SSH is reachable from the internet, permits root login, and accepts passwords, making brute-force compromise of the host likely.",
			Evidence: map[string]any{
				"port":                    sshPort,
				"permit_root_login":       facts.SSH.PermitRootLogin,
				"password_authentication": facts.SSH.PasswordAuthentication,
				"process":                 sshSocket.Process,
			},
			Remediation:      "Disable root login and password authentication, and restrict SSH to trusted addresses.",
			RemediationCmd:   `sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/; s/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo systemctl reload sshd`,
			ToxicFactors:     []string{"public_ssh", "permit_root_login", "password_auth"},
			Port:             sshPort,
			Service:          "ssh",
			FingerprintParts: []string{"ssh-root-password"},
		})
	}

	sort.SliceStable(findings, func(i, j int) bool {
		left := models.SeverityRank(findings[i].Severity)
		right := models.SeverityRank(findings[j].Severity)
		if left != right {
			return left > right
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})

	for i := range findings {
		finding := &findings[i]
		finding.Status = models.FindingStatusOpen
		for j := range suppressions {
			suppression := suppressions[j]
			if suppression.Fingerprint != finding.Fingerprint {
				continue
			}
			if suppression.HostID != "" && suppression.HostID != host.ID {
				continue
			}
			if suppression.ExpiresAt != nil && !suppression.ExpiresAt.After(now) {
				continue
			}
			finding.Status = models.FindingStatusSuppressed
			finding.Suppression = &suppression
			break
		}
	}

	surface := ComputeAttackSurface(host, snap, findings)
	var drift []models.DriftEvent
	if prev != nil {
		drift = ComputeDrift(workspaceID, host, *prev, snap)
	}
	counts := CountOpenFindings(findings)
	return AnalysisResult{
		Findings:      findings,
		AttackSurface: surface,
		Drift:         drift,
		PostureScore:  ComputePostureScore(counts),
		FindingCounts: counts,
	}
}

func groupedSockets(ports []models.ListeningSocket) []models.ListeningSocket {
	index := make(map[string]int, len(ports))
	out := make([]models.ListeningSocket, 0, len(ports))
	for _, socket := range ports {
		key := fmt.Sprintf("%s/%d", normalizeProtocol(socket.Protocol), socket.Port)
		if existing, ok := index[key]; ok {
			if !out[existing].Public && socket.Public {
				out[existing] = socket
			}
			continue
		}
		index[key] = len(out)
		out = append(out, socket)
	}
	return out
}

func exposureEvidence(socket models.ListeningSocket, status string, firewall models.FirewallPosture) map[string]any {
	evidence := map[string]any{
		"port":             socket.Port,
		"protocol":         normalizeProtocol(socket.Protocol),
		"bind_address":     socket.BindAddress,
		"process":          socket.Process,
		"firewall_status":  status,
		"firewall_backend": firewall.Backend,
	}
	if socket.ContainerName != "" {
		evidence["container"] = socket.ContainerName
	}
	return evidence
}

func firewallEnableCommand(backend string) string {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "firewalld":
		return "sudo systemctl enable --now firewalld"
	case "nftables", "nft":
		return "sudo systemctl enable --now nftables"
	case "iptables":
		return "sudo iptables -P INPUT DROP"
	default:
		return "sudo ufw enable"
	}
}

func firewallDefaultDenyCommand(backend string) string {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "firewalld":
		return "sudo firewall-cmd --permanent --set-target=DROP && sudo firewall-cmd --reload"
	case "nftables", "nft":
		return "sudo nft add rule inet filter input drop"
	case "iptables":
		return "sudo iptables -P INPUT DROP"
	default:
		return "sudo ufw default deny incoming"
	}
}

func certWindows(policy models.Policy) (int, int) {
	high := policy.CertHighDays
	warn := policy.CertWarnDays
	if high <= 0 {
		high = 7
	}
	if warn <= 0 {
		warn = 14
	}
	if warn < high {
		warn = high
	}
	return high, warn
}

func certLabel(cert models.TLSCertInfo) string {
	switch {
	case cert.Target != "":
		return cert.Target
	case cert.Subject != "":
		return cert.Subject
	default:
		return cert.Source
	}
}

func isYes(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true", "on", "1":
		return true
	}
	return false
}

func containerKey(container models.DockerContainer) string {
	if container.Name != "" {
		return container.Name
	}
	return container.ID
}

func osvPackagesForHost(pkgs []models.PackageInfo, host models.Host, facts models.SnapshotFacts) []models.PackageInfo {
	version := strings.TrimSpace(host.DistroVersion)
	if version == "" {
		version = strings.TrimSpace(facts.Host.DistroVersion)
	}
	if version == "" {
		return pkgs
	}
	out := make([]models.PackageInfo, len(pkgs))
	copy(out, pkgs)
	changed := false
	for i := range out {
		if ecosystem := packageEcosystemWithRelease(out[i], version); ecosystem != "" && ecosystem != out[i].Ecosystem {
			out[i].Ecosystem = ecosystem
			changed = true
		}
	}
	if !changed {
		return pkgs
	}
	return out
}

func packageEcosystemWithRelease(pkg models.PackageInfo, hostVersion string) string {
	ecosystem := strings.TrimSpace(pkg.Ecosystem)
	if ecosystem == "" {
		ecosystem = strings.TrimSpace(pkg.Manager)
	}
	if ecosystem == "" || strings.Contains(ecosystem, ":") {
		return pkg.Ecosystem
	}
	switch strings.ToLower(ecosystem) {
	case "ubuntu", "apt", "dpkg", "deb":
		if release := releaseSegment(hostVersion, 2); release != "" {
			return "Ubuntu:" + release
		}
	case "debian":
		if release := releaseSegment(hostVersion, 1); release != "" {
			return "Debian:" + release
		}
	case "alpine", "apk":
		if release := releaseSegment(hostVersion, 2); release != "" {
			return "Alpine:v" + release
		}
	}
	return pkg.Ecosystem
}

func releaseSegment(version string, count int) string {
	parts := strings.FieldsFunc(version, func(r rune) bool { return !unicode.IsDigit(r) })
	if len(parts) == 0 {
		return ""
	}
	if count <= 0 {
		count = 1
	}
	if len(parts) > count {
		parts = parts[:count]
	}
	return strings.Join(parts, ".")
}

func packageUpgradeCommand(pkg models.PackageInfo) string {
	manager := strings.ToLower(strings.TrimSpace(pkg.Manager))
	ecosystem := strings.ToLower(strings.TrimSpace(pkg.Ecosystem))
	switch {
	case manager == "apk" || strings.HasPrefix(ecosystem, "alpine"):
		return fmt.Sprintf("sudo apk update && sudo apk upgrade %s", pkg.Name)
	case manager == "rpm" || manager == "dnf" || manager == "yum" || strings.HasPrefix(ecosystem, "red hat") || strings.HasPrefix(ecosystem, "rhel") || strings.HasPrefix(ecosystem, "centos") || strings.HasPrefix(ecosystem, "fedora"):
		return fmt.Sprintf("sudo dnf upgrade -y %s", pkg.Name)
	default:
		return fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade %s", pkg.Name)
	}
}

func cappedJoin(values []string, limit int) string {
	if limit <= 0 || len(values) <= limit {
		return strings.Join(values, ", ")
	}
	return strings.Join(values[:limit], ", ") + fmt.Sprintf(" (+%d more)", len(values)-limit)
}

func highestVulnerabilitySeverity(vulns []Vulnerability) models.Severity {
	highest := models.SeverityInfo
	for _, vuln := range vulns {
		if models.SeverityRank(vuln.Severity) > models.SeverityRank(highest) {
			highest = vuln.Severity
		}
	}
	if highest == models.SeverityInfo {
		return models.SeverityMedium
	}
	return highest
}

func vulnerabilityCVEIDs(vulns []Vulnerability) []string {
	seen := make(map[string]struct{}, len(vulns))
	ids := make([]string, 0, len(vulns))
	for _, vuln := range vulns {
		found := false
		for _, alias := range vuln.Aliases {
			if !strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
				continue
			}
			value := strings.ToUpper(alias)
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			ids = append(ids, value)
			found = true
		}
		if found || vuln.ID == "" {
			continue
		}
		value := strings.ToUpper(vuln.ID)
		if strings.HasPrefix(value, "CVE-") {
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			ids = append(ids, value)
			continue
		}
		if _, ok := seen[vuln.ID]; ok {
			continue
		}
		seen[vuln.ID] = struct{}{}
		ids = append(ids, vuln.ID)
	}
	sort.Strings(ids)
	return ids
}

func firstFixedVersion(vulns []Vulnerability) string {
	for _, vuln := range vulns {
		if vuln.Fixed != "" {
			return vuln.Fixed
		}
	}
	return ""
}

func vulnIDs(vulns []Vulnerability) []string {
	ids := make([]string, 0, len(vulns))
	for _, vuln := range vulns {
		if vuln.ID != "" {
			ids = append(ids, vuln.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func serviceExposureSocket(packageName string, facts models.SnapshotFacts) (models.ListeningSocket, bool) {
	if packageName == "" {
		return models.ListeningSocket{}, false
	}
	name := strings.ToLower(packageName)
	openssl := strings.HasPrefix(name, "openssl")
	keywords := packageServiceKeywords(name)
	for _, socket := range facts.Ports {
		if !socket.Public || !isPubliclyReachable(socket, facts.Firewall) {
			continue
		}
		if openssl {
			switch socket.Port {
			case 22, 443, 8443, 993, 995:
				return socket, true
			}
			if certServesPort(socket.Port, facts.TLSCerts) {
				return socket, true
			}
			continue
		}
		haystack := strings.ToLower(socket.Process + " " + socket.ContainerName + " " + portServiceName(socket.Port))
		if container, ok := containerForSocket(socket, facts.Docker.Containers); ok {
			haystack += " " + strings.ToLower(container.Image+" "+container.Name)
		}
		for _, keyword := range keywords {
			if strings.Contains(haystack, keyword) {
				return socket, true
			}
		}
	}
	return models.ListeningSocket{}, false
}

func packageServiceKeywords(name string) []string {
	switch {
	case strings.Contains(name, "openssh"):
		return []string{"ssh"}
	case strings.Contains(name, "nginx"):
		return []string{"nginx"}
	case strings.Contains(name, "postgres"):
		return []string{"postgres"}
	case strings.Contains(name, "redis"):
		return []string{"redis"}
	case strings.Contains(name, "mariadb"):
		return []string{"maria", "mysql"}
	case strings.Contains(name, "mysql"):
		return []string{"mysql", "mariadb"}
	case strings.Contains(name, "mongo"):
		return []string{"mongo"}
	case strings.Contains(name, "apache") || strings.Contains(name, "httpd"):
		return []string{"apache", "httpd"}
	case strings.Contains(name, "elasticsearch"):
		return []string{"elasticsearch"}
	}
	return nil
}

func certServesPort(port int, certs []models.TLSCertInfo) bool {
	for _, cert := range certs {
		if certTargetPort(cert.Target) == port {
			return true
		}
	}
	return false
}
