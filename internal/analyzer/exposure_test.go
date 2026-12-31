package analyzer

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestPackageBindsSocketAliasTable(t *testing.T) {
	positive := []struct {
		pkg  string
		proc string
	}{
		{"openssh-server", "sshd"},
		{"openssh", "sshd.service"},
		{"postgresql", "postgres"},
		{"postgresql-16", "postmaster"},
		{"redis-server", "redis-server"},
		{"redis", "redis-server"},
		{"valkey-server", "valkey-server"},
		{"mariadb", "mariadbd"},
		{"mariadb-server", "mysqld"},
		{"mariadb-server-10.11", "mariadbd"},
		{"mysql-server", "mysqld"},
		{"mysql-community-server", "mysqld"},
		{"mysql-server-8.0", "mysqld"},
		{"docker.io", "dockerd"},
		{"docker-ce", "dockerd"},
		{"moby-engine", "dockerd"},
		{"nginx-core", "nginx"},
		{"bind9", "named"},
		{"samba", "smbd"},
		{"postfix", "master"},
		{"dovecot-imapd", "dovecot"},
		{"chrony", "chronyd"},
		{"varnish", "varnishd"},
	}
	for _, tc := range positive {
		socket := models.ListeningSocket{Protocol: "tcp", Port: 8080, Process: tc.proc, Public: true}
		if !packageBindsSocket(tc.pkg, socket, false, nil) {
			t.Fatalf("packageBindsSocket(%q, %q) = false, want true", tc.pkg, tc.proc)
		}
	}
	negative := []struct {
		pkg  string
		proc string
	}{
		{"openssh-client", "sshd"},
		{"openssh-sftp-server", "sshd"},
		{"postgresql-client", "postgres"},
		{"postgresql-client-16", "postgres"},
		{"postgresql-common", "postgres"},
		{"redis-tools", "redis-server"},
		{"mariadb-client", "mariadbd"},
		{"mysql-client", "mysqld"},
		{"mysql-server", "mariadbd"},
		{"docker", "docker-proxy"},
		{"docker.io", "docker-proxy"},
		{"docker-ce", "docker"},
		{"curl", "openssl"},
		{"openssl", "nginx"},
		{"nginx", "sshd"},
	}
	for _, tc := range negative {
		socket := models.ListeningSocket{Protocol: "tcp", Port: 8080, Process: tc.proc, Public: true}
		if packageBindsSocket(tc.pkg, socket, false, nil) {
			t.Fatalf("packageBindsSocket(%q, %q) = true, want false", tc.pkg, tc.proc)
		}
	}

	containerSocket := models.ListeningSocket{Protocol: "tcp", Port: 8080, Process: "app", ContainerName: "web", Public: true}
	if packageBindsSocket("web", containerSocket, false, nil) {
		t.Fatal("container name alone established host package ownership")
	}
	container := &models.DockerContainer{Name: "web"}
	if !packageBindsSocket("web", containerSocket, true, container) {
		t.Fatal("container-scoped finding failed to bind container socket")
	}

	mesh := models.ListeningSocket{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true}
	if !packageBindsSocket("tailscale", mesh, false, nil) {
		t.Fatal("tailscale package did not bind its tunnel socket")
	}
	if packageBindsSocket("xfsprogs", mesh, false, nil) {
		t.Fatal("unrelated package bound mesh VPN socket")
	}
	meshContainer := models.ListeningSocket{Protocol: "udp", Port: 41641, Process: "tailscaled", ContainerName: "ts", Public: true}
	if packageBindsSocket("tailscale", meshContainer, false, nil) {
		t.Fatal("container mesh socket matched host tailscale package")
	}
}

func loadedSocketFacts(now time.Time) models.SnapshotFacts {
	return models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu"}},
		LoadedLibraries: []models.LoadedLibrary{{
			PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner",
		}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}
}

func TestVerifiedLoadedLibrarySocketsRequirements(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	check := func(t *testing.T, facts models.SnapshotFacts, checkNow time.Time, pkg, version, arch string) ([]models.ListeningSocket, []models.ListeningSocket, string, string, bool) {
		t.Helper()
		snap := &models.Snapshot{ID: "snap_loaded", CollectedAt: now, Facts: facts}
		return verifiedLoadedLibrarySockets(snap, facts, newFirewallIndex(facts.Firewall), nil, checkNow, pkg, version, arch)
	}

	facts := loadedSocketFacts(now)
	exposed, all, linkedVersion, linkedArch, loaded := check(t, facts, now, "openssl", "3.0.13", "amd64")
	if len(exposed) != 1 || len(all) != 1 || linkedVersion != "3.0.13" || linkedArch != "amd64" || !loaded {
		t.Fatalf("positive result = exposed:%v all:%v version:%q arch:%q loaded:%t", exposed, all, linkedVersion, linkedArch, loaded)
	}

	cases := []struct {
		name   string
		mutate func(*models.SnapshotFacts)
		check  time.Time
	}{
		{name: "missing package arch", mutate: func(f *models.SnapshotFacts) { f.Packages[0].Arch = "" }},
		{name: "missing tuple version", mutate: func(f *models.SnapshotFacts) { f.Packages[0].Version = "3.0.14" }},
		{name: "missing loaded report", mutate: func(f *models.SnapshotFacts) { delete(f.CollectorReports, "loaded_libraries") }},
		{name: "missing packages report", mutate: func(f *models.SnapshotFacts) { delete(f.CollectorReports, "packages") }},
		{name: "missing ports report", mutate: func(f *models.SnapshotFacts) { delete(f.CollectorReports, "ports") }},
		{name: "partial packages report", mutate: func(f *models.SnapshotFacts) {
			r := f.CollectorReports["packages"]
			r.Status = models.CollectorStatusPartial
			f.CollectorReports["packages"] = r
		}},
		{name: "truncated ports report", mutate: func(f *models.SnapshotFacts) {
			r := f.CollectorReports["ports"]
			r.Truncated = true
			f.CollectorReports["ports"] = r
		}},
		{name: "stale loaded report", mutate: func(f *models.SnapshotFacts) {
			r := f.CollectorReports["loaded_libraries"]
			r.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
			f.CollectorReports["loaded_libraries"] = r
		}},
		{name: "future loaded report", mutate: func(f *models.SnapshotFacts) {
			r := f.CollectorReports["loaded_libraries"]
			r.CollectedAt = now.Add(models.DefaultMaxClockSkew + time.Second)
			f.CollectorReports["loaded_libraries"] = r
		}},
		{name: "zero report timestamp", mutate: func(f *models.SnapshotFacts) {
			r := f.CollectorReports["loaded_libraries"]
			r.CollectedAt = time.Time{}
			f.CollectorReports["loaded_libraries"] = r
		}},
		{name: "zero reference time", mutate: func(*models.SnapshotFacts) {}, check: time.Time{}},
		{name: "deleted library", mutate: func(f *models.SnapshotFacts) { f.LoadedLibraries[0].Deleted = true }},
		{name: "unverified provenance", mutate: func(f *models.SnapshotFacts) { f.LoadedLibraries[0].Provenance = "elf_soname_only" }},
		{name: "zero pid", mutate: func(f *models.SnapshotFacts) { f.LoadedLibraries[0].PID = 0 }},
		{name: "zero process start", mutate: func(f *models.SnapshotFacts) { f.LoadedLibraries[0].ProcessStart = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := loadedSocketFacts(now)
			tc.mutate(&local)
			checkNow := tc.check
			if checkNow.IsZero() && tc.name != "zero reference time" {
				checkNow = now
			}
			exposed, all, _, _, loaded := check(t, local, checkNow, "openssl", "3.0.13", "amd64")
			if len(exposed) != 0 || len(all) != 0 || loaded {
				t.Fatalf("mutated result = exposed:%v all:%v loaded:%t, want refusal", exposed, all, loaded)
			}
		})
	}

	t.Run("case sensitive version", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Packages[0].Version = "1.0+A"
		local.LoadedLibraries[0].Version = "1.0+a"
		exposed, all, _, _, loaded := check(t, local, now, "openssl", "1.0+A", "amd64")
		if len(exposed) != 0 || len(all) != 0 || loaded {
			t.Fatalf("case-mismatched version linked: exposed:%v all:%v loaded:%t", exposed, all, loaded)
		}
		local.LoadedLibraries[0].Version = "1.0+A"
		if exposed, _, version, arch, loaded := check(t, local, now, "openssl", "1.0+A", "amd64"); len(exposed) != 1 || version != "1.0+A" || arch != "amd64" || !loaded {
			t.Fatalf("exact version link = exposed:%v version:%q arch:%q loaded:%t", exposed, version, arch, loaded)
		}
	})

	t.Run("non listening process", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Ports = nil
		exposed, all, version, arch, loaded := check(t, local, now, "openssl", "3.0.13", "amd64")
		if len(exposed) != 0 || len(all) != 0 || version != "3.0.13" || arch != "amd64" || !loaded {
			t.Fatalf("non-listening result = exposed:%v all:%v version:%q arch:%q loaded:%t", exposed, all, version, arch, loaded)
		}
	})

	t.Run("blocked listener", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
		exposed, all, _, _, loaded := check(t, local, now, "openssl", "3.0.13", "amd64")
		if len(exposed) != 0 || len(all) != 1 || !loaded {
			t.Fatalf("blocked result = exposed:%v all:%v loaded:%t", exposed, all, loaded)
		}
	})

	t.Run("mesh socket exclusion", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64"}}
		local.LoadedLibraries = []models.LoadedLibrary{{
			PID: 100, ProcessStart: 1, PackageName: "nginx", Version: "1.0", Architecture: "amd64", Provenance: "dpkg_owner",
		}}
		local.Ports = []models.ListeningSocket{{Protocol: "udp", Port: 41641, PID: 100, Process: "tailscaled", Public: true}}
		exposed, all, _, _, loaded := check(t, local, now, "nginx", "1.0", "amd64")
		if len(exposed) != 0 || len(all) != 1 || !loaded {
			t.Fatalf("unrelated mesh result = exposed:%v all:%v loaded:%t", exposed, all, loaded)
		}
		local.Packages = []models.PackageInfo{{Name: "tailscale", Version: "1.0", Arch: "amd64"}}
		local.LoadedLibraries[0].PackageName = "tailscale"
		exposed, all, _, _, loaded = check(t, local, now, "tailscale", "1.0", "amd64")
		if len(exposed) != 1 || len(all) != 1 || !loaded {
			t.Fatalf("owned mesh result = exposed:%v all:%v loaded:%t", exposed, all, loaded)
		}
	})

	t.Run("deterministic socket sorting", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Ports = []models.ListeningSocket{
			{Protocol: "tcp6", BindAddress: "::", Port: 8443, PID: 100, Process: "nginx", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true},
		}
		exposed, all, _, _, loaded := check(t, local, now, "openssl", "3.0.13", "amd64")
		if !loaded || len(exposed) != 2 || len(all) != 2 {
			t.Fatalf("multi socket result = exposed:%v all:%v loaded:%t", exposed, all, loaded)
		}
		if exposed[0].Port != 443 || exposed[1].Port != 8443 {
			t.Fatalf("socket order = %d,%d, want 443,8443", exposed[0].Port, exposed[1].Port)
		}
	})

	t.Run("empty arch resolves single installed tuple", func(t *testing.T) {
		local := loadedSocketFacts(now)
		exposed, _, version, arch, loaded := check(t, local, now, "openssl", "3.0.13", "")
		if len(exposed) != 1 || version != "3.0.13" || arch != "amd64" || !loaded {
			t.Fatalf("empty arch result = exposed:%v version:%q arch:%q loaded:%t", exposed, version, arch, loaded)
		}
	})

	t.Run("empty version resolves single installed tuple", func(t *testing.T) {
		local := loadedSocketFacts(now)
		exposed, _, version, arch, loaded := check(t, local, now, "openssl", "", "amd64")
		if len(exposed) != 1 || version != "3.0.13" || arch != "amd64" || !loaded {
			t.Fatalf("empty version result = exposed:%v version:%q arch:%q loaded:%t", exposed, version, arch, loaded)
		}
	})

	t.Run("empty arch rejects ambiguous multiarch", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Packages = []models.PackageInfo{
			{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu"},
			{Name: "openssl", Version: "3.0.13", Arch: "i386", Ecosystem: "Ubuntu"},
		}
		exposed, _, _, _, loaded := check(t, local, now, "openssl", "3.0.13", "")
		if len(exposed) != 0 || loaded {
			t.Fatalf("ambiguous empty arch result = exposed:%v loaded:%t", exposed, loaded)
		}
	})

	t.Run("empty arch rejects missing installed arch", func(t *testing.T) {
		local := loadedSocketFacts(now)
		local.Packages[0].Arch = ""
		exposed, _, _, _, loaded := check(t, local, now, "openssl", "3.0.13", "")
		if len(exposed) != 0 || loaded {
			t.Fatalf("missing installed arch result = exposed:%v loaded:%t", exposed, loaded)
		}
	})
}

func TestClassifyExposureScopeFiveStates(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	socket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Firewall: models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
	}
	scope := func(facts models.SnapshotFacts, socket models.ListeningSocket, nowRef time.Time, requireExposed bool) string {
		return classifyExposureScope(socket, models.Host{}, facts, newFirewallIndex(facts.Firewall), nowRef, requireExposed)
	}

	publicFacts := baseFacts()
	if got := scope(publicFacts, socket, now, true); got != ExposureScopePublicHostIP {
		t.Fatalf("public scope = %q, want %q", got, ExposureScopePublicHostIP)
	}

	unverifiedCases := []struct {
		name   string
		mutate func(*models.SnapshotFacts)
	}{
		{"missing raw report", func(f *models.SnapshotFacts) { f.CollectorReports = nil }},
		{"partial report", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.Status = models.CollectorStatusPartial
			f.CollectorReports["firewall"] = r
		}},
		{"untruncated false", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.Authoritative = false
			f.CollectorReports["firewall"] = r
		}},
		{"truncated report", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.Truncated = true
			f.CollectorReports["firewall"] = r
		}},
		{"unsupported coverage", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.CoverageVersion = 0
			f.CollectorReports["firewall"] = r
		}},
		{"zero timestamp", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.CollectedAt = time.Time{}
			f.CollectorReports["firewall"] = r
		}},
		{"stale timestamp", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
			f.CollectorReports["firewall"] = r
		}},
		{"future timestamp", func(f *models.SnapshotFacts) {
			r := f.CollectorReports["firewall"]
			r.CollectedAt = now.Add(models.DefaultMaxClockSkew + time.Second)
			f.CollectorReports["firewall"] = r
		}},
		{"inactive firewall", func(f *models.SnapshotFacts) { f.Firewall.Active = false }},
		{"none backend", func(f *models.SnapshotFacts) { f.Firewall.Backend = "none" }},
		{"unknown backend", func(f *models.SnapshotFacts) { f.Firewall.Backend = "mystery" }},
		{"exposed status required but blocked", func(f *models.SnapshotFacts) {
			f.Firewall.Rules = nil
		}},
		{"firewalled status required but exposed", func(f *models.SnapshotFacts) {}},
	}
	for _, tc := range unverifiedCases {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			requireExposed := tc.name != "firewalled status required but exposed"
			got := scope(facts, socket, now, requireExposed)
			if got != ExposureScopeUnverifiedFirewall {
				t.Fatalf("scope = %q, want %q", got, ExposureScopeUnverifiedFirewall)
			}
		})
	}

	t.Run("firewalled status requires blocked or restricted", func(t *testing.T) {
		blocked := baseFacts()
		blocked.Firewall.Rules = nil
		if got := scope(blocked, socket, now, false); got != ExposureScopePublicHostIP {
			t.Fatalf("blocked scope = %q, want %q", got, ExposureScopePublicHostIP)
		}
		restricted := baseFacts()
		restricted.Firewall.Rules = []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "10.0.0.0/8"}}
		if got := scope(restricted, socket, now, false); got != ExposureScopePublicHostIP {
			t.Fatalf("restricted scope = %q, want %q", got, ExposureScopePublicHostIP)
		}
	})

	t.Run("missing ip inventory", func(t *testing.T) {
		facts := baseFacts()
		facts.Host.IPs = nil
		explicit := models.ListeningSocket{Protocol: "tcp", BindAddress: "203.0.113.10", Port: 443, Public: true}
		if got := scope(facts, explicit, now, true); got != ExposureScopeMissingIPInventory {
			t.Fatalf("scope = %q, want %q", got, ExposureScopeMissingIPInventory)
		}
	})

	t.Run("private bind", func(t *testing.T) {
		privateBind := models.ListeningSocket{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 443, Public: true}
		if got := scope(baseFacts(), privateBind, now, true); got != ExposureScopePrivateBind {
			t.Fatalf("private bind scope = %q", got)
		}
		invalidBind := models.ListeningSocket{Protocol: "tcp", BindAddress: "not-an-ip", Port: 443, Public: true}
		if got := scope(baseFacts(), invalidBind, now, true); got != ExposureScopePrivateBind {
			t.Fatalf("invalid bind scope = %q, want %q", got, ExposureScopePrivateBind)
		}
	})

	t.Run("wildcard private host ip", func(t *testing.T) {
		facts := baseFacts()
		facts.Host.IPs = []string{"10.0.0.5"}
		if got := scope(facts, socket, now, true); got != ExposureScopeWildcardPrivateHostIP {
			t.Fatalf("scope = %q, want %q", got, ExposureScopeWildcardPrivateHostIP)
		}
		publicBind := models.ListeningSocket{Protocol: "tcp", BindAddress: "203.0.113.10", Port: 443, Public: true}
		if got := scope(facts, publicBind, now, true); got != ExposureScopeWildcardPrivateHostIP {
			t.Fatalf("public bind on private host scope = %q, want %q", got, ExposureScopeWildcardPrivateHostIP)
		}
	})
}

func TestExposureScopeEvidenceNotes(t *testing.T) {
	exposed := map[string]any{}
	applyExposureScopeEvidence(exposed, ExposureScopePublicHostIP, FirewallStatusExposed, true)
	if exposed["upstream_firewall_unverified"] != true {
		t.Fatalf("exposed public evidence = %+v, want upstream_firewall_unverified", exposed)
	}
	if exposed["exposure_note"] != "host interface has a public IP and host firewall permits inbound access; upstream cloud security groups or network routers are not observable from the host" {
		t.Fatalf("exposure note = %v", exposed["exposure_note"])
	}

	firewalled := map[string]any{}
	applyExposureScopeEvidence(firewalled, ExposureScopePublicHostIP, FirewallStatusBlocked, false)
	if _, ok := firewalled["upstream_firewall_unverified"]; ok {
		t.Fatalf("firewalled evidence claimed upstream verification: %+v", firewalled)
	}
	if firewalled["exposure_note"] != "host firewall blocks or restricts inbound access to this listener" {
		t.Fatalf("firewalled note = %v", firewalled["exposure_note"])
	}

	other := map[string]any{}
	applyExposureScopeEvidence(other, ExposureScopeUnverifiedFirewall, FirewallStatusExposed, true)
	if _, ok := other["upstream_firewall_unverified"]; ok {
		t.Fatalf("non-public scope stamped upstream flag: %+v", other)
	}
}

func TestRuleExposureFirewalledScopesAndEvidence(t *testing.T) {
	now := time.Now().UTC()
	policy := models.DefaultPolicy("ws_1")
	report := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now}
	cases := []struct {
		name      string
		hostIPs   []string
		bind      string
		withRaw   bool
		wantScope string
	}{
		{"public host scope", []string{"203.0.113.10"}, "0.0.0.0", true, ExposureScopePublicHostIP},
		{"unverified firewall", []string{"203.0.113.10"}, "0.0.0.0", false, ExposureScopeUnverifiedFirewall},
		{"missing ip inventory", nil, "0.0.0.0", true, ExposureScopeMissingIPInventory},
		{"private bind", []string{"203.0.113.10"}, "10.0.0.5", true, ExposureScopePrivateBind},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "web1", IPs: tc.hostIPs},
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: tc.bind, Port: 6379, Process: "redis-server", Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			}
			if tc.withRaw {
				facts.CollectorReports = map[string]models.CollectorReport{"firewall": report}
			}
			result := analyzeSingleFinding(t, facts, policy)
			finding := mustRule(t, result.Findings, RuleExposureFirewalled)
			if finding.Evidence["exposure_scope"] != tc.wantScope {
				t.Fatalf("firewalled scope = %v, want %q", finding.Evidence["exposure_scope"], tc.wantScope)
			}
			if _, ok := finding.Evidence["upstream_firewall_unverified"]; ok {
				t.Fatalf("firewalled finding stamped upstream flag: %+v", finding.Evidence)
			}
			wantNote := "host firewall blocks or restricts inbound access to this listener"
			if tc.wantScope == ExposureScopeUnverifiedFirewall {
				wantNote = "host firewall appears to block or restrict inbound access, but firewall evidence is stale or unverified"
			}
			if finding.Evidence["exposure_note"] != wantNote {
				t.Fatalf("firewalled note = %v, want %q", finding.Evidence["exposure_note"], wantNote)
			}
			if strings.Contains(strings.ToLower(finding.Title), "internet") || strings.Contains(strings.ToLower(finding.Description), "internet") {
				t.Fatalf("firewalled finding claimed internet exposure: %q / %q", finding.Title, finding.Description)
			}
			if strings.Contains(strings.ToLower(finding.Title), "publicly reachable") || strings.Contains(strings.ToLower(finding.Description), "publicly reachable") {
				t.Fatalf("firewalled finding claimed reachability: %q / %q", finding.Title, finding.Description)
			}
		})
	}
}

func analyzeSingleFinding(t *testing.T, facts models.SnapshotFacts, policy models.Policy) AnalysisResult {
	t.Helper()
	return New(nil).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_exp", Facts: facts}, nil, policy, nil)
}

func TestSensitivePortAttributionStatesAndFingerprintInvariance(t *testing.T) {
	policy := models.DefaultPolicy("ws_1")
	states := []struct {
		process     string
		attribution string
		service     string
	}{
		{"dockerd", ServiceAttributionDaemon, "dockerd"},
		{"docker-proxy", ServiceAttributionProxy, "docker-proxy"},
		{"node", ServiceAttributionProcessMismatch, "node"},
		{"", ServiceAttributionPortOnly, "port-2375"},
	}
	for _, tc := range states {
		t.Run(tc.attribution+"_"+tc.service, func(t *testing.T) {
			facts := models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Process: tc.process, Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			}
			result := analyzeSingleFinding(t, facts, policy)
			finding := mustRule(t, result.Findings, RuleExposureSensitive)
			if finding.Service != tc.service {
				t.Fatalf("service = %q, want %q", finding.Service, tc.service)
			}
			if finding.Evidence["service_attribution"] != tc.attribution {
				t.Fatalf("service_attribution = %v, want %q", finding.Evidence["service_attribution"], tc.attribution)
			}
			if finding.Evidence["standard_port_service"] != "Docker API" {
				t.Fatalf("standard_port_service = %v, want Docker API", finding.Evidence["standard_port_service"])
			}
			if strings.Contains(strings.ToLower(finding.Title), "internet") || strings.Contains(strings.ToLower(finding.Description), "internet") {
				t.Fatalf("non-public sensitive finding claimed internet exposure: %q / %q", finding.Title, finding.Description)
			}
			if tc.attribution == ServiceAttributionPortOnly {
				if strings.Contains(finding.Title, "Docker") || strings.Contains(finding.Description, "Docker") {
					t.Fatalf("port-only finding guessed Docker identity: %q / %q", finding.Title, finding.Description)
				}
			}
		})
	}

	t.Run("rule fingerprint invariance", func(t *testing.T) {
		fingerprints := map[string]string{}
		record := func(rule string, result AnalysisResult) {
			t.Helper()
			finding := mustRule(t, result.Findings, rule)
			if prev, ok := fingerprints[rule]; ok && prev != finding.Fingerprint {
				t.Fatalf("%s fingerprint changed across bind/attribution/scope: %s vs %s", rule, prev, finding.Fingerprint)
			}
			fingerprints[rule] = finding.Fingerprint
		}
		firewallReport := func(active bool, rules []models.FirewallRule) models.SnapshotFacts {
			facts := models.SnapshotFacts{
				Host: models.HostMetadata{IPs: []string{"203.0.113.10"}},
				Firewall: models.FirewallPosture{
					Backend: "ufw", Active: active, DefaultInbound: "deny", Rules: rules,
				},
				CollectorReports: map[string]models.CollectorReport{
					"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: time.Now().UTC()},
				},
			}
			return facts
		}
		for _, variant := range []struct {
			process string
			bind    string
			proto   string
			public  bool
			scope   string
		}{
			{"redis-server", "0.0.0.0", "tcp", true, ExposureScopePublicHostIP},
			{"docker-proxy", "10.0.0.5", "tcp6", true, ExposureScopePublicHostIP},
			{"redis-server", "0.0.0.0", "tcp", true, ExposureScopeUnverifiedFirewall},
		} {
			sensitiveFacts := firewallReport(true, []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "6379", From: "anywhere"}})
			if variant.scope == ExposureScopeUnverifiedFirewall {
				sensitiveFacts.CollectorReports = nil
			}
			sensitiveFacts.Ports = []models.ListeningSocket{{Protocol: variant.proto, BindAddress: variant.bind, Port: 6379, Process: variant.process, Public: true}}
			sensitiveResult := analyzeSingleFinding(t, sensitiveFacts, policy)
			record(RuleExposureSensitive, sensitiveResult)

			firewalledFacts := firewallReport(true, nil)
			if variant.scope == ExposureScopeUnverifiedFirewall {
				firewalledFacts.CollectorReports = nil
			}
			firewalledFacts.Ports = []models.ListeningSocket{{Protocol: variant.proto, BindAddress: variant.bind, Port: 6379, Process: variant.process, Public: true}}
			firewalledResult := analyzeSingleFinding(t, firewalledFacts, policy)
			record(RuleExposureFirewalled, firewalledResult)

			publicFacts := firewallReport(true, []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8080", From: "anywhere"}})
			if variant.scope == ExposureScopeUnverifiedFirewall {
				publicFacts.CollectorReports = nil
			}
			publicFacts.Ports = []models.ListeningSocket{{Protocol: variant.proto, BindAddress: variant.bind, Port: 8080, Process: "app", Public: true}}
			publicResult := analyzeSingleFinding(t, publicFacts, policy)
			record(RuleExposurePublicPort, publicResult)
		}
		if len(fingerprints) != 3 {
			t.Fatalf("recorded fingerprints = %v, want all three exposure rules", fingerprints)
		}
		expected := map[string]string{
			RuleExposureSensitive:  Fingerprint(baseHost().ID, RuleExposureSensitive, "port", "6379", "tcp"),
			RuleExposureFirewalled: Fingerprint(baseHost().ID, RuleExposureFirewalled, "port", "6379", "tcp"),
			RuleExposurePublicPort: Fingerprint(baseHost().ID, RuleExposurePublicPort, "port", "8080", "tcp"),
		}
		for rule, want := range expected {
			if got := fingerprints[rule]; got != want {
				t.Fatalf("%s fingerprint = %s, want %s", rule, got, want)
			}
		}
	})
}

func TestAnalyzeLoadedLibraryExposureAndStrictCarryForward(t *testing.T) {
	now := time.Now().UTC()
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.13": {{
			ID: "CVE-2026-0001", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-0001"},
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	t.Run("exposed loaded library stamps unity evidence", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Host.IPs = []string{"203.0.113.10"}
		facts.Firewall = models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
		}
		snap := models.Snapshot{ID: "snap_loaded_exposed", Facts: facts}
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, result.Findings, RuleCVEPackage)
		if !evidenceBool(cve.Evidence, "exposed") {
			t.Fatalf("cve not exposed: %+v", cve.Evidence)
		}
		if cve.Evidence["exposure_linkage"] != ExposureLinkageLoadedLibrary || cve.Evidence["exposure_scope"] != ExposureScopePublicHostIP {
			t.Fatalf("cve linkage/scope = %v/%v", cve.Evidence["exposure_linkage"], cve.Evidence["exposure_scope"])
		}
		if cve.Evidence["arch"] != "amd64" || cve.Evidence["version"] != "3.0.13" || int(graphEvidenceNumber(cve.Evidence, "port")) != 443 ||
			cve.Evidence["process"] != "nginx" || int(graphEvidenceNumber(cve.Evidence, "pid")) != 100 ||
			cve.Evidence["protocol"] != "tcp" || cve.Evidence["upstream_firewall_unverified"] != true {
			t.Fatalf("cve exposure evidence = %+v", cve.Evidence)
		}
		toxic := mustRule(t, result.Findings, RuleToxicPublicService)
		for _, field := range []string{"exposure_linkage", "exposure_scope", "arch", "version", "protocol", "bind_address", "process"} {
			if toxic.Evidence[field] != cve.Evidence[field] {
				t.Fatalf("toxic %s = %v, want %v", field, toxic.Evidence[field], cve.Evidence[field])
			}
		}
		if int(graphEvidenceNumber(toxic.Evidence, "pid")) != 100 ||
			toxic.Evidence["listener"] != "nginx" ||
			toxic.Service != "openssl" ||
			toxic.Title != "Internet-exposed service nginx loads vulnerable package openssl" ||
			toxic.Description != "Internet-facing service nginx on port 443 loads vulnerable package openssl, which has a known high or critical vulnerability (CVE-2026-0001)." {
			t.Fatalf("toxic evidence/description = %+v / %q / %q", toxic.Evidence, toxic.Title, toxic.Description)
		}
	})

	t.Run("same version multiarch stamps linked arch", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Packages = []models.PackageInfo{
			{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu"},
			{Name: "openssl", Version: "3.0.13", Arch: "i386", Ecosystem: "Ubuntu"},
		}
		facts.LoadedLibraries[0].Architecture = "i386"
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_loaded_multiarch", Facts: facts}, nil, policy, nil)
		cve := mustRule(t, result.Findings, RuleCVEPackage)
		if !evidenceBool(cve.Evidence, "exposed") || cve.Evidence["linked_arch"] != "i386" || cve.Evidence["arch"] != nil || cve.Evidence["exposure_linkage"] != ExposureLinkageLoadedLibrary {
			t.Fatalf("multiarch exposed cve evidence = %+v", cve.Evidence)
		}
	})

	t.Run("loaded only stays non exposed", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Ports = nil
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_loaded_only", Facts: facts}, nil, policy, nil)
		cve := mustRule(t, result.Findings, RuleCVEPackage)
		if evidenceBool(cve.Evidence, "exposed") {
			t.Fatalf("non-listening loaded library marked exposed: %+v", cve.Evidence)
		}
		if !evidenceBool(cve.Evidence, "running") || cve.Evidence["arch"] != "amd64" {
			t.Fatalf("loaded library running/arch evidence = %+v", cve.Evidence)
		}
		if cve.Reachability == nil || cve.Reachability.State != models.Reachable || cve.Reachability.HighestStage != models.ReachabilityStageLoaded {
			t.Fatalf("loaded reachability = %+v, want reachable/loaded", cve.Reachability)
		}
		assertNoRule(t, result.Findings, RuleToxicPublicService)
	})

	t.Run("blocked listener stays non exposed", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_loaded_blocked", Facts: facts}, nil, policy, nil)
		cve := mustRule(t, result.Findings, RuleCVEPackage)
		if evidenceBool(cve.Evidence, "exposed") {
			t.Fatalf("blocked library listener marked exposed: %+v", cve.Evidence)
		}
		if cve.Reachability == nil || cve.Reachability.State != models.Reachable || cve.Reachability.HighestStage != models.ReachabilityStageListening {
			t.Fatalf("blocked reachability = %+v, want reachable/listening", cve.Reachability)
		}
		assertNoRule(t, result.Findings, RuleToxicPublicService)
	})

	t.Run("strict carry forward for library linked toxic", func(t *testing.T) {
		toxic := models.Finding{
			Fingerprint: "fp-lib-toxic", RuleID: RuleToxicPublicService, Category: models.CategoryToxicCombo,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Evidence: map[string]any{"exposure_linkage": ExposureLinkageLoadedLibrary},
		}
		if collectors := FindingCollectors(toxic); !containsString(collectors, "loaded_libraries") {
			t.Fatalf("FindingCollectors = %v, want loaded_libraries", collectors)
		}
		allReports := func() map[string]models.CollectorReport {
			now := time.Now().UTC()
			reports := make(map[string]models.CollectorReport, 4)
			for _, name := range []string{"ports", "firewall", "packages", "loaded_libraries"} {
				reports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now}
			}
			return reports
		}
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, models.SnapshotFacts{CollectorReports: allReports()}, map[string]models.Finding{toxic.Fingerprint: toxic}, false, false)
		if len(res.Findings) != 0 {
			t.Fatalf("current strict reports carried library toxic: %+v", res.Findings)
		}
		for _, missing := range []string{"ports", "firewall", "packages", "loaded_libraries"} {
			reports := allReports()
			delete(reports, missing)
			res := &AnalysisResult{}
			CarryForwardUnverifiedFindings(res, models.SnapshotFacts{CollectorReports: reports}, map[string]models.Finding{toxic.Fingerprint: toxic}, false, false)
			if len(res.Findings) != 1 || res.Findings[0].Fingerprint != toxic.Fingerprint {
				t.Fatalf("missing %s did not carry library toxic: %+v", missing, res.Findings)
			}
		}
		reports := allReports()
		stale := reports["loaded_libraries"]
		stale.CollectedAt = time.Now().UTC().Add(-models.DefaultMaxFreshnessAge - time.Second)
		reports["loaded_libraries"] = stale
		res = &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, models.SnapshotFacts{CollectorReports: reports}, map[string]models.Finding{toxic.Fingerprint: toxic}, false, false)
		if len(res.Findings) != 1 {
			t.Fatalf("stale loaded_libraries did not carry library toxic: %+v", res.Findings)
		}
		truncated := allReports()
		report := truncated["packages"]
		report.Truncated = true
		truncated["packages"] = report
		res = &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, models.SnapshotFacts{CollectorReports: truncated}, map[string]models.Finding{toxic.Fingerprint: toxic}, false, false)
		if len(res.Findings) != 1 {
			t.Fatalf("truncated packages did not carry library toxic: %+v", res.Findings)
		}
		res = &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, models.SnapshotFacts{CollectorReports: allReports()}, map[string]models.Finding{toxic.Fingerprint: toxic}, false, true)
		if len(res.Findings) != 1 || res.Findings[0].Fingerprint != toxic.Fingerprint {
			t.Fatalf("osv failure with current collectors did not carry library toxic: %+v", res.Findings)
		}
	})
}

func TestCloudNATExposureScopeParity(t *testing.T) {
	now := time.Now().UTC()
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"postgresql@16.1": {{
			ID: "CVE-2026-2000", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-2000"},
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	analyze := func(ips []string) AnalysisResult {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: ips},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 100, Process: "postgres", Public: true},
			},
			Firewall: models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "anywhere"}},
			},
			Packages: []models.PackageInfo{{Name: "postgresql", Version: "16.1", Arch: "amd64", Ecosystem: "Ubuntu"}},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
		return New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_nat", Facts: facts}, nil, policy, nil)
	}
	public := analyze([]string{"203.0.113.10"})
	nat := analyze([]string{"10.0.0.5"})
	if public.PostureScore != nat.PostureScore || public.FindingCounts != nat.FindingCounts {
		t.Fatalf("cloud-NAT parity score/counts = %d/%+v vs %d/%+v", nat.PostureScore, nat.FindingCounts, public.PostureScore, public.FindingCounts)
	}
	for _, rule := range []string{RuleExposureSensitive, RuleCVEPackage, RuleToxicPublicService} {
		pubFinding := mustRule(t, public.Findings, rule)
		natFinding := mustRule(t, nat.Findings, rule)
		if pubFinding.Severity != natFinding.Severity || pubFinding.Status != natFinding.Status || pubFinding.Fingerprint != natFinding.Fingerprint {
			t.Fatalf("%s parity mismatch: public=%+v nat=%+v", rule, pubFinding, natFinding)
		}
		if pubFinding.Evidence["exposure_scope"] != ExposureScopePublicHostIP {
			t.Fatalf("%s public scope = %v, want public_host_ip", rule, pubFinding.Evidence["exposure_scope"])
		}
		if natFinding.Evidence["exposure_scope"] != ExposureScopeWildcardPrivateHostIP {
			t.Fatalf("%s NAT scope = %v, want wildcard_private_host_ip", rule, natFinding.Evidence["exposure_scope"])
		}
	}
}

func TestToxicPublicServiceDescriptionCapsIDs(t *testing.T) {
	vulns := make([]Vulnerability, 0, 5)
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("CVE-2024-%04d", i)
		vulns = append(vulns, Vulnerability{ID: id, Severity: models.SeverityHigh, Aliases: []string{id}})
	}
	fake := &fakeOSV{vulns: map[string][]Vulnerability{"openssh-server@8.9": vulns}}
	facts := models.SnapshotFacts{
		Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 22, Process: "sshd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		Packages: []models.PackageInfo{{Name: "openssh-server", Version: "8.9", Ecosystem: "Ubuntu"}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_cap", Facts: facts}, nil, policy, nil)
	toxic := mustRule(t, result.Findings, RuleToxicPublicService)
	if !strings.Contains(toxic.Description, "(+2 more)") {
		t.Fatalf("toxic description = %q, want (+2 more)", toxic.Description)
	}
	if strings.Contains(toxic.Description, "CVE-2024-0004") {
		t.Fatalf("toxic description contains capped CVE: %q", toxic.Description)
	}
}

func TestGraphEntryNodeScopeAndMixedMerging(t *testing.T) {
	public := graphEntryNode(ExposureScopePublicHostIP)
	if public.ID != "internet" || public.Kind != models.GraphNodeInternet || public.Label != "Internet" || public.Metadata["exposure_scope"] != ExposureScopePublicHostIP {
		t.Fatalf("public entry node = %+v", public)
	}
	unverified := graphEntryNode(ExposureScopeUnverifiedFirewall)
	if unverified.ID != "internet" || unverified.Kind != models.GraphNodeInternet || unverified.Label != "External/Network" || unverified.Metadata["exposure_scope"] != ExposureScopeUnverifiedFirewall {
		t.Fatalf("unverified entry node = %+v", unverified)
	}

	order := []string{
		ExposureScopePublicHostIP,
		ExposureScopeWildcardPrivateHostIP,
		ExposureScopePrivateBind,
		ExposureScopeMissingIPInventory,
		ExposureScopeUnverifiedFirewall,
	}
	for i := 0; i < len(order); i++ {
		for j := 0; j < len(order); j++ {
			parts := newGraphPathParts()
			parts.addNode(graphEntryNode(order[i]))
			parts.addNode(graphEntryNode(order[j]))
			want := order[i]
			if exposureScopePrecedence(order[j]) > exposureScopePrecedence(order[i]) {
				want = order[j]
			}
			node := parts.nodes["internet"]
			if node.Metadata["exposure_scope"] != want {
				t.Fatalf("merge(%s, %s) scope = %v, want %s", order[i], order[j], node.Metadata["exposure_scope"], want)
			}
			wantLabel := "External/Network"
			if want == ExposureScopePublicHostIP {
				wantLabel = "Internet"
			}
			if node.Label != wantLabel {
				t.Fatalf("merge(%s, %s) label = %q, want %q", order[i], order[j], node.Label, wantLabel)
			}
		}
	}

	now := graphTestNow()
	host := graphTestHost("host_merge", "web1", nil)
	snap := graphTestSnapshot("snap_merge", []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true},
		{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 8443, Process: "app", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"})
	snap.Facts.Host.IPs = []string{"203.0.113.10"}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
	}
	canary := graphTestFinding("f_canary", RuleRuntimeCanaryAccess, models.CategoryRuntime, models.SeverityCritical, "", 0)
	cve := graphTestFinding("f_cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	cve.CVEIDs = []string{"CVE-2026-3000"}
	toxic := graphTestFinding("f_toxic", RuleToxicPublicService, models.CategoryToxicCombo, models.SeverityCritical, "nginx", 443)
	toxic.CVEIDs = []string{"CVE-2026-3000"}
	explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{canary, cve, toxic}}, GraphOptions{Now: now})
	var active models.AttackPath
	found := false
	for _, path := range explanation.AttackPaths {
		if path.Kind == models.AttackPathActiveIntrusion {
			active = path
			found = true
		}
	}
	if !found {
		t.Fatalf("missing active intrusion path: %+v", explanation.AttackPaths)
	}
	for _, id := range active.FindingIDs {
		if id == "f_cve" || id == "f_toxic" {
			t.Fatalf("active intrusion swallowed package/toxic finding %s: %v", id, active.FindingIDs)
		}
	}
	if !containsString(active.FindingIDs, "f_canary") {
		t.Fatalf("active intrusion findings = %v, want canary", active.FindingIDs)
	}
	entry, ok := graphNodeByKind(active, models.GraphNodeInternet)
	if !ok || entry.ID != "internet" || entry.Label != "External/Network" || entry.Metadata["exposure_scope"] != ExposureScopePrivateBind {
		t.Fatalf("active intrusion entry = %+v, want conservative private_bind scope", entry)
	}
	for _, node := range explanation.Nodes {
		if node.ID == "internet" && (node.Label != "External/Network" || node.Metadata["exposure_scope"] != ExposureScopePrivateBind) {
			t.Fatalf("merged explanation entry node = %+v, want conservative private_bind scope", node)
		}
	}
}

func TestGraphDaemonAliasesAndLoadedLibraryLinkage(t *testing.T) {
	now := graphTestNow()
	publicSnapshot := func(ports []models.ListeningSocket, firewall models.FirewallPosture, port string) (*models.Snapshot, models.Host) {
		host := graphTestHost("host_link", "web1", nil)
		snap := graphTestSnapshot("snap_link", ports, firewall)
		snap.Facts.Host.IPs = []string{"203.0.113.10"}
		if len(firewall.Rules) == 0 {
			snap.Facts.Firewall.Rules = []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: port, From: "anywhere"}}
		}
		snap.Facts.CollectorReports = map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		}
		return snap, host
	}

	for _, tc := range []struct {
		name    string
		service string
		port    int
		process string
	}{
		{"openssh alias", "openssh-server", 22, "sshd"},
		{"mariadb alias", "mariadb", 3306, "mariadbd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap, host := publicSnapshot(
				[]models.ListeningSocket{{Protocol: "tcp", Port: tc.port, Process: tc.process, Public: true}},
				models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
				fmt.Sprintf("%d", tc.port),
			)
			finding := graphTestFinding("f_alias", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, tc.service, 0)
			finding.CVEIDs = []string{"CVE-2026-4000"}
			finding.Evidence["package"] = tc.service
			explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: now})
			path, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathInternetCVE)
			if !ok || path.Title != fmt.Sprintf("Internet-exposed %s is vulnerable to CVE-2026-4000", tc.service) {
				t.Fatalf("alias path = %+v, ok=%t", explanation.AttackPaths, ok)
			}
			entry, _ := graphNodeByKind(path, models.GraphNodeInternet)
			if entry.Label != "Internet" || entry.Metadata["exposure_scope"] != ExposureScopePublicHostIP {
				t.Fatalf("alias entry node = %+v", entry)
			}
		})
	}

	t.Run("loaded library linkage and port evidence filter", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Host.IPs = []string{"203.0.113.10"}
		facts.Firewall = models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
		}
		snap := &models.Snapshot{ID: "snap_graph_loaded", Facts: facts}
		host := graphTestHost("host_graph_loaded", "web1", nil)
		finding := graphTestFinding("f_loaded", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
		finding.CVEIDs = []string{"CVE-2026-5000"}
		finding.Evidence["package"] = "openssl"
		finding.Evidence["version"] = "3.0.13"
		finding.Evidence["arch"] = "amd64"
		finding.Evidence["exposed"] = true
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		path, ok := graphPathByKind(paths, models.AttackPathInternetCVE)
		if !ok {
			t.Fatalf("missing loaded library CVE path: %+v", paths)
		}
		port, ok := graphNodeByKind(path, models.GraphNodePort)
		if !ok || port.ID != "port:tcp/443" {
			t.Fatalf("loaded library port node = %+v", port)
		}
		mismatched := finding
		mismatched.ID = "f_loaded_mismatch"
		mismatched.Fingerprint = "f_loaded_mismatch"
		mismatched.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true, "port": 8443}
		mismatchPaths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{mismatched}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(mismatchPaths) != 0 {
			t.Fatalf("port-filtered mismatch produced paths: %+v", mismatchPaths)
		}
	})

	t.Run("evidence socket filters are honored", func(t *testing.T) {
		snap, host := publicSnapshot(
			[]models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, PID: 101, Process: "nginx", Public: true},
			},
			models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", From: "anywhere"},
				},
			},
			"443",
		)
		finding := graphTestFinding("f_ev", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 0)
		finding.CVEIDs = []string{"CVE-2026-6100"}
		finding.Evidence = map[string]any{
			"package": "nginx", "version": "1.0", "arch": "amd64", "exposed": true,
			"port": 8443, "protocol": "tcp", "bind_address": "0.0.0.0", "pid": 101, "process": "nginx",
		}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		path, ok := graphPathByKind(paths, models.AttackPathInternetCVE)
		if !ok {
			t.Fatalf("missing evidence-filtered path: %+v", paths)
		}
		if port, ok := graphNodeByKind(path, models.GraphNodePort); !ok || port.ID != "port:tcp/8443" {
			t.Fatalf("evidence-filtered port node = %+v, want tcp/8443", port)
		}
		for _, mutate := range []func(map[string]any){
			func(e map[string]any) { e["protocol"] = "udp" },
			func(e map[string]any) { e["bind_address"] = "10.0.0.5" },
			func(e map[string]any) { e["pid"] = 999 },
			func(e map[string]any) { e["process"] = "other" },
		} {
			bad := finding
			bad.ID = "f_ev_bad"
			bad.Fingerprint = "f_ev_bad"
			bad.Evidence = map[string]any{}
			for k, v := range finding.Evidence {
				bad.Evidence[k] = v
			}
			mutate(bad.Evidence)
			badPaths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{bad}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
			if len(badPaths) != 0 {
				t.Fatalf("mismatched evidence filter produced paths: %+v", badPaths)
			}
		}
	})

	t.Run("single group keeps service dedupe key", func(t *testing.T) {
		snap, host := publicSnapshot(
			[]models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "openssl", Public: true}},
			models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			"443",
		)
		finding := graphTestFinding("f_single", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 443)
		finding.CVEIDs = []string{"CVE-2026-6200"}
		finding.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 1 {
			t.Fatalf("single path = %+v", paths)
		}
		wantID := "ap_" + Fingerprint(host.ID, models.AttackPathInternetCVE, "openssl")[:16]
		if paths[0].ID != wantID {
			t.Fatalf("single group path id = %s, want stable %s", paths[0].ID, wantID)
		}
	})

	t.Run("multi socket paths stay separate", func(t *testing.T) {
		snap, host := publicSnapshot(
			[]models.ListeningSocket{
				{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
				{Protocol: "tcp", Port: 8443, Process: "nginx", Public: true},
			},
			models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", From: "anywhere"},
				},
			},
			"443",
		)
		f1 := graphTestFinding("f_sock1", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 443)
		f1.CVEIDs = []string{"CVE-2026-6301"}
		f1.Evidence = map[string]any{"package": "nginx", "version": "1.0", "arch": "amd64", "exposed": true}
		f2 := graphTestFinding("f_sock2", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 8443)
		f2.CVEIDs = []string{"CVE-2026-6302"}
		f2.Evidence = map[string]any{"package": "nginx", "version": "1.0", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 2 || paths[0].ID == paths[1].ID {
			t.Fatalf("multi-socket paths = %+v, want two distinct paths", paths)
		}
	})

	t.Run("multi version paths stay separate", func(t *testing.T) {
		snap, host := publicSnapshot(
			[]models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "openssl", Public: true}},
			models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			"443",
		)
		f1 := graphTestFinding("f_1", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 443)
		f1.CVEIDs = []string{"CVE-2026-6001"}
		f1.Evidence = map[string]any{"package": "openssl", "version": "3.0.12", "arch": "amd64", "exposed": true}
		f2 := graphTestFinding("f_2", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 443)
		f2.CVEIDs = []string{"CVE-2026-6002"}
		f2.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		cvePaths := 0
		ids := map[string]struct{}{}
		for _, path := range paths {
			if path.Kind != models.AttackPathInternetCVE {
				continue
			}
			cvePaths++
			ids[path.ID] = struct{}{}
		}
		if cvePaths != 2 || len(ids) != 2 {
			t.Fatalf("multi-version paths = %d ids=%v, want 2 distinct paths: %+v", cvePaths, ids, paths)
		}
	})
}

func TestGraphLoadedOnlyBlockedStaleAndFirewallPaths(t *testing.T) {
	now := graphTestNow()
	fakeHost := graphTestHost("host_path_edges", "web1", nil)

	t.Run("loaded only and blocked listener produce no internet path", func(t *testing.T) {
		for _, blocked := range []bool{false, true} {
			facts := loadedSocketFacts(now)
			if blocked {
				facts.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
			} else {
				facts.Ports = nil
			}
			snap := &models.Snapshot{ID: "snap_no_path", Facts: facts}
			finding := graphTestFinding("f_np", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
			finding.CVEIDs = []string{"CVE-2026-7000"}
			finding.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
			paths := BuildAttackPaths("ws", []GraphHostInput{{Host: fakeHost, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
			if len(paths) != 0 {
				t.Fatalf("blocked=%t paths = %+v, want none", blocked, paths)
			}
		}
	})

	t.Run("stale observed listener classifies scope and empty ports never synthesize exposure", func(t *testing.T) {
		build := func(ips []string, withRaw bool, ports []models.ListeningSocket) models.AttackPath {
			snap := graphTestSnapshot("snap_stale_scope", ports, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"})
			snap.Facts.Host.IPs = ips
			setGraphStaleOwner(snap)
			if !withRaw {
				delete(snap.Facts.CollectorReports, "firewall")
			}
			finding := graphTestFinding("f_stale", RuleServiceNeedsRestart, models.CategoryExposure, models.SeverityHigh, "nginx", 443)
			finding.Evidence["pids"] = []int{10}
			finding.Evidence["public_exposed"] = true
			finding.Evidence["deleted_libs"] = []string{"/usr/lib/libssl.so.3"}
			explanation := BuildHostRiskExplanation(GraphHostInput{Host: fakeHost, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: now})
			if len(explanation.AttackPaths) != 1 {
				t.Fatalf("stale paths = %+v, want one", explanation.AttackPaths)
			}
			return explanation.AttackPaths[0]
		}
		observed443 := []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}}
		emptyPortsPath := build([]string{"203.0.113.10"}, true, nil)
		if entry, ok := graphNodeByKind(emptyPortsPath, models.GraphNodeInternet); ok {
			t.Fatalf("empty ports synthesized exposure entry: %+v", entry)
		}
		privatePath := build([]string{"10.0.0.5"}, true, observed443)
		if entry, ok := graphNodeByKind(privatePath, models.GraphNodeInternet); !ok || entry.Label != "External/Network" || entry.Metadata["exposure_scope"] != ExposureScopeWildcardPrivateHostIP {
			t.Fatalf("private stale entry = %+v, want wildcard_private_host_ip External/Network", entry)
		}
		if strings.Contains(strings.ToLower(privatePath.Summary), "internet") {
			t.Fatalf("private stale summary claimed internet: %q", privatePath.Summary)
		}
		publicPath := build([]string{"203.0.113.10"}, true, observed443)
		if entry, ok := graphNodeByKind(publicPath, models.GraphNodeInternet); !ok || entry.Label != "Internet" || entry.Metadata["exposure_scope"] != ExposureScopePublicHostIP {
			t.Fatalf("public stale entry = %+v, want public_host_ip Internet", entry)
		}
		unverifiedPath := build([]string{"203.0.113.10"}, false, observed443)
		if entry, ok := graphNodeByKind(unverifiedPath, models.GraphNodeInternet); ok {
			t.Fatalf("missing firewall evidence established exposure: %+v", entry)
		}
	})

	t.Run("host level firewall path keeps lowest exposed socket", func(t *testing.T) {
		snap := graphTestSnapshot("snap_fw_path", []models.ListeningSocket{
			{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true},
			{Protocol: "tcp", Port: 2222, Process: "custom", Public: true},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		finding := graphTestFinding("f_fw", RuleFirewallInactive, models.CategoryFirewall, models.SeverityHigh, "", 0)
		explanation := BuildHostRiskExplanation(GraphHostInput{Host: fakeHost, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: now})
		path, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathExposedMisconfig)
		if !ok {
			t.Fatalf("missing firewall misconfig path: %+v", explanation.AttackPaths)
		}
		port, ok := graphNodeByKind(path, models.GraphNodePort)
		if !ok || port.ID != "port:tcp/2222" {
			t.Fatalf("firewall path port = %+v, want lowest non-mesh tcp/2222", port)
		}
	})
}

func TestGraphReachabilityTargetsCaseSensitiveVersion(t *testing.T) {
	b := newGraphBuilder(GraphHostInput{
		Host: graphTestHost("host_cs", "web1", nil),
		Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0+A", Arch: "amd64"}},
		}},
	}, GraphOptions{Now: graphTestNow()})
	candidate := func(version string) []graphCVECandidate {
		f := graphTestFinding("f", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 443)
		f.Evidence = map[string]any{"package": "openssl", "version": version}
		return []graphCVECandidate{{finding: f, service: "openssl"}}
	}
	exact := b.reachabilityTargets(candidate("1.0+A"), "openssl")
	if len(exact) != 1 || exact[0].arch != "amd64" {
		t.Fatalf("exact version targets = %+v, want amd64 arch match", exact)
	}
	mismatch := b.reachabilityTargets(candidate("1.0+a"), "openssl")
	if len(mismatch) != 1 || mismatch[0].arch != "" {
		t.Fatalf("case-mismatched version targets = %+v, want no installed arch match", mismatch)
	}
}

func TestSurfaceSkipsZeroPortHostPackageCVEAndHonestSummary(t *testing.T) {
	now := time.Now().UTC()
	snap := models.Snapshot{
		ID: "snap_surface_scope",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", ContainerName: "web", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Public: true},
			},
			Firewall: models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8080", From: "anywhere"},
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "2375", From: "anywhere"},
				},
			},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		},
	}
	findings := []models.Finding{{
		ID: "f_host_cve", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Service: "web", Evidence: map[string]any{"package": "nginx"},
	}}
	entries := ComputeAttackSurface(baseHost(), snap, findings)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2", entries)
	}
	for _, entry := range entries {
		if entry.Port == 8080 && (entry.FindingCount != 0 || len(entry.FindingIDs) != 0) {
			t.Fatalf("zero-port host package CVE linked to container socket: %+v", entry)
		}
		if entry.Port == 2375 {
			if entry.Process != "" || !strings.Contains(entry.Summary, "port-2375") {
				t.Fatalf("sensitive port summary guessed identity: %+v", entry)
			}
			if strings.Contains(strings.ToLower(entry.Summary), "docker") {
				t.Fatalf("sensitive port summary guessed docker from port alone: %+v", entry)
			}
			if !strings.Contains(entry.Summary, "exposed to the internet") {
				t.Fatalf("public sensitive port summary = %q, want internet scope", entry.Summary)
			}
		}
	}
	unverified := snap
	unverified.Facts.CollectorReports = nil
	for _, entry := range ComputeAttackSurface(baseHost(), unverified, findings) {
		if entry.Port == 2375 && strings.Contains(strings.ToLower(entry.Summary), "internet") {
			t.Fatalf("unverified summary claimed internet: %+v", entry)
		}
	}
}

func TestTriageMixedSelectorGuardsAndClientQueries(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "mixed"},
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "c1", Name: "web", Image: "nginx:1.25", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Protocol: "tcp"}},
			}}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "9.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
		}
	}
	for _, tc := range []struct {
		name string
		req  models.TriageRequest
	}{
		{"package plus service", models.TriageRequest{Package: "openssh-server", VersionLT: "10.0", Service: "nginx"}},
		{"package plus port", models.TriageRequest{Package: "openssh-server", VersionLT: "10.0", Port: 443}},
		{"package plus image", models.TriageRequest{Package: "openssh-server", VersionLT: "10.0", Image: "nginx"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := engine.Evaluate(context.Background(), tc.req, []TriageHostInput{hostInput(tc.name, baseFacts())})
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			result := resp.Hosts[0]
			if result.Verdict == models.VerdictExploitableNow {
				t.Fatalf("mixed selector promoted unrelated socket to exposed: %+v", result)
			}
			if containsString(result.Amplifiers, "public_unblocked") {
				t.Fatalf("mixed selector added public_unblocked amplifier: %+v", result)
			}
			if containsFold(result.Reasons, "exposed to the") {
				t.Fatalf("mixed selector added exposure reason: %v", result.Reasons)
			}
		})
	}

	clientCases := []struct {
		client string
		server string
		port   int
		proc   string
	}{
		{"openssh-client", "openssh-server", 22, "sshd"},
		{"postgresql-client", "postgresql-16", 5432, "postgres"},
		{"postgresql-client-16", "postgresql-16", 5432, "postgres"},
		{"redis-tools", "redis-server", 6379, "redis-server"},
		{"docker", "docker.io", 2375, "dockerd"},
	}
	for _, tc := range clientCases {
		t.Run("client "+tc.client, func(t *testing.T) {
			if packageMatches(tc.server, tc.client) {
				t.Fatalf("packageMatches(%q, %q) = true, client query must not match server", tc.server, tc.client)
			}
			facts := models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: tc.port, Process: tc.proc, Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
				Packages: []models.PackageInfo{{Name: tc.server, Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
				},
			}
			resp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: tc.client, VersionLT: "99.0"}, []TriageHostInput{hostInput("client-"+tc.client, facts)})
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			result := resp.Hosts[0]
			if result.Verdict != models.VerdictNotAffected || len(result.MatchedAssets) != 0 {
				t.Fatalf("client query substituted server package: verdict=%s assets=%+v", result.Verdict, result.MatchedAssets)
			}
		})
	}
	if !packageMatches("openssh-server", "openssh") || !packageMatches("postgresql-16", "postgresql") || !packageMatches("redis-server", "redis") {
		t.Fatal("server alias matching regressed")
	}
	for _, daemon := range []string{"docker.io", "docker-ce", "dockerd", "containerd", "runc"} {
		if packageMatches(daemon, "docker") {
			t.Fatalf("docker CLI package matched daemon package %q", daemon)
		}
	}
	if !packageMatches("docker.io", "dockerd") || !packageMatches("docker-ce", "runc") {
		t.Fatal("docker daemon alias matching regressed")
	}
}

func TestTriageMeshOnlyAndLoadedListeningPreservation(t *testing.T) {
	now := time.Now().UTC()
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	makeFacts := func(firewall models.FirewallPosture, ports []models.ListeningSocket) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "triage-loaded", IPs: []string{"203.0.113.10"}},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "nginx", Version: "1.0", Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			Ports:    ports,
			Firewall: firewall,
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
	}
	evaluate := func(t *testing.T, facts models.SnapshotFacts) models.TriageHostResult {
		t.Helper()
		resp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, []TriageHostInput{hostInput("nginx-host", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		return resp.Hosts[0]
	}

	t.Run("mesh only listener is not exposed for unrelated package", func(t *testing.T) {
		facts := makeFacts(
			models.FirewallPosture{Backend: "ufw", Active: false},
			[]models.ListeningSocket{{Protocol: "udp", Port: 41641, PID: 100, Process: "tailscaled", Public: true}},
		)
		result := evaluate(t, facts)
		if result.Verdict != models.VerdictInternalOnly {
			t.Fatalf("mesh-only verdict = %s, want internal_only (%v)", result.Verdict, result.Reasons)
		}
		if result.Reachability == nil || result.Reachability.HighestStage != models.ReachabilityStageExposed {
			t.Fatalf("mesh-only reachability = %+v, want reachability stayed exposed but did not promote verdict", result.Reachability)
		}
		if !containsFold(result.Reasons, "mesh VPN listener") {
			t.Fatalf("mesh-only reasons = %v, want mesh exclusion reason", result.Reasons)
		}
	})

	t.Run("loaded process without listener preserves running", func(t *testing.T) {
		facts := makeFacts(models.FirewallPosture{Backend: "ufw", Active: false}, nil)
		result := evaluate(t, facts)
		if result.Verdict != models.VerdictInternalOnly {
			t.Fatalf("loaded-only verdict = %s, want internal_only (%v)", result.Verdict, result.Reasons)
		}
		if result.Reachability == nil || result.Reachability.State != models.Reachable || result.Reachability.HighestStage != models.ReachabilityStageLoaded {
			t.Fatalf("loaded-only reachability = %+v, want reachable/loaded", result.Reachability)
		}
		if containsFold(result.Reasons, "no owning process") {
			t.Fatalf("loaded-only result treated process as stopped: %v", result.Reasons)
		}
	})

	t.Run("blocked listener preserves listening without exposure", func(t *testing.T) {
		facts := makeFacts(
			models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			[]models.ListeningSocket{{Protocol: "tcp", Port: 8443, PID: 100, Process: "nginx", Public: true}},
		)
		result := evaluate(t, facts)
		if result.Verdict != models.VerdictInternalOnly {
			t.Fatalf("blocked listener verdict = %s, want internal_only (%v)", result.Verdict, result.Reasons)
		}
		if result.Reachability == nil || result.Reachability.HighestStage != models.ReachabilityStageListening {
			t.Fatalf("blocked listener reachability = %+v, want listening", result.Reachability)
		}
	})
}

func TestTriageHonestExposureScopeReasons(t *testing.T) {
	now := time.Now().UTC()
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	evaluate := func(t *testing.T, ips []string) models.TriageHostResult {
		t.Helper()
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "scope-host", IPs: ips},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			},
		}
		resp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, []TriageHostInput{hostInput("scope", facts)})
		if err != nil {
			t.Fatalf("Evaluate error: %v", err)
		}
		return resp.Hosts[0]
	}
	public := evaluate(t, []string{"203.0.113.10"})
	if public.Verdict != models.VerdictExploitableNow {
		t.Fatalf("public verdict = %s, want exploitable_now (%v)", public.Verdict, public.Reasons)
	}
	if !containsFold(public.Reasons, "exposed to the internet") || !containsFold(public.Reasons, "upstream cloud security groups or network routers are not observable") {
		t.Fatalf("public reasons = %v, want honest internet scope caveat", public.Reasons)
	}
	private := evaluate(t, []string{"10.0.0.5"})
	if private.Verdict != models.VerdictExploitableNow {
		t.Fatalf("cloud-NAT verdict = %s, want exploitable_now (%v)", private.Verdict, private.Reasons)
	}
	if containsFold(private.Reasons, "exposed to the internet") {
		t.Fatalf("cloud-NAT reasons claimed internet exposure: %v", private.Reasons)
	}
	if !containsFold(private.Reasons, "wildcard_private_host_ip") {
		t.Fatalf("cloud-NAT reasons = %v, want wildcard_private_host_ip scope", private.Reasons)
	}
}

func TestSurfaceFindingIdentityRejectsUnrelatedListeners(t *testing.T) {
	socket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd"}
	base := models.Finding{
		Category: models.CategoryExposure,
		RuleID:   RuleExposureSensitive,
		Port:     2375,
		Service:  "dockerd",
		Evidence: map[string]any{
			"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd",
		},
	}
	if !findingMatchesSocketIdentity(base, socket, FirewallStatusExposed) {
		t.Fatal("matching finding identity was rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"protocol", func(e map[string]any) { e["protocol"] = "udp" }},
		{"bind", func(e map[string]any) { e["bind_address"] = "10.0.0.5" }},
		{"pid", func(e map[string]any) { e["pid"] = 200 }},
		{"process", func(e map[string]any) { e["process"] = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := base
			finding.Evidence = map[string]any{}
			for k, v := range base.Evidence {
				finding.Evidence[k] = v
			}
			tc.mutate(finding.Evidence)
			if findingMatchesSocketIdentity(finding, socket, FirewallStatusExposed) {
				t.Fatalf("mismatched %s identity matched socket", tc.name)
			}
		})
	}

	now := time.Now().UTC()
	snap := models.Snapshot{ID: "snap_surface_identity", Facts: models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd", Public: true},
			{Protocol: "udp", BindAddress: "10.0.0.5", Port: 2375, PID: 200, Process: "other", Public: true},
			{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 2375, PID: 300, Process: "other", Public: true},
		},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}}
	finding := base
	finding.ID = "f_surface_identity"
	finding.Status = models.FindingStatusOpen
	finding.Severity = models.SeverityCritical
	entries := ComputeAttackSurface(baseHost(), snap, []models.Finding{finding})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	for _, entry := range entries {
		wantMatch := entry.Protocol == "tcp" && entry.BindAddress == "0.0.0.0" && entry.PID == 100
		if wantMatch {
			if entry.FindingCount != 1 || !containsString(entry.FindingIDs, finding.ID) {
				t.Fatalf("matching listener missed finding: %+v", entry)
			}
			continue
		}
		if entry.FindingCount != 0 || len(entry.FindingIDs) != 0 {
			t.Fatalf("unrelated listener inherited finding: %+v", entry)
		}
	}
}

func TestClientToolPackageNotMarkedRunningByDaemonProcess(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssh-client@8.9": {{
			ID: "CVE-2026-9500", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9500"},
		}},
	}}
	facts := models.SnapshotFacts{
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		Packages: []models.PackageInfo{{Name: "openssh-client", Version: "8.9", Arch: "amd64", Ecosystem: "Ubuntu"}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_client_running", Facts: facts}, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if evidenceBool(cve.Evidence, "running") {
		t.Fatalf("client package marked running from sshd process: %+v", cve.Evidence)
	}
	if evidenceBool(cve.Evidence, "exposed") {
		t.Fatalf("client package marked exposed from sshd listener: %+v", cve.Evidence)
	}
	assertNoRule(t, result.Findings, RuleToxicPublicService)
}

func TestContainerOwnedListenerHostPackageParity(t *testing.T) {
	now := time.Now().UTC()
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"nginx@1.0": {{
			ID: "CVE-2026-1001", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-1001"},
		}},
	}}
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		Processes: []models.ProcessInfo{{PID: 100, Comm: "nginx", Args: "-g daemon off;"}},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "web1234567890", Name: "web", Image: "nginx:1.25", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80, Protocol: "tcp"}},
			}},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 200, Process: "nginx", Public: true},
		},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	snap := models.Snapshot{ID: "snap_container_exposure_parity", Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if evidenceBool(cve.Evidence, "exposed") {
		t.Fatalf("host package inherited container-owned listener: %+v", cve.Evidence)
	}
	assertNoRule(t, result.Findings, RuleToxicPublicService)

	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: baseHost(), Snapshot: &snap, Findings: result.Findings}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	for _, path := range paths {
		if path.Kind == models.AttackPathInternetCVE {
			t.Fatalf("graph built host CVE path on container-owned listener: %+v", path)
		}
	}

	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, []TriageHostInput{{Host: baseHost(), Snapshot: &snap}})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if response.Hosts[0].Verdict != models.VerdictInternalOnly {
		t.Fatalf("triage verdict = %s, want internal_only (%v)", response.Hosts[0].Verdict, response.Hosts[0].Reasons)
	}
}

func TestGraphSeparatesServicePackageAndObservedListener(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_service_pkg", "web1", nil)

	t.Run("direct container binding uses service", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{IPs: []string{"203.0.113.10"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "web1234567890", Name: "web", Image: "nginx:1.25", State: "running",
				}},
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 200,
				Process: "docker-proxy", ContainerName: "web", ContainerID: "web1234567890", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_service_container", Facts: facts}
		finding := graphTestFinding("f_service_container", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "web", 0)
		finding.CVEIDs = []string{"CVE-2026-2001"}
		finding.Evidence = map[string]any{"package": "nginx", "container": "web", "version": "1.0", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 1 {
			t.Fatalf("paths = %+v, want one container path", paths)
		}
		path := paths[0]
		if path.Title != "Network-exposed web is vulnerable to CVE-2026-2001" {
			t.Fatalf("title = %q", path.Title)
		}
		if path.Summary != "web1 exposes web on tcp/8080 (exposure scope: unverified_firewall) and depends on package nginx" {
			t.Fatalf("summary = %q", path.Summary)
		}
		packageNode, ok := graphNodeByKind(path, models.GraphNodePackage)
		if !ok || packageNode.ID != "package:nginx" {
			t.Fatalf("package node = %+v, want package:nginx", packageNode)
		}
		containerNode, ok := graphNodeByKind(path, models.GraphNodeContainer)
		if !ok || containerNode.ID != "container:web" {
			t.Fatalf("container node = %+v, want container:web", containerNode)
		}
	})

	t.Run("package does not bind unrelated host service", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{IPs: []string{"203.0.113.10"}},
			Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64"}},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_service_mismatch", Facts: facts}
		finding := graphTestFinding("f_service_mismatch", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "redis-server", 0)
		finding.CVEIDs = []string{"CVE-2026-2002"}
		finding.Evidence = map[string]any{"package": "nginx", "version": "1.0", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 0 {
			t.Fatalf("unrelated service bound package socket: %+v", paths)
		}
	})

	t.Run("library linkage uses package node and observed listener", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Host.IPs = []string{"203.0.113.10"}
		facts.Firewall = models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
		}
		snap := &models.Snapshot{ID: "snap_service_lib", Facts: facts}
		finding := graphTestFinding("f_service_lib", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "web", 0)
		finding.CVEIDs = []string{"CVE-2026-2003"}
		finding.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 1 {
			t.Fatalf("paths = %+v, want one library path", paths)
		}
		path := paths[0]
		if path.Title != "Internet-exposed nginx loads vulnerable openssl (1 known vulnerabilities)" {
			t.Fatalf("title = %q", path.Title)
		}
		if path.Summary != "web1 reaches nginx on tcp/443 and depends on package openssl" {
			t.Fatalf("summary = %q", path.Summary)
		}
		packageNode, ok := graphNodeByKind(path, models.GraphNodePackage)
		if !ok || packageNode.ID != "package:openssl" {
			t.Fatalf("package node = %+v, want package:openssl", packageNode)
		}
		serviceNode, ok := graphNodeByKind(path, models.GraphNodeService)
		if !ok || serviceNode.ID != "service:nginx" {
			t.Fatalf("service node = %+v, want service:nginx", serviceNode)
		}
	})
}

func TestContainerForSocketExplicitOwnershipAndAddressFamily(t *testing.T) {
	web := models.DockerContainer{
		ID: "web1234567890abcdef", Name: "web",
		Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 8080, Protocol: "tcp"}},
	}
	other := models.DockerContainer{ID: "other1234567890abcdef", Name: "other"}
	ipv6Other := models.ListeningSocket{
		Protocol: "tcp", BindAddress: "::", Port: 8080,
		ContainerName: "other", ContainerID: "other1234567890abcdef", Public: true,
	}
	for _, tc := range []struct {
		name       string
		containers []models.DockerContainer
	}{
		{"web first", []models.DockerContainer{web, other}},
		{"other first", []models.DockerContainer{other, web}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := newSnapshotIndex(models.SnapshotFacts{Docker: models.DockerPosture{Containers: tc.containers}}, false)
			got, ok := containerForSocket(ipv6Other, tc.containers)
			if !ok || got.Name != "other" {
				t.Fatalf("containerForSocket = (%+v, %t), want other", got, ok)
			}
			got, ok = idx.containerForSocket(ipv6Other)
			if !ok || got.Name != "other" {
				t.Fatalf("index containerForSocket = (%+v, %t), want other", got, ok)
			}
			unattributed := models.ListeningSocket{Protocol: "tcp", BindAddress: "::", Port: 8080, Public: true}
			if got, ok := containerForSocket(unattributed, tc.containers); ok {
				t.Fatalf("ipv4 published binding matched ipv6 socket: %+v", got)
			}
			if got, ok := idx.containerForSocket(unattributed); ok {
				t.Fatalf("index ipv4 published binding matched ipv6 socket: %+v", got)
			}
			ipv4 := unattributed
			ipv4.BindAddress = "0.0.0.0"
			if got, ok := containerForSocket(ipv4, tc.containers); !ok || got.Name != "web" {
				t.Fatalf("ipv4 published binding did not match ipv4 socket: (%+v, %t)", got, ok)
			}
		})
	}

	conflict := models.ListeningSocket{
		Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080,
		ContainerName: "other", ContainerID: "web1234567890abcdef", Public: true,
	}
	conflictIdx := newSnapshotIndex(models.SnapshotFacts{Docker: models.DockerPosture{Containers: []models.DockerContainer{web, other}}}, false)
	if got, ok := containerForSocket(conflict, []models.DockerContainer{web, other}); ok {
		t.Fatalf("conflicting explicit identity resolved: %+v", got)
	}
	if got, ok := conflictIdx.containerForSocket(conflict); ok {
		t.Fatalf("index conflicting explicit identity resolved: %+v", got)
	}

	ambiguous := []models.DockerContainer{
		{ID: "abcdef111111", Name: "one"},
		{ID: "abcdef222222", Name: "two"},
	}
	socketAmbiguous := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9000, ContainerID: "abcdef", Public: true}
	ambiguousIdx := newSnapshotIndex(models.SnapshotFacts{Docker: models.DockerPosture{Containers: ambiguous}}, false)
	if got, ok := containerForSocket(socketAmbiguous, ambiguous); ok {
		t.Fatalf("ambiguous short id prefix resolved: %+v", got)
	}
	if got, ok := ambiguousIdx.containerForSocket(socketAmbiguous); ok {
		t.Fatalf("index ambiguous short id prefix resolved: %+v", got)
	}
	shortSocket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9000, ContainerID: "abc", Public: true}
	if got, ok := containerForSocket(shortSocket, ambiguous); ok {
		t.Fatalf("too-short id prefix resolved: %+v", got)
	}
	uniqueSocket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9000, ContainerID: "abcdef2", Public: true}
	if got, ok := containerForSocket(uniqueSocket, ambiguous); !ok || got.Name != "two" {
		t.Fatalf("unambiguous id prefix = (%+v, %t), want two", got, ok)
	}

	if hostIPMatchesSocket("0.0.0.0", models.ListeningSocket{BindAddress: "::"}) {
		t.Fatal("ipv4 wildcard matched ipv6 socket")
	}
	if hostIPMatchesSocket("::", models.ListeningSocket{BindAddress: "0.0.0.0"}) {
		t.Fatal("ipv6 wildcard matched ipv4 socket")
	}
	if !hostIPMatchesSocket("", models.ListeningSocket{BindAddress: "::"}) {
		t.Fatal("empty host ip should match any family")
	}
	if !hostIPMatchesSocket("*", models.ListeningSocket{BindAddress: "0.0.0.0"}) {
		t.Fatal("star host ip should match any family")
	}
}

func TestGraphContainerPathReachabilityDoesNotInheritHostState(t *testing.T) {
	now := graphTestNow()
	facts := loadedSocketFacts(now)
	facts.Host.IPs = []string{"203.0.113.10"}
	facts.Firewall = models.FirewallPosture{
		Backend: "ufw", Active: true, DefaultInbound: "deny",
		Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "80", From: "anywhere"}},
	}
	facts.Docker = models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{{
			ID: "web1234567890", Name: "web", Image: "nginx:1.25", State: "running",
			Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80, Protocol: "tcp"}},
		}},
	}
	facts.Ports = append(facts.Ports, models.ListeningSocket{
		Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 200,
		Process: "nginx", ContainerName: "web", ContainerID: "web1234567890", Public: true,
	})
	snap := &models.Snapshot{ID: "snap_container_reach", Facts: facts}
	host := graphTestHost("host_container_reach", "web1", nil)
	finding := graphTestFinding("f_container_reach", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "web", 0)
	finding.CVEIDs = []string{"CVE-2026-4001"}
	finding.Evidence = map[string]any{"package": "openssl", "container": "web", "version": "3.0.13", "arch": "amd64", "exposed": true}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 1 {
		t.Fatalf("paths = %+v, want one container path", paths)
	}
	path := paths[0]
	port, ok := graphNodeByKind(path, models.GraphNodePort)
	if !ok || port.ID != "port:tcp/80" {
		t.Fatalf("port node = %+v, want port:tcp/80", port)
	}
	if path.Reachability == nil {
		t.Fatal("container path missing reachability decision")
	}
	decision := path.Reachability
	if decision.State != models.Unknown || decision.HighestStage != models.ReachabilityStagePresent ||
		len(decision.Reasons) != 1 || decision.Reasons[0] != "container_workload_scope_unsupported" ||
		len(decision.EvidenceHashes) != 0 {
		t.Fatalf("container reachability = %+v, want unsupported unknown/present without host evidence", decision)
	}
	packageNode, ok := graphNodeByKind(path, models.GraphNodePackage)
	if !ok || packageNode.ID != "package:openssl" || packageNode.Metadata["reachability"] != string(models.Unknown) {
		t.Fatalf("package node = %+v, want package:openssl unknown reachability", packageNode)
	}
}

func TestFindingEvidenceIncludesListenerIdentity(t *testing.T) {
	now := time.Now().UTC()
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100,
			Process: "docker-proxy", ContainerName: "web", ContainerID: "web1234567890", Public: true,
		}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}
	result := analyzeSingleFinding(t, facts, models.DefaultPolicy("ws_1"))
	finding := mustRule(t, result.Findings, RuleExposureSensitive)
	if int(graphEvidenceNumber(finding.Evidence, "pid")) != 100 || finding.Evidence["container"] != "web" || finding.Evidence["container_id"] != "web1234567890" {
		t.Fatalf("exposure evidence = %+v, want pid/container/container_id", finding.Evidence)
	}
	want := Fingerprint(baseHost().ID, RuleExposureSensitive, "port", "2375", "tcp")
	if finding.Fingerprint != want {
		t.Fatalf("fingerprint = %s, want %s", finding.Fingerprint, want)
	}
}

func TestAnalyzerGeneratedIPv4FindingRejectsIPv6Listener(t *testing.T) {
	now := time.Now().UTC()
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "edge", IPs: []string{"203.0.113.10"}},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd", Public: true},
			{Protocol: "tcp", BindAddress: "::", Port: 2375, PID: 200, Process: "other", Public: true},
		},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}
	snap := models.Snapshot{ID: "snap_f5_family", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	finding := mustRule(t, result.Findings, RuleExposureSensitive)
	if int(graphEvidenceNumber(finding.Evidence, "pid")) != 100 || finding.Evidence["bind_address"] != "0.0.0.0" {
		t.Fatalf("sensitive finding evidence = %+v, want ipv4 pid 100", finding.Evidence)
	}
	entries := ComputeAttackSurface(baseHost(), snap, result.Findings)
	for _, entry := range entries {
		if entry.Port != 2375 {
			continue
		}
		switch entry.BindAddress {
		case "0.0.0.0":
			if !containsString(entry.FindingIDs, finding.ID) {
				t.Fatalf("ipv4 listener missed finding: %+v", entry)
			}
		case "::":
			if containsString(entry.FindingIDs, finding.ID) {
				t.Fatalf("ipv6 listener inherited ipv4 finding: %+v", entry)
			}
		}
	}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: baseHost(), Snapshot: &snap, Findings: result.Findings}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	sensitivePaths := 0
	for _, path := range paths {
		if !containsString(path.FindingIDs, finding.ID) {
			continue
		}
		sensitivePaths++
		port, ok := graphNodeByKind(path, models.GraphNodePort)
		if !ok || port.Metadata["bind_address"] != "0.0.0.0" {
			t.Fatalf("graph sensitive path port = %+v, want ipv4 listener", port)
		}
	}
	if sensitivePaths != 1 {
		t.Fatalf("paths = %+v, want one sensitive path", paths)
	}
}

func TestGraphSensitiveVectorsPreserveDistinctSockets(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_sensitive_sockets", "web1", nil)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd", Public: true},
			{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 2375, PID: 200, Process: "other", Public: true},
		},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	snap := &models.Snapshot{ID: "snap_sensitive_sockets", Facts: facts}
	f1 := graphTestFinding("f_sensitive_v4", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "dockerd", 2375)
	f1.Evidence = map[string]any{"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd"}
	f2 := graphTestFinding("f_sensitive_priv", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "other", 2375)
	f2.Evidence = map[string]any{"protocol": "tcp", "bind_address": "10.0.0.5", "pid": 200, "process": "other"}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 2 || paths[0].ID == paths[1].ID {
		t.Fatalf("paths = %+v, want two distinct sensitive paths", paths)
	}
	byFinding := map[string]string{}
	for _, path := range paths {
		if len(path.FindingIDs) != 1 {
			t.Fatalf("path findings = %v, want one", path.FindingIDs)
		}
		port, ok := graphNodeByKind(path, models.GraphNodePort)
		if !ok {
			t.Fatalf("path missing port node: %+v", path)
		}
		byFinding[path.FindingIDs[0]], _ = port.Metadata["bind_address"].(string)
	}
	if byFinding["f_sensitive_v4"] != "0.0.0.0" || byFinding["f_sensitive_priv"] != "10.0.0.5" {
		t.Fatalf("sensitive path bindings = %v", byFinding)
	}
}

func TestGraphSensitiveVectorEnforcesContainerIdentity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_sensitive_ctr", "web1", nil)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "web1234567890", Name: "web", Image: "redis:7", State: "running",
			}},
		},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd",
			ContainerName: "web", ContainerID: "web1234567890", Public: true,
		}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	snap := &models.Snapshot{ID: "snap_sensitive_ctr", Facts: facts}
	finding := graphTestFinding("f_sensitive_ctr", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "dockerd", 2375)
	finding.Evidence = map[string]any{
		"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd",
		"container": "other", "container_id": "other1234567890",
	}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 0 {
		t.Fatalf("container-mismatched sensitive finding produced paths: %+v", paths)
	}
	finding.Evidence["container"] = "web"
	finding.Evidence["container_id"] = "web1234567890"
	paths = BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 1 {
		t.Fatalf("matching container sensitive finding paths = %+v, want one", paths)
	}
}

func TestSurfaceCategoryCVEIdentityEnforced(t *testing.T) {
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "web1234567890", Name: "web", Image: "nginx:1.25", State: "running",
			}},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 100, Process: "nginx", Public: true},
			{Protocol: "tcp", BindAddress: "::", Port: 8080, PID: 100, Process: "nginx", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 100, Process: "nginx", ContainerName: "web", ContainerID: "web1234567890", Public: true},
		},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
	}
	snap := models.Snapshot{ID: "snap_surface_cve_identity", Facts: facts}
	finding := models.Finding{
		ID: "f_cve_identity", Category: models.CategoryCVE, RuleID: RuleCVEPackage,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Port: 8080, Service: "nginx",
		Evidence: map[string]any{
			"package": "nginx", "protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100,
			"process": "nginx", "container": "web", "container_id": "web1234567890",
		},
	}
	entries := ComputeAttackSurface(baseHost(), snap, []models.Finding{finding})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	for _, entry := range entries {
		if entry.ContainerName == "web" {
			if entry.FindingCount != 1 || !containsString(entry.FindingIDs, finding.ID) {
				t.Fatalf("matching container entry missed finding: %+v", entry)
			}
			continue
		}
		if entry.FindingCount != 0 || len(entry.FindingIDs) != 0 {
			t.Fatalf("unrelated entry inherited CVE finding: %+v", entry)
		}
	}
}

func TestGraphTLSTargetIdentityAndPortRejection(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_tls_targets", "web1", nil)

	t.Run("file certificate with zero port produces no path", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{IPs: []string{"203.0.113.10"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_tls_file", Facts: facts}
		finding := graphTestFinding("f_tls_file", RuleTLSLegacyProtocol, models.CategoryTLS, models.SeverityHigh, "/etc/ssl/cert.pem", 0)
		finding.Evidence = map[string]any{"target": "/etc/ssl/cert.pem", "tls_version": "TLS 1.0", "source": "file"}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 0 {
			t.Fatalf("file cert produced paths: %+v", paths)
		}
	})

	t.Run("distinct targets stay separate", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{IPs: []string{"203.0.113.10"}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_tls_targets", Facts: facts}
		f1 := graphTestFinding("f_tls_a", RuleTLSLegacyProtocol, models.CategoryTLS, models.SeverityHigh, "a.test:443", 0)
		f1.Evidence = map[string]any{"target": "a.test:443", "tls_version": "TLS 1.0", "source": "probe"}
		f2 := graphTestFinding("f_tls_b", RuleTLSLegacyProtocol, models.CategoryTLS, models.SeverityHigh, "b.test:443", 0)
		f2.Evidence = map[string]any{"target": "b.test:443", "tls_version": "TLS 1.0", "source": "probe"}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 2 || paths[0].ID == paths[1].ID {
			t.Fatalf("paths = %+v, want two distinct TLS paths", paths)
		}
		titles := map[string]string{}
		for _, path := range paths {
			if len(path.FindingIDs) != 1 {
				t.Fatalf("path findings = %v, want one", path.FindingIDs)
			}
			titles[path.FindingIDs[0]] = path.Title
		}
		if titles["f_tls_a"] != "Network-exposed TLS weakness on a.test:443" || titles["f_tls_b"] != "Network-exposed TLS weakness on b.test:443" {
			t.Fatalf("tls titles = %v", titles)
		}
	})
}

func TestSurfaceFindingIdentityRejectsMissingListenerAttributes(t *testing.T) {
	finding := models.Finding{
		Category: models.CategoryExposure,
		RuleID:   RuleExposureSensitive,
		Port:     2375,
		Service:  "dockerd",
		Evidence: map[string]any{
			"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd",
		},
	}
	base := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd"}
	if !socketMatchesFindingEvidence(finding, base) {
		t.Fatal("complete listener identity was rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*models.ListeningSocket)
	}{
		{"missing protocol", func(s *models.ListeningSocket) { s.Protocol = "" }},
		{"missing bind address", func(s *models.ListeningSocket) { s.BindAddress = "" }},
		{"missing pid", func(s *models.ListeningSocket) { s.PID = 0 }},
		{"missing process", func(s *models.ListeningSocket) { s.Process = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := base
			tc.mutate(&socket)
			if socketMatchesFindingEvidence(finding, socket) {
				t.Fatalf("missing %s matched recorded identity", tc.name)
			}
		})
	}
	containerFinding := models.Finding{
		Category: models.CategoryExposure,
		Port:     8080,
		Evidence: map[string]any{"container": "web", "container_id": "web1234567890"},
	}
	if socketMatchesFindingEvidence(containerFinding, models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080}) {
		t.Fatal("socket without container identity matched container evidence")
	}
}

func TestSurfaceEffectivePortAndContainerScope(t *testing.T) {
	t.Run("real analyzer zero-port package CVE indexed by evidence port", func(t *testing.T) {
		fake := &fakeOSV{vulns: map[string][]Vulnerability{
			"nginx@1.0": {{ID: "CVE-2026-9401", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9401"}}},
		}}
		facts := models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "nginx"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true}},
			Firewall:  models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := models.Snapshot{ID: "snap_real_cve_surface", Facts: facts}
		policy := models.DefaultPolicy("ws_1")
		policy.EnableOSV = true
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		cve := mustRule(t, result.Findings, RuleCVEPackage)
		if cve.Port != 0 || int(graphEvidenceNumber(cve.Evidence, "port")) != 443 {
			t.Fatalf("analyzer CVE port/evidence = %d/%v, want zero finding port and evidence 443", cve.Port, cve.Evidence["port"])
		}
		found := false
		for _, entry := range ComputeAttackSurface(baseHost(), snap, result.Findings) {
			if entry.Port == 443 && containsString(entry.FindingIDs, cve.ID) {
				found = true
			}
		}
		if !found {
			t.Fatalf("verified zero-port host CVE missing from port 443 surface entry: %+v", result.Findings)
		}
	})

	t.Run("container CVE constrained to port does not leak to other container port", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running",
				}},
			},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "web1234567890"},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "web1234567890"},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := models.Snapshot{ID: "snap_ctr_port", Facts: facts}
		finding := models.Finding{
			ID: "f_ctr_443", Category: models.CategoryCVE, RuleID: RuleCVEPackage,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Service: "web",
			Evidence: map[string]any{
				"package": "nginx", "container": "web", "container_id": "web1234567890", "port": 443, "protocol": "tcp",
			},
		}
		for _, entry := range ComputeAttackSurface(baseHost(), snap, []models.Finding{finding}) {
			switch entry.Port {
			case 443:
				if !containsString(entry.FindingIDs, finding.ID) {
					t.Fatalf("constrained container CVE missing from port 443: %+v", entry)
				}
			case 8443:
				if containsString(entry.FindingIDs, finding.ID) {
					t.Fatalf("constrained container CVE leaked to port 8443: %+v", entry)
				}
			}
		}
	})

	t.Run("host toxic public service does not attach to container socket", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running",
				}},
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true,
				ContainerName: "web", ContainerID: "web1234567890",
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := models.Snapshot{ID: "snap_host_toxic_ctr", Facts: facts}
		finding := models.Finding{
			ID: "f_host_toxic", Category: models.CategoryToxicCombo, RuleID: RuleToxicPublicService,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Service: "nginx", Port: 8080,
			Evidence: map[string]any{"package": "nginx", "port": 8080, "protocol": "tcp", "process": "nginx", "exposed": true},
		}
		for _, entry := range ComputeAttackSurface(baseHost(), snap, []models.Finding{finding}) {
			if entry.Port == 8080 && (entry.FindingCount != 0 || len(entry.FindingIDs) != 0) {
				t.Fatalf("host toxic finding attached to container socket: %+v", entry)
			}
		}
	})

	t.Run("ambiguous container identity rejected by surface", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{
					{ID: "abcdef111111", Name: "one", Image: "nginx:1", State: "running"},
					{ID: "abcdef222222", Name: "two", Image: "nginx:1", State: "running"},
				},
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true,
				ContainerID: "abcdef", ContainerName: "one",
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := models.Snapshot{ID: "snap_surface_ambiguous", Facts: facts}
		finding := models.Finding{
			ID: "f_ambiguous_ctr", Category: models.CategoryCVE, RuleID: RuleCVEPackage,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Service: "nginx", Port: 8080,
			Evidence: map[string]any{
				"package": "nginx", "container": "one", "container_id": "abcdef111111", "protocol": "tcp",
			},
		}
		for _, entry := range ComputeAttackSurface(baseHost(), snap, []models.Finding{finding}) {
			if entry.Port != 8080 {
				continue
			}
			if entry.ContainerName != "" || len(entry.FindingIDs) != 0 {
				t.Fatalf("ambiguous container identity produced exposure attribution: %+v", entry)
			}
		}
	})
}

func TestFinalReviewIdentityAndDedupeRegressions(t *testing.T) {
	now := graphTestNow()

	t.Run("ambiguous finding container_id prefix rejected in surface and graph while valid-id alias works", func(t *testing.T) {
		host := graphTestHost("host_ambig_find", "web1", nil)
		snap := graphTestSnapshot("snap_ambig_find", []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "nginx", Public: true, ContainerID: "abcdef111111", ContainerName: "one-alias"},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		snap.Facts.Docker = models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{ID: "abcdef111111", Name: "one", Image: "nginx:1", State: "running"},
				{ID: "abcdef222222", Name: "two", Image: "nginx:1", State: "running"},
			},
		}
		ambigFinding := graphTestFinding("f_ambig", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "one", 8080)
		ambigFinding.CVEIDs = []string{"CVE-2026-5001"}
		ambigFinding.Evidence = map[string]any{"container_id": "abcdef", "protocol": "tcp"}

		if entries := ComputeAttackSurface(host, *snap, []models.Finding{ambigFinding}); len(entries[0].FindingIDs) != 0 {
			t.Fatalf("surface accepted ambiguous finding container_id prefix: %+v", entries[0])
		}
		if exp := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{ambigFinding}}, GraphOptions{Now: now}); len(exp.AttackPaths) != 0 {
			t.Fatalf("graph accepted ambiguous finding container_id prefix: %+v", exp.AttackPaths)
		}

		aliasFinding := graphTestFinding("f_alias", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "one", 8080)
		aliasFinding.CVEIDs = []string{"CVE-2026-5002"}
		aliasFinding.Evidence = map[string]any{"container": "one-alias", "container_id": "abcdef111111", "protocol": "tcp"}
		if entries := ComputeAttackSurface(host, *snap, []models.Finding{aliasFinding}); !containsString(entries[0].FindingIDs, aliasFinding.ID) {
			t.Fatalf("surface rejected valid-ID alias finding: %+v", entries[0])
		}
	})

	t.Run("host CVE path does not attach stale Docker weakness by service name", func(t *testing.T) {
		host := graphTestHost("host_weak", "web1", nil)
		snap := graphTestSnapshot("snap_weak", []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, Process: "nginx", Public: true},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		snap.Facts.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Arch: "amd64"}}
		hostCVE := graphTestFinding("f_host_nginx", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 80)
		hostCVE.CVEIDs = []string{"CVE-2026-5003"}
		hostCVE.Evidence = map[string]any{"package": "nginx", "version": "1.24.0", "arch": "amd64", "protocol": "tcp"}
		staleDocker := graphTestFinding("f_stale_docker", RuleDockerPrivileged, models.CategoryDocker, models.SeverityCritical, "nginx", 9443)
		staleDocker.Evidence = map[string]any{"container": "nginx", "container_id": "deadbeef9999"}

		exp := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{hostCVE, staleDocker}}, GraphOptions{Now: now})
		path, ok := graphPathByKind(exp.AttackPaths, models.AttackPathInternetCVE)
		if !ok {
			t.Fatalf("expected host nginx CVE path: %+v", exp.AttackPaths)
		}
		if containsString(path.FindingIDs, staleDocker.ID) {
			t.Fatalf("host CVE path inherited stale Docker weakness: %+v", path.FindingIDs)
		}
	})

	t.Run("rejected container package identity is not marked running in analyzer or triage", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{
					{ID: "abcdef111111", Name: "one", Image: "nginx:1", State: "running"},
					{ID: "abcdef222222", Name: "two", Image: "nginx:1", State: "running"},
				},
			},
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "abcdef", ContainerName: "one", Name: "curl", Version: "7.88.1", Ecosystem: "Debian", Manager: "dpkg",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true},
				"services":  {Status: models.CollectorStatusComplete, Authoritative: true},
				"docker":    {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}
		idx := newSnapshotIndex(facts, true)
		if _, ok := idx.runningContainerPkgs["curl"]; ok {
			t.Fatal("rejected container package identity leaked into runningContainerPkgs")
		}
		engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
		resp, err := engine.Evaluate(t.Context(), models.TriageRequest{Package: "curl", VersionLT: "8.0.0"}, []TriageHostInput{
			{Host: models.Host{ID: "h1", Hostname: "web1"}, Snapshot: &models.Snapshot{ID: "s1", Facts: facts}},
		})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if resp.Hosts[0].Verdict != models.VerdictInternalOnly {
			t.Fatalf("verdict = %s, want internal_only when container identity rejected (%v)", resp.Hosts[0].Verdict, resp.Hosts[0].Reasons)
		}
	})

	t.Run("standalone docker service ignores docker-proxy even with running container named docker", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "docker-host"},
			Services: []models.ServiceInfo{{Unit: "docker.service", ActiveState: "active", Process: "dockerd"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "ctr_docker_123456", Name: "docker", Image: "app:1", State: "running",
					Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
				}},
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", ContainerID: "ctr_docker_123456", ContainerName: "docker", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
		resp, err := engine.Evaluate(t.Context(), models.TriageRequest{Service: "docker"}, []TriageHostInput{
			{Host: models.Host{ID: "h1", Hostname: "docker-host"}, Snapshot: &models.Snapshot{ID: "s1", Facts: facts}},
		})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if resp.Hosts[0].Verdict != models.VerdictInternalOnly {
			t.Fatalf("verdict = %s, want internal_only (%v)", resp.Hosts[0].Verdict, resp.Hosts[0].Reasons)
		}
	})

	t.Run("single sensitive and docker vectors preserve baseline dedupe IDs and merge mixed protocol evidence", func(t *testing.T) {
		host := graphTestHost("host_ids", "web1", nil)
		snap := graphTestSnapshot("snap_ids", []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", ContainerID: "ctr111111111", ContainerName: "web", Public: true},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		snap.Facts.Docker = models.DockerPosture{
			Available:  true,
			Containers: []models.DockerContainer{{ID: "ctr111111111", Name: "web", Image: "nginx:1", State: "running", Privileged: true}},
		}
		sensExplicit := graphTestFinding("f_sens_1", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "redis-server", 6379)
		sensExplicit.Evidence = map[string]any{"protocol": "tcp", "port": 6379, "process": "redis-server"}
		sensImplicit := graphTestFinding("f_sens_2", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "redis-server", 6379)
		sensImplicit.Evidence = map[string]any{"port": 6379, "process": "redis-server"}
		dock := graphTestFinding("f_dock", RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, "web", 8080)
		dock.Evidence = map[string]any{"container": "web", "container_id": "ctr111111111"}

		exp := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{sensExplicit, sensImplicit, dock}}, GraphOptions{Now: now})
		if len(exp.AttackPaths) != 2 {
			t.Fatalf("paths = %d, want 2 (merged single sensitive + single docker): %+v", len(exp.AttackPaths), exp.AttackPaths)
		}
		wantSensID := "ap_" + Fingerprint(host.ID, models.AttackPathExposedMisconfig, "sensitive:6379")[:16]
		wantDockID := "ap_" + Fingerprint(host.ID, models.AttackPathExposedMisconfig, "docker:web")[:16]
		seen := map[string]bool{}
		for _, p := range exp.AttackPaths {
			seen[p.ID] = true
		}
		if !seen[wantSensID] || !seen[wantDockID] {
			t.Fatalf("path IDs = %v, want baseline sensitive=%s and docker=%s", seen, wantSensID, wantDockID)
		}
	})
}
