package collectors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func writeHostTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestCollectNodePostureReadsHostRootPackagesAndUnsupportedCollectors(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.8.0-node-test\n")
	writeHostTestFile(t, root, "var/lib/dpkg/status",
		"Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3\nArchitecture: amd64\nOrigin: Ubuntu\nSource: openssl\n\n"+
			"Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n\n")

	opts := Options{
		NodePosture:   true,
		NodeName:      "kube-node-xyz",
		HostRoot:      root,
		Mode:          models.SnapshotModeFull,
		EvidenceEpoch: "epoch-node-1",
	}
	facts := CollectAll(context.Background(), opts)

	if facts.CollectionMode != models.CollectionModeNodePosture {
		t.Fatalf("CollectionMode = %q, want %q", facts.CollectionMode, models.CollectionModeNodePosture)
	}
	if facts.EvidenceEpoch != "epoch-node-1" {
		t.Fatalf("EvidenceEpoch = %q, want epoch-node-1", facts.EvidenceEpoch)
	}
	if facts.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("SnapshotMode = %q, want full", facts.SnapshotMode)
	}
	if facts.Host.Hostname != "kube-node-xyz" {
		t.Fatalf("Hostname = %q, want configured node name", facts.Host.Hostname)
	}
	if facts.Host.Distro != "ubuntu" || facts.Host.DistroVersion != "24.04" {
		t.Fatalf("host distro = %q %q, want ubuntu 24.04", facts.Host.Distro, facts.Host.DistroVersion)
	}
	if facts.Host.Kernel != "6.8.0-node-test" {
		t.Fatalf("Host.Kernel = %q", facts.Host.Kernel)
	}
	if len(facts.Packages) != 1 {
		t.Fatalf("Packages = %+v, want 1 installed package", facts.Packages)
	}
	pkg := facts.Packages[0]
	if pkg.Name != "openssl" || pkg.Version != "3.0.13-0ubuntu3" || pkg.Manager != "dpkg" || pkg.Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("unexpected host package: %+v", pkg)
	}

	hostReport := facts.CollectorReports["host"]
	if hostReport.Status != models.CollectorStatusComplete || !hostReport.Authoritative {
		t.Fatalf("host report = %+v, want complete authoritative", hostReport)
	}
	if hostReport.CoverageVersion != models.CurrentCoverageVersion || hostReport.StartedAt.IsZero() || hostReport.CollectedAt.IsZero() {
		t.Fatalf("host report missing coverage/timestamps: %+v", hostReport)
	}
	if hostReport.CollectedAt.Before(hostReport.StartedAt) {
		t.Fatalf("host report inverted timestamps: %+v", hostReport)
	}

	pkgReport := facts.CollectorReports["packages"]
	if pkgReport.Status != models.CollectorStatusComplete || !pkgReport.Authoritative {
		t.Fatalf("packages report = %+v, want complete authoritative", pkgReport)
	}
	if pkgReport.CoverageVersion != models.CurrentCoverageVersion || pkgReport.StartedAt.IsZero() || pkgReport.CollectedAt.IsZero() {
		t.Fatalf("packages report missing coverage/timestamps: %+v", pkgReport)
	}

	for _, name := range []string{
		"ports", "firewall", "ssh", "docker", "processes", "services", "fim",
		"compliance", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets",
	} {
		report, ok := facts.CollectorReports[name]
		if !ok {
			t.Fatalf("missing collector report %q", name)
		}
		if report.Status != models.CollectorStatusUnsupported {
			t.Errorf("%s status = %q, want unsupported", name, report.Status)
		}
		if report.Authoritative {
			t.Errorf("%s must not be authoritative", name)
		}
		if report.CoverageVersion != models.CurrentCoverageVersion {
			t.Errorf("%s coverage = %d, want %d", name, report.CoverageVersion, models.CurrentCoverageVersion)
		}
		if report.StartedAt.IsZero() || report.CollectedAt.IsZero() {
			t.Errorf("%s missing timestamps: %+v", name, report)
		}
		if report.CollectedAt.Before(report.StartedAt) {
			t.Errorf("%s inverted timestamps", name)
		}
	}
	if facts.Compliance != nil {
		t.Errorf("Compliance = %+v, want nil in node-posture mode", facts.Compliance)
	}
	if len(facts.FIM) != 0 || len(facts.TLSCerts) != 0 || len(facts.Processes) != 0 || len(facts.Services) != 0 || len(facts.Ports) != 0 {
		t.Errorf("node-posture collected forbidden facts: fim=%d tls=%d procs=%d services=%d ports=%d",
			len(facts.FIM), len(facts.TLSCerts), len(facts.Processes), len(facts.Services), len(facts.Ports))
	}
	if facts.Docker.Available || len(facts.ContainerPackages) != 0 || len(facts.LoadedLibraries) != 0 || facts.CryptoAssets != nil {
		t.Errorf("node-posture collected docker/container/libraries facts: %+v", facts.Docker)
	}
}

func TestCollectNodePostureNeverFallsBackToPodLocalFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=\"3.20\"\n")
	writeHostTestFile(t, root, "lib/apk/db/installed", "P:busybox\nV:1.36.1-r5\nA:x86_64\n\n")
	writeHostTestFile(t, root, "etc/ssh/sshd_config", "PermitRootLogin yes\n")

	facts := CollectNodePosture(context.Background(), Options{
		NodeName: "node-alpha",
		HostRoot: root,
		Mode:     models.SnapshotModeFull,
	})
	if facts.Host.Distro != "alpine" || facts.Host.DistroVersion != "3.20" {
		t.Fatalf("distro = %q %q, want alpine 3.20 from hostRoot", facts.Host.Distro, facts.Host.DistroVersion)
	}
	if len(facts.Packages) != 1 || facts.Packages[0].Name != "busybox" || facts.Packages[0].Manager != "apk" || facts.Packages[0].Ecosystem != "Alpine:v3.20" {
		t.Fatalf("packages = %+v, want Alpine busybox from hostRoot", facts.Packages)
	}
	if facts.SSH.Present || facts.CollectorReports["ssh"].Status != models.CollectorStatusUnsupported {
		t.Fatalf("node-posture read ssh config: %+v report=%+v", facts.SSH, facts.CollectorReports["ssh"])
	}
}

func TestCollectNodePostureRejectsInvalidHostRoot(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"relative/host", "/tmp/../etc", "/host/", "/bad\x00path"} {
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root})
		host := facts.CollectorReports["host"]
		if host.Status != models.CollectorStatusUnavailable || host.Authoritative {
			t.Fatalf("host_root %q report = %+v, want unavailable non-authoritative", root, host)
		}
		if len(facts.Packages) != 0 {
			t.Fatalf("host_root %q read packages: %+v", root, facts.Packages)
		}
		pkgReport := facts.CollectorReports["packages"]
		if pkgReport.Status != models.CollectorStatusUnavailable || pkgReport.Authoritative {
			t.Fatalf("host_root %q packages report = %+v, want unavailable", root, pkgReport)
		}
	}
}

func TestCollectNodePostureRejectsSymlinkEscape(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := t.TempDir()
	outsideRelease := filepath.Join(outside, "os-release")
	if err := os.WriteFile(outsideRelease, []byte("ID=evil\nVERSION_ID=\"666\"\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatalf("mkdir etc: %v", err)
	}
	if err := os.Symlink(outsideRelease, filepath.Join(root, "etc", "os-release")); err != nil {
		t.Fatalf("symlink os-release: %v", err)
	}

	facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
	if facts.Host.Distro == "evil" || facts.Host.DistroVersion == "666" {
		t.Fatalf("node-posture followed symlink outside hostRoot: %+v", facts.Host)
	}
	if facts.CollectorReports["host"].Status == models.CollectorStatusComplete || facts.CollectorReports["host"].Authoritative {
		t.Fatalf("host report = %+v, want unavailable due to symlink escape", facts.CollectorReports["host"])
	}
}

func rpmFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "pkgdb", "testdata", filepath.Base(name)+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCollectNodePostureRPM(t *testing.T) {
	for _, tc := range []struct{ path, distro, ecosystem string }{
		{"var/lib/rpm/rpmdb.sqlite", "rocky", "Red Hat"},
		{"usr/lib/sysimage/rpm/rpmdb.sqlite", "fedora", "Fedora"},
		{"var/lib/rpm/Packages.db", "ol", "Oracle Linux"},
		{"usr/lib/sysimage/rpm/Packages.db", "sles", "SUSE"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			root := t.TempDir()
			writeHostTestFile(t, root, "etc/os-release", "ID="+tc.distro+"\nVERSION_ID=9\n")
			writeHostTestFile(t, root, tc.path, string(rpmFixture(t, tc.path)))
			facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root})
			report := facts.CollectorReports["packages"]
			if report.Status != models.CollectorStatusComplete || !report.Authoritative || report.Truncated ||
				facts.InventoryHash == "" || len(facts.Packages) != 2 {
				t.Fatalf("report=%+v hash=%q packages=%+v", report, facts.InventoryHash, facts.Packages)
			}
			want := models.PackageInfo{Name: "OpenSSL-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64", Manager: "rpm",
				Ecosystem: tc.ecosystem, RPMDistroRefined: tc.ecosystem != "Red Hat"}
			if facts.Packages[0] != want || facts.Packages[1].Version != "2026a-1" {
				t.Fatalf("RPM packages=%+v, want first row %+v", facts.Packages, want)
			}
		})
	}
	t.Run("corrupt database", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "var/lib/rpm/rpmdb.sqlite", "sqlite-bytes")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Authoritative || report.Error == "" || len(facts.Packages) != 0 {
			t.Fatalf("corrupt database report=%+v packages=%+v", report, facts.Packages)
		}
	})
	t.Run("bounded database", func(t *testing.T) {
		root := t.TempDir()
		data := make([]byte, maxPackageListBytes+1)
		copy(data, rpmFixture(t, "rpmdb.sqlite"))
		writeHostTestFile(t, root, "var/lib/rpm/rpmdb.sqlite", string(data))
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Authoritative || !report.Truncated || len(facts.Packages) != 2 {
			t.Fatalf("bounded database report=%+v packages=%+v", report, facts.Packages)
		}
	})
}

func TestCollectNodePosturePackageDatabaseModes(t *testing.T) {
	t.Parallel()
	t.Run("legacy Berkeley DB reports unsupported", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=rocky\nVERSION_ID=\"9.4\"\n")
		writeHostTestFile(t, root, "var/lib/rpm/Packages", "\x61\x15\x06\x00")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusUnsupported || report.Authoritative {
			t.Fatalf("rpm packages report = %+v, want unsupported", report)
		}
		if len(facts.Packages) != 0 {
			t.Fatalf("rpm packages = %+v, want empty", facts.Packages)
		}
	})
	t.Run("no package db reports unsupported", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=\"3.20\"\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusUnsupported || report.Authoritative {
			t.Fatalf("no-db packages report = %+v, want unsupported", report)
		}
	})
	t.Run("fast mode skips packages", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
		writeHostTestFile(t, root, "var/lib/dpkg/status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFast})
		if facts.SnapshotMode != models.SnapshotModeFast {
			t.Fatalf("SnapshotMode = %q, want fast", facts.SnapshotMode)
		}
		if len(facts.Packages) != 0 {
			t.Fatalf("fast mode packages = %+v, want empty", facts.Packages)
		}
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusSkipped || report.Authoritative {
			t.Fatalf("fast packages report = %+v, want skipped", report)
		}
		if report.CoverageVersion != models.CurrentCoverageVersion || report.StartedAt.IsZero() || report.CollectedAt.IsZero() {
			t.Fatalf("fast skipped report missing coverage/timestamps: %+v", report)
		}
	})
	t.Run("truncated package database is partial", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
		prefix := "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"
		path := filepath.Join(root, "var", "lib", "dpkg", "status")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		file, err := os.Create(path)
		if err != nil {
			t.Fatalf("create status: %v", err)
		}
		if _, err := file.WriteString(prefix); err != nil {
			t.Fatalf("write prefix: %v", err)
		}
		chunk := make([]byte, 1<<20)
		for i := 0; i < 9; i++ {
			if _, err := file.Write(chunk); err != nil {
				t.Fatalf("write chunk: %v", err)
			}
		}
		if err := file.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || !report.Truncated || report.Authoritative {
			t.Fatalf("truncated packages report = %+v, want partial truncated non-authoritative", report)
		}
		if len(facts.Packages) != 1 || facts.Packages[0].Name != "openssl" {
			t.Fatalf("truncated packages = %+v, want openssl preserved", facts.Packages)
		}
	})
}

func TestCollectNodePostureHeldAndMalformedPackageDatabases(t *testing.T) {
	t.Parallel()
	t.Run("held package accepted", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "var/lib/dpkg/status",
			"Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"+
				"Package: held\nStatus: hold ok installed\nVersion: 1.2\n\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		if len(facts.Packages) != 2 || facts.Packages[1].Name != "held" {
			t.Fatalf("packages = %+v, want openssl and held", facts.Packages)
		}
		if report := facts.CollectorReports["packages"]; report.Status != models.CollectorStatusComplete || !report.Authoritative {
			t.Fatalf("packages report = %+v, want complete", report)
		}
	})

	t.Run("malformed stanza partial and preserves valid", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "var/lib/dpkg/status",
			"Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"+
				"Package: broken\nStatus: install ok installed\n\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Authoritative || report.Error != "malformed package database" {
			t.Fatalf("packages report = %+v, want partial malformed", report)
		}
		if len(facts.Packages) != 1 || facts.Packages[0].Name != "openssl" {
			t.Fatalf("packages = %+v, want openssl preserved", facts.Packages)
		}
	})

	t.Run("malformed apk stanza partial", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=\"3.20\"\n")
		writeHostTestFile(t, root, "lib/apk/db/installed", "P:busybox\nV:1.36.1-r5\n\nnot-a-field\n\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Error != "malformed package database" {
			t.Fatalf("apk packages report = %+v, want partial malformed", report)
		}
	})
}

func TestCollectNodePostureDefaultsModeToFull(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	facts := CollectNodePosture(context.Background(), Options{NodeName: "node-default", HostRoot: root})
	if facts.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("SnapshotMode = %q, want full", facts.SnapshotMode)
	}
	if facts.EvidenceEpoch != "" {
		t.Fatalf("EvidenceEpoch = %q, want empty", facts.EvidenceEpoch)
	}
	for _, report := range facts.CollectorReports {
		if report.CollectedAt.Before(report.StartedAt) && !report.StartedAt.IsZero() && !report.CollectedAt.IsZero() {
			t.Fatalf("inverted report timestamps: %+v", report)
		}
	}
	// Guard against accidental wall-clock dependence in default host report.
	if time.Since(facts.CollectorReports["host"].CollectedAt) > time.Minute {
		t.Fatal("host report collected_at is stale")
	}
}

func TestCollectNodePostureRequiresNodeName(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	writeHostTestFile(t, root, "var/lib/dpkg/status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n")
	facts := CollectNodePosture(context.Background(), Options{HostRoot: root, Mode: models.SnapshotModeFull})
	if facts.Host.Hostname != "" {
		t.Fatalf("Hostname = %q, want empty", facts.Host.Hostname)
	}
	report := facts.CollectorReports["host"]
	if report.Status != models.CollectorStatusUnavailable || report.Authoritative {
		t.Fatalf("host report = %+v, want unavailable non-authoritative", report)
	}
	if report.Error != "node_name required in node_posture mode" {
		t.Fatalf("host error = %q, want node_name required", report.Error)
	}
	if len(facts.Packages) != 0 {
		t.Fatalf("missing node name still read packages: %+v", facts.Packages)
	}
}

func TestCollectNodePostureRejectsRootHostRootAndAlias(t *testing.T) {
	t.Parallel()
	alias := filepath.Join(t.TempDir(), "root-alias")
	if err := os.Symlink("/", alias); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	for _, root := range []string{"/", alias} {
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		for _, name := range []string{"host", "packages"} {
			report := facts.CollectorReports[name]
			if report.Status != models.CollectorStatusUnavailable || report.Authoritative || report.Error == "" {
				t.Fatalf("host_root %q %s report = %+v, want unavailable", root, name, report)
			}
		}
		if len(facts.Packages) != 0 {
			t.Fatalf("host_root %q read packages: %+v", root, facts.Packages)
		}
	}
}

func TestCollectNodePosturePackageBounds(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	var raw strings.Builder
	for i := 0; i < maxNodePosturePackages+5; i++ {
		fmt.Fprintf(&raw, "Package: pkg%d\nStatus: install ok installed\nVersion: 1.0\n\n", i)
	}
	writeHostTestFile(t, root, "var/lib/dpkg/status", raw.String())
	facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
	report := facts.CollectorReports["packages"]
	if report.Status != models.CollectorStatusPartial || !report.Truncated || report.Authoritative {
		t.Fatalf("count capped packages report = %+v, want partial truncated non-authoritative", report)
	}
	if len(facts.Packages) != maxNodePosturePackages {
		t.Fatalf("packages len = %d, want %d", len(facts.Packages), maxNodePosturePackages)
	}

	wide := make([]models.PackageInfo, 500)
	for i := range wide {
		wide[i] = models.PackageInfo{Name: strings.Repeat("a", 6000), Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"}
	}
	collector := newNodePackageCollector("", "")
	for _, pkg := range wide {
		collector.add(pkg)
	}
	if !collector.budget.Capped() || len(collector.packages) == 0 || len(collector.packages) >= len(wide) {
		t.Fatalf("byte bound capped=%v len=%d, want partial subset", collector.budget.Capped(), len(collector.packages))
	}

	oversized := newNodePackageCollector("", "")
	oversized.add(models.PackageInfo{Name: strings.Repeat("a", maxNodePosturePackageBytes)})
	if !oversized.budget.Capped() || len(oversized.packages) != 0 {
		t.Fatalf("first package exceeding limit capped=%v len=%d, want capped empty", oversized.budget.Capped(), len(oversized.packages))
	}
}

func TestCollectNodePostureStreamsBoundedPackagesAndValidatesLateStanzas(t *testing.T) {
	t.Parallel()
	t.Run("dpkg late malformed after count cap", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
		var raw strings.Builder
		for i := 0; i < maxNodePosturePackages+5; i++ {
			fmt.Fprintf(&raw, "Package: pkg%d\nStatus: install ok installed\nVersion: 1.0\n\n", i)
		}
		raw.WriteString("Package: broken\nStatus: install ok installed\n\n")
		writeHostTestFile(t, root, "var/lib/dpkg/status", raw.String())
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Error != "malformed package database" || report.Authoritative {
			t.Fatalf("late malformed report = %+v, want partial malformed", report)
		}
		if len(facts.Packages) != maxNodePosturePackages {
			t.Fatalf("packages len = %d, want %d", len(facts.Packages), maxNodePosturePackages)
		}
		if facts.Packages[0].Name != "pkg0" || facts.Packages[len(facts.Packages)-1].Name != fmt.Sprintf("pkg%d", maxNodePosturePackages-1) {
			t.Fatalf("bounded packages first=%q last=%q", facts.Packages[0].Name, facts.Packages[len(facts.Packages)-1].Name)
		}
	})

	t.Run("dpkg late malformed after byte cap", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		var raw strings.Builder
		longName := strings.Repeat("a", 6000)
		for i := 0; i < 500; i++ {
			fmt.Fprintf(&raw, "Package: p%d%s\nStatus: install ok installed\nVersion: 1.0\n\n", i, longName)
		}
		raw.WriteString("Package: broken\nStatus: install ok installed\n\n")
		writeHostTestFile(t, root, "var/lib/dpkg/status", raw.String())
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Error != "malformed package database" || report.Authoritative {
			t.Fatalf("byte capped late malformed report = %+v, want partial malformed", report)
		}
		if len(facts.Packages) == 0 || len(facts.Packages) >= 500 {
			t.Fatalf("byte capped packages len = %d, want bounded subset", len(facts.Packages))
		}
	})

	t.Run("apk late malformed after count cap", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=\"3.20\"\n")
		var raw strings.Builder
		for i := 0; i < maxNodePosturePackages+5; i++ {
			fmt.Fprintf(&raw, "P:pkg%d\nV:1.0\nA:x86_64\n\n", i)
		}
		raw.WriteString("not-a-field\n\n")
		writeHostTestFile(t, root, "lib/apk/db/installed", raw.String())
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-alpha", HostRoot: root, Mode: models.SnapshotModeFull})
		report := facts.CollectorReports["packages"]
		if report.Status != models.CollectorStatusPartial || report.Error != "malformed package database" || report.Authoritative {
			t.Fatalf("apk late malformed report = %+v, want partial malformed", report)
		}
		if len(facts.Packages) != maxNodePosturePackages {
			t.Fatalf("apk packages len = %d, want %d", len(facts.Packages), maxNodePosturePackages)
		}
	})
}

func TestCollectNodePostureRuntimeSensorAndUnsupportedCollectors(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeHostTestFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	sensor := &models.RuntimeSensorStatus{Enabled: false, Active: false, Reason: "not installed"}
	facts := CollectNodePosture(context.Background(), Options{
		NodeName:      "node-alpha",
		HostRoot:      root,
		Mode:          models.SnapshotModeFull,
		RuntimeSensor: sensor,
	})
	if facts.RuntimeSensor == nil || facts.RuntimeSensor.Active || facts.RuntimeSensor.Enabled || facts.RuntimeSensor.Reason != "not installed" {
		t.Fatalf("RuntimeSensor = %+v, want provided inactive status", facts.RuntimeSensor)
	}
	for _, name := range []string{
		"loaded_libraries", "stale_libraries", "ports", "ssh", "firewall", "docker",
		"processes", "services", "tls", "fim", "compliance", "container_packages", "crypto_assets",
	} {
		report := facts.CollectorReports[name]
		if report.Status != models.CollectorStatusUnsupported || report.Authoritative {
			t.Errorf("%s report = %+v, want unsupported non-authoritative", name, report)
		}
	}
}
