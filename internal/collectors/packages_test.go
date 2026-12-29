package collectors

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestParseDpkgQuerySourcePackage(t *testing.T) {
	output := "linux-oracle\t6.8.0-1015.16\tamd64\tinstall ok installed\tlinux-meta-oracle\n" +
		"linux-image-6.8.0-1015-oracle\t6.8.0-1015.16\tamd64\tinstall ok installed\tlinux-oracle\n" +
		"curl\t8.5.0-2ubuntu10.6\tamd64\tinstall ok installed\tcurl (7.88.1)\n" +
		"openssl\t3.0.13-0ubuntu3.2\tamd64\tinstall ok installed\n"

	got := ParseDpkgQuery(output)
	if len(got) != 4 {
		t.Fatalf("packages = %d, want 4: %+v", len(got), got)
	}
	if got[0].Name != "linux-oracle" || got[0].Source != "linux-meta-oracle" {
		t.Fatalf("linux-oracle = %+v, want source linux-meta-oracle", got[0])
	}
	if got[1].Name != "linux-image-6.8.0-1015-oracle" || got[1].Source != "linux-oracle" {
		t.Fatalf("linux-image = %+v, want source linux-oracle", got[1])
	}
	if got[2].Source != "curl" {
		t.Fatalf("curl source = %q, want curl", got[2].Source)
	}
	if got[3].Name != "openssl" || got[3].Source != "" {
		t.Fatalf("4-column openssl = %+v, want empty source", got[3])
	}
}

func TestParseDpkgQueryThirdPartyVendors(t *testing.T) {
	output := "nodejs\t22.24.0-1nodesource1\tamd64\tinstall ok installed\tnodejs\tNodeSource\tNodeSource <support@nodesource.com>\n" +
		"nodejs\t22.24.0-1nodesource1\tamd64\tinstall ok installed\tnodejs\n" +
		"postgresql-16\t16.4-1.pgdg24.04+1\tamd64\tinstall ok installed\tpostgresql-16\tapt.postgresql.org\tPostgreSQL Maintainers <pgsql-pkg-debian@postgresql.org>\n" +
		"docker-ce\t5:27.3.1-1~ubuntu.24.04~noble\tamd64\tinstall ok installed\tdocker-ce\tDocker\tDocker <support@docker.com>\n" +
		"nginx\t1.26.2-1~noble\tamd64\tinstall ok installed\tnginx\t\tNGINX Packaging <nginx-packaging@f5.com>\n" +
		"nodejs\t18.19.1+dfsg-6ubuntu5\tamd64\tinstall ok installed\tnodejs\tUbuntu\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n" +
		"openssl\t1.1.1f-1ubuntu2.22+esm1\tamd64\tinstall ok installed\topenssl\tUbuntu\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n" +
		"curl\t7.88.1-10+deb12u8\tamd64\tinstall ok installed\tcurl\tDebian\tDebian Curl Maintainers <team+curl@tracker.debian.org>\n" +
		"universe-pkg\t1.2.3-1\tamd64\tinstall ok installed\tuniverse-pkg\t\tJane Doe <jane.doe@gmail.com>\n"

	got := ParseDpkgQuery(output)
	if len(got) != 9 {
		t.Fatalf("packages = %d, want 9: %+v", len(got), got)
	}
	wantThirdParty := []struct {
		index  int
		origin string
	}{
		{0, "NodeSource"},
		{1, "NodeSource"},
		{2, "PGDG"},
		{3, "Docker"},
		{4, "NGINX"},
	}
	for _, want := range wantThirdParty {
		pkg := got[want.index]
		if pkg.Ecosystem != models.EcosystemThirdParty || pkg.Origin != want.origin {
			t.Fatalf("package %d = %+v, want ThirdParty origin %q", want.index, pkg, want.origin)
		}
	}
	for i := 5; i < 9; i++ {
		if got[i].Ecosystem != "Ubuntu" || got[i].Origin != "" {
			t.Fatalf("official package %d = %+v, want Ubuntu with empty origin", i, got[i])
		}
	}
}

func TestParseDpkgQueryConflictingMetadata(t *testing.T) {
	output := "openssl\t1.1.1f-1ubuntu2.22+esm1\tamd64\tinstall ok installed\topenssl\tUbuntuESMApps\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n" +
		"nodejs\t18.19.1+dfsg-6ubuntu5\tamd64\tinstall ok installed\tnodejs\tCorpMirror\tCorp Maintainer <ops@corp.example>\n" +
		"nodejs\t18.19.1+dfsg-6ubuntu5\tamd64\tinstall ok installed\tnodejs\t\tNodeSource <ops@nodesource.com>\n" +
		"nodejs\t22.24.0-1\tamd64\tinstall ok installed\tnodejs\tNodeSource\tNodeSource <ops@nodesource.com>\n"
	got := refinePackageEcosystems(ParseDpkgQuery(output), "ubuntu", "24.04")
	if len(got) != 4 {
		t.Fatalf("packages = %d, want 4: %+v", len(got), got)
	}
	for i := 0; i < 3; i++ {
		if got[i].Ecosystem != "Ubuntu:24.04" || got[i].Origin != "" {
			t.Fatalf("official package %d = %+v, want Ubuntu:24.04 with empty origin", i, got[i])
		}
	}
	if got[3].Ecosystem != models.EcosystemThirdParty || got[3].Origin != "NodeSource" {
		t.Fatalf("third-party package = %+v, want ThirdParty NodeSource", got[3])
	}
}

func TestParseDpkgOriginBoundedMarkersAndOfficialPreservation(t *testing.T) {
	query := ParseDpkgQuery("redis-tools\t1.0-1\tamd64\tinstall ok installed\tredis-tools\tRedistributed Packages\tJane Doe <jane@example.com>\n" +
		"foo\t1.2-1~noble\tamd64\tinstall ok installed\tfoo\tUbuntu\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n")
	if len(query) != 2 {
		t.Fatalf("query packages = %d, want 2: %+v", len(query), query)
	}
	if query[0].Ecosystem == models.EcosystemThirdParty || models.IsThirdPartyDebPackage(query[0]) {
		t.Fatalf("Redistributed Packages misclassified as third-party: %+v", query[0])
	}
	if query[1].Ecosystem != "Ubuntu" || query[1].Origin != "Ubuntu" || models.IsThirdPartyDebPackage(query[1]) {
		t.Fatalf("official Ubuntu package misclassified: %+v", query[1])
	}

	statusRaw := "Package: redis-tools\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\nOrigin: Redistributed Packages\nMaintainer: Jane Doe <jane@example.com>\n\n" +
		"Package: foo\nStatus: install ok installed\nVersion: 1.2-1~noble\nArchitecture: amd64\nOrigin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
	status := ParseDpkgStatus(statusRaw, models.DockerContainer{ID: "c1", Name: "web", Image: "ubuntu:24.04"})
	if len(status) != 2 {
		t.Fatalf("status packages = %d, want 2: %+v", len(status), status)
	}
	if status[0].Ecosystem == models.EcosystemThirdParty || models.IsThirdPartyDebPackage(models.PackageInfo{
		Name: status[0].Name, Version: status[0].Version, Ecosystem: status[0].Ecosystem, Manager: status[0].Manager, Origin: status[0].Origin,
	}) {
		t.Fatalf("Redistributed Packages container package misclassified: %+v", status[0])
	}
	if status[1].Ecosystem != "Ubuntu" || status[1].Origin != "Ubuntu" || models.IsThirdPartyDebPackage(models.PackageInfo{
		Name: status[1].Name, Version: status[1].Version, Ecosystem: status[1].Ecosystem, Manager: status[1].Manager, Origin: status[1].Origin,
	}) {
		t.Fatalf("official Ubuntu container package misclassified: %+v", status[1])
	}
}

func TestParseDpkgStatusThirdPartyDetection(t *testing.T) {
	raw := "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u8\nArchitecture: amd64\nOrigin: Debian\nMaintainer: Debian Curl Maintainers <team+curl@tracker.debian.org>\n\n" +
		"Package: nodejs\nStatus: install ok installed\nVersion: 22.24.0-1nodesource1\nArchitecture: amd64\nOrigin: NodeSource\nMaintainer: NodeSource <support@nodesource.com>\n\n" +
		"Package: nodejs\nStatus: install ok installed\nVersion: 22.24.0-1\nArchitecture: amd64\nOrigin: NodeSource\nMaintainer: NodeSource <support@nodesource.com>\n"
	got := ParseDpkgStatus(raw, models.DockerContainer{ID: "c1", Name: "web", Image: "ubuntu:24.04"})
	if len(got) != 3 {
		t.Fatalf("packages = %d, want 3: %+v", len(got), got)
	}
	if got[0].Ecosystem != "Debian" {
		t.Fatalf("curl ecosystem = %q, want Debian", got[0].Ecosystem)
	}
	if got[1].Ecosystem != models.EcosystemThirdParty || got[2].Ecosystem != models.EcosystemThirdParty {
		t.Fatalf("nodejs ecosystems = %q, %q, want ThirdParty", got[1].Ecosystem, got[2].Ecosystem)
	}

	ubuntuRaw := "Package: apt\nStatus: install ok installed\nVersion: 2.8.3\nArchitecture: amd64\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n\n" +
		"Package: base-files\nStatus: install ok installed\nVersion: 13ubuntu10\nArchitecture: amd64\n"
	ubuntuPkgs := ParseDpkgStatus(ubuntuRaw, models.DockerContainer{ID: "c2", Name: "app", Image: "myregistry/custom:latest"})
	if len(ubuntuPkgs) != 2 || ubuntuPkgs[0].Ecosystem != "Ubuntu" || ubuntuPkgs[1].Ecosystem != "Ubuntu" {
		t.Fatalf("Ubuntu container packages misclassified: %+v", ubuntuPkgs)
	}
}

func TestRefinePackageEcosystemsPreservesThirdParty(t *testing.T) {
	packages := []models.PackageInfo{
		{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: models.EcosystemThirdParty, Manager: "dpkg", Origin: "NodeSource"},
		{Name: "nginx", Version: "1.24.0-2ubuntu7", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	ubuntu := refinePackageEcosystems(packages, "ubuntu", "24.04")
	if ubuntu[0].Ecosystem != models.EcosystemThirdParty || ubuntu[0].Origin != "NodeSource" {
		t.Fatalf("third-party package rewritten: %+v", ubuntu[0])
	}
	if ubuntu[1].Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("Ubuntu package ecosystem = %q, want Ubuntu:24.04", ubuntu[1].Ecosystem)
	}

	debianPackages := []models.PackageInfo{
		{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: models.EcosystemThirdParty, Manager: "dpkg", Origin: "NodeSource"},
		{Name: "curl", Version: "7.88.1-10+deb12u8", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	debian := refinePackageEcosystems(debianPackages, "debian", "12")
	if debian[0].Ecosystem != models.EcosystemThirdParty {
		t.Fatalf("third-party package rewritten: %+v", debian[0])
	}
	if debian[1].Ecosystem != "Debian:12" {
		t.Fatalf("Debian package ecosystem = %q, want Debian:12", debian[1].Ecosystem)
	}
}

func TestParseApkInstalledPackagesPreservesArchAndValidates(t *testing.T) {
	raw := "P:busybox\nV:1.36.1-r5\nA:x86_64\n\n" +
		"P:linux-lts\nV:6.6.50-r0\nA:aarch64\n\n" +
		"P:noarchpkg\nV:1.0-r0\n\n"
	packages, malformed, capped := parseApkInstalledPackages(raw)
	if malformed || capped {
		t.Fatalf("malformed=%v capped=%v, want false/false", malformed, capped)
	}
	if len(packages) != 3 {
		t.Fatalf("packages = %+v, want 3", packages)
	}
	if packages[0].Name != "busybox" || packages[0].Version != "1.36.1-r5" || packages[0].Arch != "x86_64" ||
		packages[0].Ecosystem != "Alpine" || packages[0].Manager != "apk" {
		t.Fatalf("busybox = %+v", packages[0])
	}
	if packages[1].Arch != "aarch64" || packages[2].Arch != "" {
		t.Fatalf("apk arches not preserved: %+v", packages)
	}

	malformedPackages, malformed, _ := parseApkInstalledPackages("P:ok\nV:1.0-r0\nA:x86_64\n\nnot-a-field\n\n")
	if !malformed {
		t.Fatal("malformed apk database not detected")
	}
	if len(malformedPackages) != 1 || malformedPackages[0].Name != "ok" || malformedPackages[0].Arch != "x86_64" {
		t.Fatalf("valid apk stanzas not preserved: %+v", malformedPackages)
	}
}

func TestParseRpmQueryKeepsRedHatEcosystem(t *testing.T) {
	packages := ParseRpmQuery("kernel-core\t5.14.0-427.el9\tx86_64\n")
	if len(packages) != 1 || packages[0].Ecosystem != "Red Hat" || packages[0].Arch != "x86_64" {
		t.Fatalf("rpm packages = %+v, want Red Hat with arch", packages)
	}
	apk := ParseApkList("busybox-1.36.1-r5\n")
	if len(apk) != 1 || apk[0].Name != "busybox" || apk[0].Version != "1.36.1-r5" || apk[0].Arch != "" {
		t.Fatalf("ParseApkList changed behavior: %+v", apk)
	}
}
