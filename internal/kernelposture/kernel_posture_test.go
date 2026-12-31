package kernelposture

import (
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func kernelFacts(now time.Time) models.SnapshotFacts {
	started := now.Add(-2 * time.Minute)
	collected := now.Add(-time.Minute)
	observed := now.Add(-30 * time.Second)
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
		Host: models.HostMetadata{
			Distro:            "debian",
			Kernel:            "6.1.0-27-amd64",
			KernelVersion:     "6.1.0-27-amd64",
			KernelBuild:       "6.1.119-1",
			Arch:              "amd64",
			KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed},
			KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
		},
		CollectorReports: map[string]models.CollectorReport{
			"host": {
				Status:          models.CollectorStatusComplete,
				StartedAt:       started,
				CollectedAt:     collected,
				Authoritative:   true,
				CoverageVersion: models.CurrentCoverageVersion,
				SchemaVersion:   models.CurrentObservationSchemaVersion,
				Observation: &models.Observation{
					State:         models.ObservationStatePresent,
					SchemaVersion: models.CurrentObservationSchemaVersion,
					ObservedAt:    &observed,
				},
			},
			"packages": {
				Status:          models.CollectorStatusComplete,
				StartedAt:       started,
				CollectedAt:     collected,
				Authoritative:   true,
				CoverageVersion: models.CurrentCoverageVersion,
			},
		},
	}
}

func aptPkg(name, version, arch, ecosystem string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: arch, Ecosystem: ecosystem, Manager: "dpkg"}
}

func rpmPkg(name, version, arch, ecosystem string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: arch, Ecosystem: ecosystem, Manager: "rpm"}
}

func apkPkg(name, version, arch string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: arch, Ecosystem: "Alpine:v3.20", Manager: "apk"}
}

func TestCanonicalArchAndPackageRecognition(t *testing.T) {
	acrhs := map[string]string{
		"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
		"armv7l": "armhf", "i686": "i386", "ppc64el": "ppc64le", "s390x": "s390x",
		"riscv64": "riscv64", "unknown-arch": "",
	}
	for input, want := range acrhs {
		if got := CanonicalArch(input); got != want {
			t.Fatalf("CanonicalArch(%q) = %q, want %q", input, got, want)
		}
	}
	mustTrue := []string{
		"linux-image-6.1.0-27-amd64",
		"linux-image-6.8.0-45-generic",
		"linux-image-unsigned-6.8.0-45-generic",
		"linux-image-6.11.5+bpo-amd64",
		"kernel", "kernel-core", "kernel-uek", "kernel-uek-core",
		"kernel-rt", "kernel-rt-core", "kernel-64k", "kernel-64k-core",
		"kernel-default", "kernel-default-base", "kernel-lt", "kernel-lt-core",
		"kernel-ml", "kernel-ml-core", "kernel-debug", "kernel-debug-core",
		"linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2",
		"linux-rpi4", "linux-stable", "linux-vanilla",
	}
	for _, name := range mustTrue {
		if !IsKernelImagePackageName(name) {
			t.Fatalf("IsKernelImagePackageName(%q) = false", name)
		}
	}
	mustFalse := []string{
		"", "linux-image", "linux-image-generic", "linux-image-amd64",
		"linux-image-cloud-amd64", "linux-image-virtual", "linux-image-aws",
		"linux-image-hwe-22.04", "linux-image-extra-6.8.0-45-generic",
		"linux-image-unsigned-generic",
		"linux-image-6.1.0-27-amd64-dbg", "linux-image-6.1.0-27-amd64-dbgsym",
		"linux-image-unsigned-6.8.0-45-generic-dbgsym",
		"linux-modules-6.8.0-45-generic", "linux-modules-extra-6.8.0-45-generic",
		"linux-headers-6.8.0-45-generic", "linux-headers-6.1.0-27-amd64",
		"linux-tools-6.8.0-45-generic", "linux-cloud-tools-6.8.0-45-generic",
		"linux-buildinfo-6.8.0-45-generic", "linux-doc", "linux-source",
		"linux-libc-dev", "linux-firmware", "linux-base", "linux-sysctl-defaults",
		"linux-sound-base", "linux-util", "linux-pam", "linux-generic",
		"linux-oracle", "linux-tools-6.1",
		"kernel-headers", "kernel-devel", "kernel-tools", "kernel-modules",
		"kernel-modules-extra", "kernel-modules-core", "kernel-firmware",
		"kernel-srpm-macros",
		"linux-lts-dev", "linux-lts-doc", "linux-lts-dbg", "linux-headers", "openssl",
	}
	for _, name := range mustFalse {
		if IsKernelImagePackageName(name) {
			t.Fatalf("IsKernelImagePackageName(%q) = true", name)
		}
	}
	if !IsKernelImagePackage(models.PackageInfo{Name: "kernel-core", Ecosystem: "Red Hat", Manager: "rpm"}) {
		t.Fatal("IsKernelImagePackage rejected kernel-core")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "kernel-modules", Ecosystem: "Red Hat", Manager: "rpm"}) {
		t.Fatal("IsKernelImagePackage accepted kernel-modules")
	}
	if !IsKernelImagePackage(models.PackageInfo{Name: "linux-image-6.8.0-45-generic", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}) {
		t.Fatal("IsKernelImagePackage rejected concrete dpkg kernel image")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-image-6.8.0-45-generic", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta"}) {
		t.Fatal("IsKernelImagePackage accepted linux-meta source")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-image-6.1.0-27-amd64-dbgsym", Ecosystem: "Debian:12", Manager: "dpkg"}) {
		t.Fatal("IsKernelImagePackage accepted Debian kernel debug symbols")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-image-generic", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}) {
		t.Fatal("IsKernelImagePackage accepted dpkg meta package")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Manager: "rpm"}) {
		t.Fatal("IsKernelImagePackage accepted Debian image under rpm manager")
	}
	if !IsKernelImagePackage(models.PackageInfo{Name: "linux-lts", Ecosystem: "Alpine:v3.20", Manager: "apk"}) {
		t.Fatal("IsKernelImagePackage rejected Alpine kernel image")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-lts-dev", Ecosystem: "Alpine:v3.20", Manager: "apk"}) {
		t.Fatal("IsKernelImagePackage accepted Alpine kernel dev package")
	}
	if !IsKernelImagePackage(models.PackageInfo{Name: "linux-image-6.8.0-45-generic"}) {
		t.Fatal("IsKernelImagePackage fallback rejected concrete kernel image")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "linux-image-amd64"}) {
		t.Fatal("IsKernelImagePackage accepted kernel image meta package")
	}
	if IsKernelImagePackage(models.PackageInfo{Name: "openssl", Ecosystem: "Debian:12", Manager: "dpkg"}) {
		t.Fatal("IsKernelImagePackage accepted openssl")
	}
}

func TestSameKernelTrack(t *testing.T) {
	a := aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Debian:12")
	b := aptPkg("linux-image-6.1.0-28-amd64", "6.1.120-1", "x86_64", "Debian:12")
	if !SameKernelTrack(a, b) {
		t.Fatal("same Debian track across ABI bump should match")
	}
	differentArch := aptPkg("linux-image-6.1.0-28-amd64", "6.1.120-1", "arm64", "Debian:12")
	if SameKernelTrack(a, differentArch) {
		t.Fatal("different canonical arch must not match")
	}
	differentFlavor := aptPkg("linux-image-6.1.0-28-cloud-amd64", "6.1.120-1", "amd64", "Debian:12")
	if SameKernelTrack(a, differentFlavor) {
		t.Fatal("different kernel flavor must not match")
	}
	ubuntu := aptPkg("linux-image-6.8.0-31-generic", "6.8.0-31.31", "amd64", "Ubuntu:24.04")
	if SameKernelTrack(a, ubuntu) {
		t.Fatal("different flavor generic vs amd64 must not match")
	}
	rpmA := rpmPkg("kernel-core", "5.14.0-427.el9", "x86_64", "Red Hat")
	rpmB := rpmPkg("kernel", "5.14.0-427.13.1.el9", "x86_64", "Red Hat")
	if !SameKernelTrack(rpmA, rpmB) {
		t.Fatal("paired RPM kernel track should match")
	}
	oracle := rpmA
	oracle.Ecosystem, oracle.Manager = "Oracle Linux:9", ""
	if !SameKernelTrack(oracle, rpmPkg("kernel", "5.14.0-427.13.1.el9", "x86_64", "ol")) {
		t.Fatal("Oracle Linux kernel without a manager lost its RPM track")
	}
	if SameKernelTrack(rpmA, rpmPkg("kernel-rt-core", "5.14.0-427.el9", "x86_64", "Red Hat")) {
		t.Fatal("RPM default and rt flavors must not match")
	}
	apkA := apkPkg("linux-lts", "6.6.42-r0", "x86_64")
	apkB := apkPkg("linux-lts", "6.6.45-r0", "aarch64")
	if SameKernelTrack(apkA, apkB) {
		t.Fatal("Alpine different arch must not match")
	}
	if !SameKernelTrack(apkA, apkPkg("linux-lts", "6.6.45-r0", "amd64")) {
		t.Fatal("Alpine same track should match")
	}
}

func TestEvaluateStrictPreconditions(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	makeFacts := func() models.SnapshotFacts {
		facts := kernelFacts(now)
		facts.Packages = []models.PackageInfo{aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Debian:12")}
		return facts
	}
	if got := Evaluate(models.Host{ID: "h1"}, makeFacts(), now, nil); got.RebootRequired || got.RebootObservation.State != models.ObservationStateAbsent || got.RunningPackage == nil {
		t.Fatalf("valid equal kernel assessment = %+v", got)
	}

	facts := makeFacts()
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, map[string]bool{"host": true}); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonStale {
		t.Fatalf("carried host assessment = %+v", got)
	}
	facts = makeFacts()
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, map[string]bool{"packages": true}); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonStale {
		t.Fatalf("carried packages assessment = %+v", got)
	}
	facts = makeFacts()
	facts.EvidenceSchemaVersion = 1
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonLegacyAgent {
		t.Fatalf("legacy schema assessment = %+v", got)
	}
	facts = makeFacts()
	facts.AgentCapabilities = []string{models.CapabilityEvidenceCoverageV1}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonSkipped {
		t.Fatalf("missing capability assessment = %+v", got)
	}
	facts = makeFacts()
	staleObs := now.Add(-models.DefaultMaxFreshnessAge - time.Second)
	facts.Host.KernelObservation.ObservedAt = &staleObs
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonStale {
		t.Fatalf("stale kernel observation assessment = %+v", got)
	}
	facts = makeFacts()
	facts.Host.KernelLivepatch = nil
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonPartial {
		t.Fatalf("nil livepatch assessment = %+v", got)
	}
	facts = makeFacts()
	facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent, Patches: []string{"livepatch"}}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); !got.Livepatched || got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonLivepatched {
		t.Fatalf("active livepatch assessment = %+v", got)
	}
	facts = makeFacts()
	facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonDenied {
		t.Fatalf("unknown livepatch assessment = %+v", got)
	}
	facts = makeFacts()
	facts.Host.Arch = ""
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("missing host arch assessment = %+v", got)
	}
	facts = makeFacts()
	facts.Packages = nil
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonPartial {
		t.Fatalf("empty package inventory assessment = %+v", got)
	}
}

func TestEvaluateDebianUbuntuAndBackports(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	debianFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		facts := kernelFacts(now)
		facts.Packages = pkgs
		return facts
	}
	oldPkg := aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Debian:12")
	newPkg := aptPkg("linux-image-6.1.0-28-amd64", "6.1.120-1", "amd64", "Debian:12")
	got := Evaluate(models.Host{ID: "h1"}, debianFacts(oldPkg, newPkg), now, nil)
	if !got.RebootRequired || got.RebootObservation.State != models.ObservationStatePresent || got.RebootObservation.Reason != "" {
		t.Fatalf("pending Debian reboot assessment = %+v", got)
	}
	if got.RunningPackage == nil || got.RunningPackage.Name != oldPkg.Name || got.RunningPackage.Version != "6.1.119-1" {
		t.Fatalf("Debian running package = %+v", got.RunningPackage)
	}
	if got.InstalledLatest == nil || got.InstalledLatest.Name != newPkg.Name || got.InstalledLatest.Version != "6.1.120-1" {
		t.Fatalf("Debian installed latest = %+v", got.InstalledLatest)
	}
	if got.RunningRelease != "6.1.0-27-amd64" || got.RunningBuild != "6.1.119-1" || got.RunningFlavor != "amd64" || got.RunningArch != "amd64" {
		t.Fatalf("Debian metadata = %+v", got)
	}

	facts := debianFacts(oldPkg, newPkg)
	facts.Host.KernelBuild = ""
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("missing KernelBuild = %+v", got)
	}

	facts = debianFacts(oldPkg, newPkg)
	facts.Host.Distro = "ubuntu"
	facts.Host.Kernel = "6.8.0-31-generic"
	facts.Host.KernelBuild = "31~22.04.1"
	facts.Packages = []models.PackageInfo{
		aptPkg("linux-image-6.8.0-31-generic", "6.8.0-31.31~22.04.1", "amd64", "Ubuntu:24.04"),
		aptPkg("linux-image-6.8.0-32-generic", "6.8.0-32.33~24.04.1", "amd64", "Ubuntu:24.04"),
	}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if !got.RebootRequired || got.RunningPackage == nil || got.RunningPackage.Version != "6.8.0-31.31~22.04.1" {
		t.Fatalf("Ubuntu pending reboot = %+v running=%+v", got, got.RunningPackage)
	}

	facts = debianFacts(oldPkg)
	facts.Host.Kernel = "6.6.6-custom"
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); !got.CustomKernel || got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonLivepatched {
		t.Fatalf("custom kernel = %+v", got)
	}

	facts = debianFacts(oldPkg)
	facts.Packages = []models.PackageInfo{aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "", "Debian:12")}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("empty kernel package arch = %+v", got)
	}

	facts = kernelFacts(now)
	facts.Host.KernelBuild = "6.1.119-1"
	facts.Packages = []models.PackageInfo{
		aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Debian:12"),
		aptPkg("linux-image-6.1.0-27-amd64-unsigned", "6.1.119-1", "amd64", "Debian:12"),
	}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RunningPackage == nil || got.RunningPackage.Name != "linux-image-6.1.0-27-amd64" {
		t.Fatalf("signed package should beat unsigned twin: %+v", got.RunningPackage)
	}

	facts = kernelFacts(now)
	facts.Host.KernelBuild = "6.1.119-1"
	facts.Packages = []models.PackageInfo{
		aptPkg("linux-image-6.1.0-27-amd64", "6.1.110-1", "amd64", "Debian:12"),
		aptPkg("linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12"),
	}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("ambiguous duplicate release candidates = %+v", got)
	}

	facts = kernelFacts(now)
	facts.Host.KernelBuild = "6.1.120-1"
	facts.Packages = []models.PackageInfo{
		aptPkg("linux-image-6.1.0-27-amd64", "6.1.110-1", "amd64", "Debian:12"),
		aptPkg("linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12"),
	}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RunningPackage == nil || got.RunningPackage.Version != "6.1.120-1" {
		t.Fatalf("KernelBuild should disambiguate duplicate release candidates: %+v", got.RunningPackage)
	}

	facts = kernelFacts(now)
	facts.Packages = []models.PackageInfo{aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Plan9:1")}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("unsupported comparator must not be treated as equality: %+v", got)
	}

	facts = kernelFacts(now)
	facts.Host.Kernel = "6.12.5-1-amd64"
	facts.Host.KernelBuild = "6.12.5-1~bpo12+1"
	facts.Packages = []models.PackageInfo{aptPkg("linux-image-6.12.5-1-amd64", "6.12.5-1~bpo12+2", "amd64", "Debian:12")}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if !got.RebootRequired || got.RunningPackage == nil || got.RunningPackage.Version != "6.12.5-1~bpo12+1" {
		t.Fatalf("backport version comparison = %+v running=%+v", got, got.RunningPackage)
	}
}

func TestParseDebianReleaseAndBackportPackages(t *testing.T) {
	cases := []struct {
		release string
		abi     string
		flavor  string
	}{
		{"6.1.0-27-amd64", "6.1.0-27", "amd64"},
		{"6.1.0-27-cloud-amd64", "6.1.0-27", "cloud-amd64"},
		{"6.1.0-0.deb12.25-amd64", "6.1.0-0.deb12.25", "amd64"},
		{"6.8.0-45-generic", "6.8.0-45", "generic"},
		{"6.8.0-1015-oracle", "6.8.0-1015", "oracle"},
		{"6.11.5+bpo-amd64", "6.11.5+bpo", "amd64"},
		{"6.11.5+bpo-cloud-amd64", "6.11.5+bpo", "cloud-amd64"},
		{"6.12.1-custom", "6.12.1", "custom"},
	}
	for _, tc := range cases {
		abi, flavor, normalized, ok := parseDebianRelease(tc.release)
		if !ok || abi != tc.abi || flavor != tc.flavor || normalized != tc.release {
			t.Fatalf("parseDebianRelease(%q) = (%q, %q, %q, %v)", tc.release, abi, flavor, normalized, ok)
		}
	}
	c, ok := parseDebianKernelPackage(aptPkg("linux-image-6.11.5+bpo-amd64", "6.11.5-1~bpo12+1", "amd64", "Debian:12"))
	if !ok || c.abi != "6.11.5+bpo" || c.flavor != "amd64" || c.release != "6.11.5+bpo-amd64" {
		t.Fatalf("backport package parse = %+v, ok=%v", c, ok)
	}
	for _, name := range []string{"linux-image-6.1.0-27-amd64-dbg", "linux-image-6.1.0-27-amd64-dbgsym", "linux-image-unsigned-6.8.0-45-generic-dbgsym"} {
		if _, ok := parseDebianKernelPackage(aptPkg(name, "6.1.119-1", "amd64", "Debian:12")); ok {
			t.Fatalf("parseDebianKernelPackage accepted debug package %q", name)
		}
	}
}

func TestEvaluateDebianBackportAndMetaExclusion(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	backportPkg := aptPkg("linux-image-6.11.5+bpo-amd64", "6.11.5-1~bpo12+1", "amd64", "Debian:12")
	oldPkg := aptPkg("linux-image-6.1.0-27-amd64", "6.1.119-1", "amd64", "Debian:12")

	facts := kernelFacts(now)
	facts.Host.Kernel = "6.11.5+bpo-amd64"
	facts.Host.KernelVersion = "6.11.5+bpo-amd64"
	facts.Host.KernelBuild = "6.11.5-1~bpo12+1"
	facts.Packages = []models.PackageInfo{backportPkg}
	got := Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RebootRequired || got.RebootObservation.State != models.ObservationStateAbsent || got.RunningFlavor != "amd64" {
		t.Fatalf("running backport assessment = %+v", got)
	}
	if got.RunningPackage == nil || got.RunningPackage.Name != backportPkg.Name {
		t.Fatalf("running backport package = %+v", got.RunningPackage)
	}

	facts = kernelFacts(now)
	facts.Packages = []models.PackageInfo{oldPkg, backportPkg}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if !got.RebootRequired || got.RebootObservation.State != models.ObservationStatePresent || got.InstalledLatest == nil || got.InstalledLatest.Name != backportPkg.Name {
		t.Fatalf("older kernel with backport installed = %+v latest=%+v", got, got.InstalledLatest)
	}

	for _, source := range []string{"linux-meta", "linux-meta-oracle"} {
		metaPkg := aptPkg("linux-image-6.1.0-28-amd64", "6.1.120-1", "amd64", "Debian:12")
		metaPkg.Source = source
		facts = kernelFacts(now)
		facts.Packages = []models.PackageInfo{oldPkg, metaPkg}
		got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
		if got.RebootRequired || got.RebootObservation.State != models.ObservationStateAbsent || got.InstalledLatest == nil || got.InstalledLatest.Name != oldPkg.Name {
			t.Fatalf("linux-meta source %q not excluded: %+v latest=%+v", source, got, got.InstalledLatest)
		}
	}
}

func TestEvaluateRPMNormalizationPairingAndFailures(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	rpmFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		facts := kernelFacts(now)
		facts.Host.Distro = "rhel"
		facts.Host.Kernel = "5.14.0-427.el9.x86_64"
		facts.Host.KernelBuild = ""
		facts.Host.Arch = "amd64"
		facts.Packages = pkgs
		return facts
	}
	oldCore := rpmPkg("kernel-core", "5.14.0-427.el9", "x86_64", "Red Hat")
	oldMeta := rpmPkg("kernel", "5.14.0-427.el9", "x86_64", "Red Hat")
	newCore := rpmPkg("kernel-core", "5.14.0-427.13.1.el9", "x86_64", "Red Hat")
	got := Evaluate(models.Host{ID: "h1"}, rpmFacts(oldMeta, oldCore), now, nil)
	if got.RebootObservation.State != models.ObservationStateAbsent || got.RunningPackage == nil || got.RunningPackage.Name != "kernel-core" || got.RunningFlavor != "default" || got.RunningArch != "amd64" {
		t.Fatalf("paired RPM equal assessment = %+v running=%+v", got, got.RunningPackage)
	}
	if got.RunningPackage.Ecosystem != "Red Hat" {
		t.Fatalf("RPM running package ecosystem altered: %q", got.RunningPackage.Ecosystem)
	}

	got = Evaluate(models.Host{ID: "h1"}, rpmFacts(oldCore, newCore), now, nil)
	if !got.RebootRequired || got.RunningPackage == nil || got.RunningPackage.Version != "5.14.0-427.el9" || got.InstalledLatest == nil || got.InstalledLatest.Version != "5.14.0-427.13.1.el9" {
		t.Fatalf("RPM pending reboot = %+v running=%+v latest=%+v", got, got.RunningPackage, got.InstalledLatest)
	}

	facts := rpmFacts(oldCore)
	facts.Host.Kernel = "5.14.0-427.el9"
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("RPM release without explicit arch must fail closed = %+v", got)
	}

	facts = rpmFacts(oldCore)
	facts.Host.Kernel = "5.14.0-427.el9.aarch64"
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("RPM arch mismatch = %+v", got)
	}

	facts = rpmFacts(oldCore)
	facts.Packages = []models.PackageInfo{rpmPkg("kernel-core", "5.14.0-427.el9", "", "Red Hat")}
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("RPM empty arch = %+v", got)
	}

	facts = rpmFacts(rpmPkg("kernel-uek-core", "5.15.0-206.el8uek", "x86_64", "Oracle"))
	facts.Host.Kernel = "5.15.0-206.el8uek.x86_64"
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RunningFlavor != "uek" || got.RebootObservation.State != models.ObservationStateAbsent {
		t.Fatalf("RPM UEK assessment = %+v", got)
	}

	facts = rpmFacts(rpmPkg("kernel-rt-core", "5.14.0-427.13.1.rt24.80.el9", "x86_64", "Red Hat"))
	facts.Host.Kernel = "5.14.0-427.13.1.rt24.80.el9.x86_64"
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RunningFlavor != "rt" || got.RebootObservation.State != models.ObservationStateAbsent {
		t.Fatalf("RPM RT assessment = %+v", got)
	}

	facts = rpmFacts(oldCore)
	facts.Host.Kernel = "6.6.6-custom.x86_64"
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); !got.CustomKernel || got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonLivepatched {
		t.Fatalf("RPM custom kernel = %+v", got)
	}

	facts = rpmFacts(rpmPkg("kernel-core", "5.14.0-427.el9", "x86_64", "UnknownOS:1"))
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonUnsupported {
		t.Fatalf("RPM unsupported ecosystem = %+v", got)
	}

	facts = rpmFacts(
		rpmPkg("kernel-core", "5.14.0-427.el9", "x86_64", "Red Hat"),
		rpmPkg("kernel-default", "5.14.0-427.el9", "x86_64", "Red Hat"),
	)
	if got := Evaluate(models.Host{ID: "h1"}, facts, now, nil); got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("RPM ambiguous distinct packages = %+v", got)
	}

	facts = kernelFacts(now)
	facts.Host.Distro = ""
	facts.Host.Kernel = "5.14.0-427.37.1-default"
	facts.Host.KernelVersion = "5.14.0-427.37.1-default"
	facts.Host.KernelBuild = ""
	facts.Host.Arch = "amd64"
	facts.Packages = []models.PackageInfo{rpmPkg("kernel-default", "5.14.0-427.37.1", "x86_64", "SUSE:15")}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("omitted-arch RPM release with empty distro must fail closed = %+v", got)
	}

	facts = kernelFacts(now)
	facts.Host.Distro = "opensuse-leap"
	facts.Host.Kernel = "5.14.0-427.37.1-default"
	facts.Host.KernelVersion = "5.14.0-427.37.1-default"
	facts.Host.KernelBuild = ""
	facts.Host.Arch = "amd64"
	facts.Packages = []models.PackageInfo{rpmPkg("kernel-default", "5.14.0-427.37.1", "x86_64", "SUSE:15")}
	got = Evaluate(models.Host{ID: "h1"}, facts, now, nil)
	if got.RebootObservation.State != models.ObservationStateAbsent || got.RunningFlavor != "default" || got.RunningArch != "amd64" {
		t.Fatalf("explicit SUSE omitted-arch release = %+v", got)
	}
}

func TestEvaluateAlpineMissingArchGuard(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	alpineFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		facts := kernelFacts(now)
		facts.Host.Distro = "alpine"
		facts.Host.Kernel = "6.6.42-0-lts"
		facts.Host.KernelBuild = ""
		facts.Host.Arch = "amd64"
		facts.Packages = pkgs
		return facts
	}
	got := Evaluate(models.Host{ID: "h1"}, alpineFacts(apkPkg("linux-lts", "6.6.42-r0", "x86_64")), now, nil)
	if got.RebootObservation.State != models.ObservationStateAbsent || got.RunningPackage == nil || got.RunningPackage.Version != "6.6.42-r0" || got.RunningFlavor != "lts" {
		t.Fatalf("Alpine equal assessment = %+v running=%+v", got, got.RunningPackage)
	}

	got = Evaluate(models.Host{ID: "h1"}, alpineFacts(
		apkPkg("linux-lts", "6.6.42-r0", "x86_64"),
		apkPkg("linux-lts", "6.6.45-r0", "x86_64"),
	), now, nil)
	if !got.RebootRequired || got.InstalledLatest == nil || got.InstalledLatest.Version != "6.6.45-r0" {
		t.Fatalf("Alpine pending reboot = %+v latest=%+v", got, got.InstalledLatest)
	}

	got = Evaluate(models.Host{ID: "h1"}, alpineFacts(apkPkg("linux-lts", "6.6.42-r0", "")), now, nil)
	if got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("Alpine missing arch must be ambiguous = %+v", got)
	}

	got = Evaluate(models.Host{ID: "h1"}, alpineFacts(apkPkg("linux-lts", "6.6.42-r0", "aarch64")), now, nil)
	if got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonAmbiguous {
		t.Fatalf("Alpine wrong arch must be ambiguous = %+v", got)
	}

	got = Evaluate(models.Host{ID: "h1"}, alpineFacts(apkPkg("linux-virt", "6.6.42-r0", "x86_64")), now, nil)
	if !got.CustomKernel || got.RebootObservation.State != models.ObservationStateUnknown || got.RebootObservation.Reason != models.ObservationReasonLivepatched {
		t.Fatalf("Alpine custom flavor = %+v", got)
	}
}
