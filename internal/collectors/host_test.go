//go:build linux

package collectors

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestParseProcVersionBuild(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "debian",
			in:   "Linux version 6.1.0-27-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2025-01-18)",
			want: "6.1.119-1",
		},
		{
			name: "debian deb12u1 attached",
			in:   "Linux version 6.1.0-27-amd64 (debian-kernel@lists.debian.org) #1 SMP Debian 6.1.119-1+deb12u1 (2025-02-01)",
			want: "6.1.119-1+deb12u1",
		},
		{
			name: "debian backport attached",
			in:   "Linux version 6.12.5-1-amd64 (debian-kernel@lists.debian.org) #1 SMP Debian 6.12.5-1~bpo12+1 (2025-03-01)",
			want: "6.12.5-1~bpo12+1",
		},
		{
			name: "debian suffix separated",
			in:   "Linux version 6.1.0-27-amd64 () #1 SMP Debian 6.1.119-1 +deb12u1",
			want: "6.1.119-1+deb12u1",
		},
		{
			name: "ubuntu plain",
			in:   "Linux version 6.8.0-45-generic (buildd@lcy02) (gcc (Ubuntu 13.2.0) 13.2.0) #45-Ubuntu SMP PREEMPT_DYNAMIC",
			want: "45",
		},
		{
			name: "ubuntu tilde release",
			in:   "Linux version 6.8.0-31-generic (buildd@lcy02) #31~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC",
			want: "31~22.04.1",
		},
		{
			name: "ubuntu dotted",
			in:   "Linux version 6.8.0-45-generic (buildd@lcy02) #45.46-Ubuntu SMP PREEMPT_DYNAMIC",
			want: "45.46",
		},
		{
			name: "alpine",
			in:   "Linux version 6.6.50-0-lts (buildozer@build-6-6-x86_64) #1-Alpine SMP PREEMPT_DYNAMIC",
			want: "1",
		},
		{
			name: "rpm",
			in:   "Linux version 5.14.0-427.el9.x86_64 (mockbuild@x86-01) #1 SMP PREEMPT_DYNAMIC",
			want: "1",
		},
		{
			name: "compiler debian string ignored",
			in:   "Linux version 6.6.1-custom (builder@host) (gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC",
			want: "1",
		},
		{
			name: "empty",
			in:   "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseProcVersionBuild(tc.in); got != tc.want {
				t.Fatalf("ParseProcVersionBuild(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func writeKernelFixture(t *testing.T, procRoot, sysRoot, version string) {
	t.Helper()
	for path, content := range map[string]string{
		filepath.Join(procRoot, "sys", "kernel", "osrelease"): "6.1.0-27-amd64\n",
		filepath.Join(procRoot, "version"):                    version,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.MkdirAll(sysRoot, 0o755); err != nil {
		t.Fatalf("mkdir sys root: %v", err)
	}
}

func writeLivepatchEntry(t *testing.T, sysRoot, name, enabled string) {
	t.Helper()
	dir := filepath.Join(sysRoot, "kernel", "livepatch", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir livepatch entry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "enabled"), []byte(enabled), 0o600); err != nil {
		t.Fatalf("write enabled: %v", err)
	}
}

func TestCollectHostKernelFromFSLivepatchInspection(t *testing.T) {
	debianVersion := "Linux version 6.1.0-27-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2025-01-18)"

	t.Run("clean system without livepatch", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		version, build, livepatch, obs := collectHostKernelFromFS(procRoot, sysRoot)
		if !strings.Contains(version, "Linux version 6.1.0-27-amd64") {
			t.Fatalf("KernelVersion = %q", version)
		}
		if build != "6.1.119-1" {
			t.Fatalf("KernelBuild = %q, want 6.1.119-1", build)
		}
		if obs == nil || obs.State != models.ObservationStatePresent || obs.Reason != "" ||
			obs.SchemaVersion != models.CurrentObservationSchemaVersion || obs.ObservedAt == nil || obs.ObservedAt.IsZero() {
			t.Fatalf("KernelObservation = %+v, want present with observed_at", obs)
		}
		if livepatch == nil || livepatch.State != models.ObservationStateAbsent || livepatch.Active {
			t.Fatalf("KernelLivepatch = %+v, want absent", livepatch)
		}
	})

	t.Run("active kpatch provider", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "kpatch_6_1_119", "1\n")
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "kpatch" {
			t.Fatalf("KernelLivepatch = %+v, want active kpatch", livepatch)
		}
	})

	t.Run("active canonical provider", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "canonical-livepatch", "1\n")
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "canonical-livepatch" {
			t.Fatalf("KernelLivepatch = %+v, want active canonical-livepatch", livepatch)
		}
	})

	t.Run("active sysfs klp provider", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "patch-1", "1\n")
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "sysfs_klp" {
			t.Fatalf("KernelLivepatch = %+v, want active sysfs_klp", livepatch)
		}
	})

	t.Run("disabled patch stays absent", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "patch-1", "0\n")
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || livepatch.Active || livepatch.State != models.ObservationStateAbsent {
			t.Fatalf("KernelLivepatch = %+v, want inactive/absent", livepatch)
		}
	})

	t.Run("disabled sysfs patch does not skip active ksplice", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "patch-1", "0\n")
		if err := os.MkdirAll(filepath.Join(sysRoot, "kernel", "ksplice", "patchA"), 0o755); err != nil {
			t.Fatalf("mkdir ksplice: %v", err)
		}
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "ksplice" {
			t.Fatalf("KernelLivepatch = %+v, want active ksplice", livepatch)
		}
	})

	t.Run("truncated enabled file", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "patch-1", strings.Repeat("1", maxLivepatchEnabledBytes+1))
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || livepatch.State != models.ObservationStateUnknown ||
			livepatch.Reason != models.ObservationReasonTruncated ||
			livepatch.Detail != "livepatch_enabled_truncated" {
			t.Fatalf("KernelLivepatch = %+v, want unknown/truncated", livepatch)
		}
	})

	t.Run("truncated proc version", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, strings.Repeat("v", maxProcVersionBytes+1))
		version, build, _, obs := collectHostKernelFromFS(procRoot, sysRoot)
		if version != "" || build != "" {
			t.Fatalf("truncated kernel metadata trusted: version=%q build=%q", version, build)
		}
		if obs == nil || obs.State != models.ObservationStateUnknown || obs.Reason != models.ObservationReasonTruncated {
			t.Fatalf("KernelObservation = %+v, want unknown/truncated", obs)
		}
	})

	t.Run("malformed enabled file", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		writeLivepatchEntry(t, sysRoot, "patch-1", "yes\n")
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || livepatch.State != models.ObservationStateUnknown ||
			livepatch.Reason != models.ObservationReasonPartial || livepatch.Detail != "malformed_livepatch_enabled" {
			t.Fatalf("KernelLivepatch = %+v, want unknown/partial malformed_livepatch_enabled", livepatch)
		}
	})

	t.Run("too many entries truncated", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		for i := 0; i <= models.MaxKernelLivepatchEntries; i++ {
			writeLivepatchEntry(t, sysRoot, "patch-"+strings.Repeat("x", i%3)+string(rune('a'+i%26))+strings.Repeat("y", i/26), "2")
		}
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || livepatch.State != models.ObservationStateUnknown || livepatch.Reason != models.ObservationReasonTruncated {
			t.Fatalf("KernelLivepatch = %+v, want unknown/truncated", livepatch)
		}
	})

	t.Run("ksplice directories", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		kspliceDir := filepath.Join(sysRoot, "kernel", "ksplice")
		if err := os.MkdirAll(filepath.Join(kspliceDir, "patchA"), 0o755); err != nil {
			t.Fatalf("mkdir ksplice: %v", err)
		}
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "ksplice" {
			t.Fatalf("KernelLivepatch = %+v, want active ksplice", livepatch)
		}

		procRoot2, sysRoot2 := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot2, sysRoot2, debianVersion)
		if err := os.MkdirAll(filepath.Join(procRoot2, "ksplice"), 0o755); err != nil {
			t.Fatalf("mkdir proc ksplice: %v", err)
		}
		_, _, livepatch, _ = collectHostKernelFromFS(procRoot2, sysRoot2)
		if livepatch == nil || !livepatch.Active || livepatch.Provider != "ksplice" || livepatch.State != models.ObservationStatePresent {
			t.Fatalf("KernelLivepatch = %+v, want active proc ksplice", livepatch)
		}
	})

	t.Run("missing version partial", func(t *testing.T) {
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		if err := os.Remove(filepath.Join(procRoot, "version")); err != nil {
			t.Fatalf("remove version: %v", err)
		}
		_, _, _, obs := collectHostKernelFromFS(procRoot, sysRoot)
		if obs == nil || obs.State != models.ObservationStateUnknown || obs.Reason != models.ObservationReasonPartial {
			t.Fatalf("KernelObservation = %+v, want unknown/partial", obs)
		}
	})

	t.Run("permission denied", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses permission bits")
		}
		procRoot, sysRoot := t.TempDir(), t.TempDir()
		writeKernelFixture(t, procRoot, sysRoot, debianVersion)
		versionPath := filepath.Join(procRoot, "version")
		if err := os.Chmod(versionPath, 0); err != nil {
			t.Fatalf("chmod version: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(versionPath, 0o600) })
		_, _, _, obs := collectHostKernelFromFS(procRoot, sysRoot)
		if obs == nil || obs.State != models.ObservationStateUnknown || obs.Reason != models.ObservationReasonDenied {
			t.Fatalf("KernelObservation = %+v, want unknown/denied", obs)
		}

		livepatchDir := filepath.Join(sysRoot, "kernel", "livepatch")
		if err := os.MkdirAll(livepatchDir, 0o755); err != nil {
			t.Fatalf("mkdir livepatch: %v", err)
		}
		if err := os.Chmod(livepatchDir, 0); err != nil {
			t.Fatalf("chmod livepatch: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(livepatchDir, 0o755) })
		_, _, livepatch, _ := collectHostKernelFromFS(procRoot, sysRoot)
		if livepatch == nil || livepatch.State != models.ObservationStateUnknown || livepatch.Reason != models.ObservationReasonDenied {
			t.Fatalf("KernelLivepatch = %+v, want unknown/denied", livepatch)
		}
	})
}

func TestCollectHostPopulatesKernelMetadata(t *testing.T) {
	host, err := CollectHost(context.Background())
	if err != nil {
		t.Fatalf("CollectHost: %v", err)
	}
	if want := ebpf.ReadVerifiedResolvConfNameservers("/etc/resolv.conf"); !slices.Equal(host.DNSResolvers, want) {
		t.Fatalf("DNSResolvers = %v, want verified resolvers %v", host.DNSResolvers, want)
	}
	if host.KernelObservation == nil || host.KernelObservation.State != models.ObservationStatePresent {
		t.Fatalf("KernelObservation = %+v, want present", host.KernelObservation)
	}
	if host.KernelVersion == "" || host.KernelBuild == "" {
		t.Fatalf("kernel metadata missing: version=%q build=%q", host.KernelVersion, host.KernelBuild)
	}
	if host.KernelLivepatch == nil {
		t.Fatal("KernelLivepatch = nil, want absent/present info")
	}
}

func TestCollectNodePostureKernelCapabilities(t *testing.T) {
	t.Run("present kernel metadata with livepatch", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		writeHostTestFile(t, root, "proc/version", "Linux version 6.1.0-27-amd64 () #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2025-01-18)\n")
		writeHostTestFile(t, root, "sys/kernel/livepatch/patch-1/enabled", "1\n")

		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		if facts.EvidenceSchemaVersion != models.CurrentEvidenceSchemaVersion {
			t.Fatalf("EvidenceSchemaVersion = %d, want %d", facts.EvidenceSchemaVersion, models.CurrentEvidenceSchemaVersion)
		}
		wantCaps := []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture}
		if strings.Join(facts.AgentCapabilities, ",") != strings.Join(wantCaps, ",") {
			t.Fatalf("AgentCapabilities = %v, want sorted %v", facts.AgentCapabilities, wantCaps)
		}
		if facts.Host.KernelVersion == "" || facts.Host.KernelBuild != "6.1.119-1" {
			t.Fatalf("kernel metadata = version:%q build:%q", facts.Host.KernelVersion, facts.Host.KernelBuild)
		}
		if facts.Host.KernelObservation == nil || facts.Host.KernelObservation.State != models.ObservationStatePresent ||
			facts.Host.KernelObservation.ObservedAt == nil || facts.Host.KernelObservation.ObservedAt.IsZero() {
			t.Fatalf("KernelObservation = %+v, want present with observed_at", facts.Host.KernelObservation)
		}
		if facts.Host.KernelLivepatch == nil || !facts.Host.KernelLivepatch.Active || facts.Host.KernelLivepatch.Provider != "sysfs_klp" {
			t.Fatalf("KernelLivepatch = %+v, want active sysfs_klp", facts.Host.KernelLivepatch)
		}
		hostReport := facts.CollectorReports["host"]
		if hostReport.SchemaVersion != models.CurrentEvidenceSchemaVersion || hostReport.Status != models.CollectorStatusComplete || !hostReport.Authoritative {
			t.Fatalf("host report = %+v, want complete authoritative schema v2", hostReport)
		}
		if strings.Join(hostReport.Capabilities, ",") != models.CapabilityKernelPosture {
			t.Fatalf("host capabilities = %v, want [%s]", hostReport.Capabilities, models.CapabilityKernelPosture)
		}
	})

	t.Run("missing proc version keeps host report but omits capability", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		if facts.Host.KernelObservation == nil || facts.Host.KernelObservation.State != models.ObservationStateUnknown ||
			facts.Host.KernelObservation.Reason != models.ObservationReasonPartial {
			t.Fatalf("KernelObservation = %+v, want unknown/partial", facts.Host.KernelObservation)
		}
		if len(facts.AgentCapabilities) != 1 || facts.AgentCapabilities[0] != models.CapabilityEvidenceCoverageV1 {
			t.Fatalf("AgentCapabilities = %v, want only evidence_coverage_v1", facts.AgentCapabilities)
		}
		hostReport := facts.CollectorReports["host"]
		if hostReport.Status != models.CollectorStatusComplete || !hostReport.Authoritative {
			t.Fatalf("host report = %+v, want complete authoritative", hostReport)
		}
		if len(hostReport.Capabilities) != 0 {
			t.Fatalf("host capabilities = %v, want empty", hostReport.Capabilities)
		}
	})

	t.Run("malformed livepatch metadata", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		writeHostTestFile(t, root, "proc/version", "Linux version 6.1.0-27-amd64 () #1 SMP Debian 6.1.119-1\n")
		writeHostTestFile(t, root, "sys/kernel/livepatch/patch-1/enabled", "bogus\n")
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		if facts.Host.KernelLivepatch == nil || facts.Host.KernelLivepatch.State != models.ObservationStateUnknown ||
			facts.Host.KernelLivepatch.Reason != models.ObservationReasonPartial ||
			facts.Host.KernelLivepatch.Detail != "malformed_livepatch_enabled" {
			t.Fatalf("KernelLivepatch = %+v, want unknown/partial malformed_livepatch_enabled", facts.Host.KernelLivepatch)
		}
		if facts.Host.KernelObservation == nil || facts.Host.KernelObservation.State != models.ObservationStatePresent {
			t.Fatalf("KernelObservation = %+v, want present", facts.Host.KernelObservation)
		}
	})
}
