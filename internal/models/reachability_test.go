package models

import (
	"strings"
	"testing"
)

func TestValidReachability(t *testing.T) {
	valid := []Reachability{Reachable, NotObserved, Unknown}
	for _, value := range valid {
		if !ValidReachability(value) {
			t.Fatalf("ValidReachability(%q) = false, want true", value)
		}
	}
	invalid := []Reachability{"", "reachable ", "REACHABLE", "present", "not-observed"}
	for _, value := range invalid {
		if ValidReachability(value) {
			t.Fatalf("ValidReachability(%q) = true, want false", value)
		}
	}
	if Reachable != "reachable" || NotObserved != "not_observed" || Unknown != "unknown" {
		t.Fatalf("reachability enum values changed: %q %q %q", Reachable, NotObserved, Unknown)
	}
	if ReachabilityVerdictVersion != "v1" {
		t.Fatalf("verdict version = %q, want v1", ReachabilityVerdictVersion)
	}
}

func TestLoadedLibraryEvidenceHashDeterminism(t *testing.T) {
	lib := LoadedLibrary{
		PID:          4242,
		ProcessStart: 987654321,
		Device:       "8:1",
		Inode:        12345,
		BuildID:      "abc123",
		SONAME:       "libssl.so.3",
		PackageName:  "openssl",
		Version:      "3.0.13",
		Architecture: "amd64",
		NamespaceID:  "mntns-1",
		Deleted:      true,
		Provenance:   "dpkg_owner",
	}
	first := LoadedLibraryEvidenceHash(lib)
	second := LoadedLibraryEvidenceHash(lib)
	if first != second {
		t.Fatalf("hash not deterministic: %q != %q", first, second)
	}
	if !strings.HasPrefix(first, "sha256:") || len(first) != len("sha256:")+64 {
		t.Fatalf("hash format = %q", first)
	}

	variants := []LoadedLibrary{lib, lib, lib, lib, lib, lib, lib, lib, lib, lib, lib, lib}
	variants[0].PID++
	variants[1].ProcessStart++
	variants[2].Device = "8:2"
	variants[3].Inode++
	variants[4].BuildID = "other"
	variants[5].SONAME = "libssl.so.1.1"
	variants[6].PackageName = "openssl1.1"
	variants[7].Version = "3.0.14"
	variants[8].Architecture = "arm64"
	variants[9].NamespaceID = "mntns-2"
	variants[10].Deleted = false
	variants[11].Provenance = "elf_soname_only"
	for i, variant := range variants {
		if hash := LoadedLibraryEvidenceHash(variant); hash == first {
			t.Fatalf("variant %d produced identical hash", i)
		}
	}
}
