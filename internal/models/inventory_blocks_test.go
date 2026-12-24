package models

import (
	"strings"
	"testing"
)

func TestCanonicalPackagesJSONDeterministic(t *testing.T) {
	packages := []PackageInfo{
		{Name: "openssl", Version: "3.0.13-1ubuntu1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg", Origin: "ubuntu"},
		{Name: "curl", Version: "8.5.0-2ubuntu10.1", Ecosystem: "deb", Manager: "dpkg"},
	}
	wantRaw := `[{"name":"openssl","version":"3.0.13-1ubuntu1","arch":"amd64","ecosystem":"deb","manager":"dpkg","origin":"ubuntu"},{"name":"curl","version":"8.5.0-2ubuntu10.1","ecosystem":"deb","manager":"dpkg"}]`
	const wantDigest = "8257a084e11bc1a2e9baf9ba012e339e70f48a1aa3bb72502f300a141b9aa172"

	rawA, digestA, err := CanonicalPackagesJSON(packages)
	if err != nil {
		t.Fatalf("CanonicalPackagesJSON() error = %v", err)
	}
	rawB, digestB, err := CanonicalPackagesJSON(packages)
	if err != nil {
		t.Fatalf("CanonicalPackagesJSON() second call error = %v", err)
	}
	if string(rawA) != wantRaw {
		t.Fatalf("CanonicalPackagesJSON() raw = %s, want %s", rawA, wantRaw)
	}
	if string(rawB) != string(rawA) || digestB != digestA {
		t.Fatal("CanonicalPackagesJSON() not deterministic across calls")
	}
	if digestA != wantDigest {
		t.Fatalf("CanonicalPackagesJSON() digest = %s, want %s", digestA, wantDigest)
	}
	if got := InventoryBlockDigest(rawA); got != digestA {
		t.Fatalf("InventoryBlockDigest(raw) = %s, want %s", got, digestA)
	}
}

func TestCanonicalContainerPackagesJSONDeterministic(t *testing.T) {
	packages := []ContainerPackageInfo{
		{
			ContainerID:   "abc123",
			ContainerName: "web",
			Image:         "nginx:1.25",
			Name:          "zlib1g",
			Version:       "1:1.2.13.dfsg-1ubuntu4",
			Arch:          "amd64",
			Ecosystem:     "deb",
			Manager:       "dpkg",
		},
	}
	wantRaw := `[{"container_id":"abc123","container_name":"web","image":"nginx:1.25","name":"zlib1g","version":"1:1.2.13.dfsg-1ubuntu4","arch":"amd64","ecosystem":"deb","manager":"dpkg"}]`
	const wantDigest = "e5b2b33051f6e500e15f5bb677d757a0da691e1d98ec05e65b5b7ef982c2b17a"

	rawA, digestA, err := CanonicalContainerPackagesJSON(packages)
	if err != nil {
		t.Fatalf("CanonicalContainerPackagesJSON() error = %v", err)
	}
	rawB, digestB, err := CanonicalContainerPackagesJSON(packages)
	if err != nil {
		t.Fatalf("CanonicalContainerPackagesJSON() second call error = %v", err)
	}
	if string(rawA) != wantRaw {
		t.Fatalf("CanonicalContainerPackagesJSON() raw = %s, want %s", rawA, wantRaw)
	}
	if string(rawB) != string(rawA) || digestB != digestA {
		t.Fatal("CanonicalContainerPackagesJSON() not deterministic across calls")
	}
	if digestA != wantDigest {
		t.Fatalf("CanonicalContainerPackagesJSON() digest = %s, want %s", digestA, wantDigest)
	}
	if got := InventoryBlockDigest(rawA); got != digestA {
		t.Fatalf("InventoryBlockDigest(raw) = %s, want %s", got, digestA)
	}
}

func TestCanonicalInventoryJSONEmpty(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func() ([]byte, string, error)
	}{
		{name: "nil packages", run: func() ([]byte, string, error) { return CanonicalPackagesJSON(nil) }},
		{name: "empty packages", run: func() ([]byte, string, error) { return CanonicalPackagesJSON([]PackageInfo{}) }},
		{name: "nil container packages", run: func() ([]byte, string, error) { return CanonicalContainerPackagesJSON(nil) }},
		{name: "empty container packages", run: func() ([]byte, string, error) { return CanonicalContainerPackagesJSON([]ContainerPackageInfo{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, digest, err := tc.run()
			if err != nil {
				t.Fatalf("error = %v, want nil", err)
			}
			if raw != nil {
				t.Fatalf("raw = %q, want nil", raw)
			}
			if digest != "" {
				t.Fatalf("digest = %q, want empty", digest)
			}
		})
	}
}

func TestInventoryDigestValidation(t *testing.T) {
	valid := strings.Repeat("a", 64)
	if !IsValidInventoryDigest(valid) {
		t.Fatalf("IsValidInventoryDigest(%q) = false, want true", valid)
	}
	if !IsValidInventoryDigest("0123456789abcdef" + strings.Repeat("0", 48)) {
		t.Fatal("IsValidInventoryDigest rejected lowercase hex digest")
	}
	cases := []struct {
		name   string
		digest string
	}{
		{name: "empty", digest: ""},
		{name: "short", digest: strings.Repeat("a", 63)},
		{name: "long", digest: strings.Repeat("a", 65)},
		{name: "uppercase", digest: strings.Repeat("A", 64)},
		{name: "mixed uppercase", digest: "0123456789ABCDEF" + strings.Repeat("0", 48)},
		{name: "non hex", digest: strings.Repeat("g", 64)},
		{name: "whitespace", digest: " " + strings.Repeat("a", 63)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if IsValidInventoryDigest(tc.digest) {
				t.Fatalf("IsValidInventoryDigest(%q) = true, want false", tc.digest)
			}
		})
	}
}

func TestInventoryRefsIsEmpty(t *testing.T) {
	var nilRefs *SnapshotInventoryRefs
	if !nilRefs.IsEmpty() {
		t.Fatal("nil SnapshotInventoryRefs IsEmpty() = false, want true")
	}
	if !(&SnapshotInventoryRefs{}).IsEmpty() {
		t.Fatal("empty SnapshotInventoryRefs IsEmpty() = false, want true")
	}
	if (&SnapshotInventoryRefs{PackagesSHA256: strings.Repeat("a", 64)}).IsEmpty() {
		t.Fatal("SnapshotInventoryRefs with packages digest IsEmpty() = true, want false")
	}
	if (&SnapshotInventoryRefs{ContainerPackagesSHA256: strings.Repeat("b", 64)}).IsEmpty() {
		t.Fatal("SnapshotInventoryRefs with container digest IsEmpty() = true, want false")
	}
}

func TestCapabilityHasCapability(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		capability string
		want       bool
	}{
		{name: "single", header: CapabilityInventoryRefsV1, capability: CapabilityInventoryRefsV1, want: true},
		{name: "comma separated", header: "other, " + CapabilityInventoryRefsV1 + ", more", capability: CapabilityInventoryRefsV1, want: true},
		{name: "case insensitive header", header: "INVENTORY-REFS-V1", capability: CapabilityInventoryRefsV1, want: true},
		{name: "case insensitive capability", header: CapabilityInventoryRefsV1, capability: "Inventory-Refs-V1", want: true},
		{name: "whitespace", header: "  other ,\t" + CapabilityInventoryRefsV1 + "  ", capability: CapabilityInventoryRefsV1, want: true},
		{name: "absent", header: "other-capability", capability: CapabilityInventoryRefsV1, want: false},
		{name: "empty header", header: "", capability: CapabilityInventoryRefsV1, want: false},
		{name: "whitespace header", header: "   ", capability: CapabilityInventoryRefsV1, want: false},
		{name: "empty capability", header: CapabilityInventoryRefsV1, capability: "", want: false},
		{name: "prefix not a match", header: CapabilityInventoryRefsV1 + "-beta", capability: CapabilityInventoryRefsV1, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasCapability(tc.header, tc.capability); got != tc.want {
				t.Fatalf("HasCapability(%q, %q) = %v, want %v", tc.header, tc.capability, got, tc.want)
			}
		})
	}
}
