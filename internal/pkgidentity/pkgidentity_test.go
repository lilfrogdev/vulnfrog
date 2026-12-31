package pkgidentity

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

func TestKeyCanonicalization(t *testing.T) {
	for _, tc := range []struct{ raw, want Key }{
		{Key{" Red Hat:9 ", " LibX11 ", " 0:1.2-3 ", " x86_64 "}, Key{"rhel", "LibX11", "1.2-3", "amd64"}},
		{Key{"Ubuntu:24.04", " LibX11 ", " 0:1.2-3 ", "aarch64"}, Key{"ubuntu", "libx11", "0:1.2-3", "arm64"}},
		{Key{"ol", "Foo", "1:2", "any"}, Key{"oracle", "Foo", "1:2", "noarch"}},
		{Key{"Alpine:v3.21", "TZDATA", "1-r0", "ALL"}, Key{"alpine", "tzdata", "1-r0", "noarch"}},
		{Key{"Azure Linux:3", "Lib", "1:2", "x86_64"}, Key{"azure linux", "Lib", "1:2", "amd64"}},
	} {
		if got := Canonicalize(tc.raw); got != tc.want || got.Canonicalize() != got || !tc.raw.Equal(got) || !Equal(got, tc.raw) {
			t.Errorf("%+v canonicalized to %+v, want %+v", tc.raw, got, tc.want)
		}
	}
	for _, eco := range []string{"Red Hat", "Rocky", "AlmaLinux", "CentOS", "Fedora", "SUSE", "openSUSE", "Amazon Linux", "Oracle Linux", "Mariner", "Azure Linux", "rpm"} {
		if !IsCaseSensitive(eco) || Equal(Key{eco, "Lib", "0:1", "all"}, Key{eco, "lib", "1", "noarch"}) {
			t.Errorf("RPM name case lost for %q", eco)
		}
	}
	for _, eco := range []string{"Debian", "Ubuntu", "Alpine", "npm", "PyPI", "dpkg", ""} {
		if IsCaseSensitive(eco) {
			t.Errorf("case sensitive ecosystem %q", eco)
		}
	}
	a := Key{"Debian", "lib", "1", "all"}
	if a.Equal(Key{"Debian", "lib", "1", "arm64"}) || a.Equal(Key{"Ubuntu", "lib", "1", "all"}) || a.Equal(Key{"Debian", "lib", "2", "all"}) {
		t.Fatal("distinct identities compared equal")
	}
}

func TestCaseSensitiveRPMFrontends(t *testing.T) {
	for _, eco := range []string{"dnf", "yum", "zypper", "DNF", "YUM", "ZYppEr"} {
		if !IsCaseSensitive(eco) {
			t.Errorf("IsCaseSensitive(%q) = false, want true", eco)
		}
		key := Key{Ecosystem: eco, Name: "LibX11", Version: "0:1.2-3", Arch: "x86_64"}.Canonicalize()
		if key.Name != "LibX11" || key.Version != "1.2-3" || key.Arch != "amd64" {
			t.Errorf("Canonicalize(%q) = %+v, want LibX11/1.2-3/amd64", eco, key)
		}
		if key.Equal(Key{Ecosystem: eco, Name: "libx11", Version: "1.2-3", Arch: "amd64"}) {
			t.Errorf("%q folded package name case", eco)
		}
	}
}

func TestMatchesArch(t *testing.T) {
	for _, pair := range [][2]string{{"amd64", "x86_64"}, {"arm64", "AARCH64"}, {"i686", "386"}, {"ppc64el", "ppc64le"}, {"armhf", "armv7hl"}, {"", "arm64"}, {"any", "s390x"}, {"all", "amd64"}, {"noarch", "riscv64"}} {
		if !MatchesArch(pair[0], pair[1]) || !MatchesArch(pair[1], pair[0]) {
			t.Errorf("expected compatible architectures: %v", pair)
		}
	}
	if MatchesArch("amd64", "arm64") || MatchesArch("i386", "x86_64") {
		t.Fatal("distinct architectures matched")
	}
}

func TestInferDebEcosystem(t *testing.T) {
	for _, tc := range []struct {
		version, origin, maintainer, fallback string
		eco, vendor                           string
		inferred                              bool
	}{
		{"1.0", "", "", "Ubuntu:24.04", "Ubuntu:24.04", "", true},
		{"1.0", "", "", "", "Debian", "", true},
		{"1.0", "", "Ubuntu Developers", "Debian", "Ubuntu", "", false},
		{"1.0-1ubuntu1", "", "Debian Maintainers", "Debian", "Ubuntu", "", false},
		{"1.0+deb12u1", "", "", "Ubuntu", "Debian", "", false},
		{"1.0", "Debian", "", "Ubuntu", "Debian", "", false},
		{"1~noble", " Ubuntu ", "", "Debian", "Ubuntu", "Ubuntu", false},
		{"1-1nodesource1", "", "", "Debian", models.EcosystemThirdParty, "NodeSource", false},
		{"2~ubuntu.24.04", "", "Docker <team@docker.com>", "Ubuntu", models.EcosystemThirdParty, "Docker", false},
	} {
		eco, vendor, inferred := InferDebEcosystem(tc.version, tc.origin, tc.maintainer, tc.fallback)
		if eco != tc.eco || vendor != tc.vendor || inferred != tc.inferred {
			t.Errorf("%+v: got (%q, %q, %t)", tc, eco, vendor, inferred)
		}
	}
}

func TestCanonicalProductID(t *testing.T) {
	rpm := CanonicalProductID("Red Hat:9", "LibX11", "0:1-2", "x86_64")
	if rpm != "pkg:rpm/redhat/LibX11@1-2?arch=amd64" || rpm != CanonicalProductID("rhel", "LibX11", "1-2", "amd64") {
		t.Fatalf("noncanonical RPM ID: %q", rpm)
	}
	for _, tc := range []struct{ ecosystem, name, version, arch, typ, namespace, pkg, canonicalArch string }{
		{"Debian:12", "LibC6", "2:1+deb12", "aarch64", "deb", "debian", "libc6", "arm64"},
		{"npm", "@Scope/Package", "1.0+build#5", "", "npm", "@scope", "package", ""},
		{"alpine", "curl", "8.0-r1", "all", "apk", "alpine", "curl", "noarch"},
		{"", "App #1", "v1?x&y", "", "generic", "", "app #1", ""},
		{"PyPI", "Foo_Bar", "1.0", "any", "pypi", "", "foo_bar", "noarch"},
		{"go", "example.com/App", "v1.2.3", "", "golang", "example.com", "app", ""},
	} {
		id := CanonicalProductID(tc.ecosystem, tc.name, tc.version, tc.arch)
		p, err := purl.Parse(id)
		if err != nil || p.Type != tc.typ || p.Namespace != tc.namespace || p.Name != tc.pkg || p.Version != tc.version || p.Qualifiers["arch"] != tc.canonicalArch {
			t.Errorf("product %q decoded to %+v, err=%v", id, p, err)
		}
	}
	if CanonicalProductID("npm", "", "1", "") != "" || CanonicalProductID("npm", "a", " ", "") != "" {
		t.Fatal("incomplete package has a product ID")
	}
	if got := CanonicalProductID("npm", "bad/../name", "1", ""); got != "" {
		t.Fatalf("invalid path segment produced %q", got)
	}
}
