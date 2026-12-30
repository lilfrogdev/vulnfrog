package pkgversion

import (
	"strings"
	"testing"
)

var fuzzEcosystems = []string{
	"debian", "Debian:12", "ubuntu", "Ubuntu:22.04",
	"alpine", "Alpine:3.19", "rhel", "rhel:9", "Red Hat:9",
	"centos", "rocky", "almalinux", "fedora", "amazon",
	"suse", "opensuse", "go", "npm", "pypi", "cargo", "maven", "semver",
}

func invalidFuzzVersion(v string) bool {
	if v == "" || len(v) > maxVersionStringLength {
		return true
	}
	for _, r := range v {
		if r < 0x21 || r > 0x7e {
			return true
		}
	}
	return false
}

func fuzzEcosystemBase(eco string) string {
	value := strings.ToLower(strings.TrimSpace(eco))
	if idx := strings.IndexByte(value, ':'); idx >= 0 {
		value = value[:idx]
	}
	return value
}

func fuzzZeroEpochEcosystem(eco string) bool {
	switch fuzzEcosystemBase(eco) {
	case "debian", "ubuntu", "rhel", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse":
		return true
	}
	return false
}

func FuzzCompareEcosystem(f *testing.F) {
	for i := range fuzzEcosystems {
		f.Add(uint8(i), "1.0", "0:1.0", "1:1.0")
		f.Add(uint8(i), "1.0~rc1", "1.0^20240101", "1.0.0-alpha.1")
		f.Add(uint8(i), "1.0.0+build.5", "1.2.3-r2", "1.2.3_alpha1")
		f.Add(uint8(i), "1.2.3_p1", "1.0.dev1", "1.0.post1")
	}
	f.Add(uint8(18), "1!2.0.post1.dev3", "1.0a1", "1.0.dev1")
	f.Add(uint8(18), "1.0+local", "1.0.post1", "1.0")
	f.Add(uint8(6), "0:1.0", "1:1.0", "1.0-1")
	f.Add(uint8(6), "1.0~rc1", "1.0^20240101", "2.0-1")
	f.Add(uint8(4), "1.0_rc1_p2", "1.2.3_p1", "1.2.3-r10")
	f.Add(uint8(4), "1.0^git1~pre1", "1.0-r2", "1.0-r10")
	f.Add(uint8(20), "1.0-SNAPSHOT", "1.0-sp1", "1.0.Final")
	f.Add(uint8(20), "1.0-1", "1.0-2", "1.0-10")
	f.Add(uint8(21), "v1.2.3", "1.2.3-alpha.beta", "1.0.0+build.5")
	f.Add(uint8(19), "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0+build.5")
	f.Add(uint8(0), "0:1.0", "1.0", "2.0-1")
	f.Add(uint8(0), "", "1.0", "1.0")
	f.Add(uint8(0), "1.0", "1.0 ", "1.0")
	f.Add(uint8(0), "1.0", "1.0\n", "1.0")
	f.Add(uint8(0), "1.0", "1.0\x00", "1.0")
	f.Add(uint8(0), "1.0", "1.0\x7f", "1.0")
	f.Add(uint8(0), "1.0", "1.0\u00e9", "1.0")
	f.Add(uint8(0), strings.Repeat("a", maxVersionStringLength+1), "1.0", "1.0")
	f.Add(uint8(0), "1.0", strings.Repeat("9", maxVersionStringLength), "1.0")
	f.Add(uint8(6), "1.0", "0:1.0", "1:1.0")
	f.Add(uint8(4), "1.2.3-r2", "1.2.3_alpha1", "1.2.3_p1")

	f.Fuzz(func(t *testing.T, ecoIdx uint8, a, b, c string) {
		eco := fuzzEcosystems[int(ecoIdx)%len(fuzzEcosystems)]
		for _, v := range []string{a, b, c} {
			if invalidFuzzVersion(v) {
				if _, err := CompareEcosystem(eco, v, "1.0"); err == nil {
					t.Fatalf("CompareEcosystem(%q, invalid %q, \"1.0\") succeeded", eco, v)
				}
				if _, err := CompareEcosystem(eco, "1.0", v); err == nil {
					t.Fatalf("CompareEcosystem(%q, \"1.0\", invalid %q) succeeded", eco, v)
				}
			}
		}

		for _, v := range []string{a, b, c} {
			if cmp, err := CompareEcosystem(eco, v, v); err == nil && cmp != 0 {
				t.Fatalf("reflexivity violation for %q: CompareEcosystem(%q, %q, %q) = %d", eco, eco, v, v, cmp)
			}
		}

		ab, errAB := CompareEcosystem(eco, a, b)
		ba, errBA := CompareEcosystem(eco, b, a)
		if (errAB == nil) != (errBA == nil) {
			t.Fatalf("antisymmetry error mismatch for %q: (%q,%q) err=%v, (%q,%q) err=%v", eco, a, b, errAB, b, a, errBA)
		}
		if errAB == nil && ab != -ba {
			t.Fatalf("antisymmetry violation for %q: cmp(%q,%q)=%d cmp(%q,%q)=%d", eco, a, b, ab, b, a, ba)
		}

		bc, errBC := CompareEcosystem(eco, b, c)
		ac, errAC := CompareEcosystem(eco, a, c)
		if errAB == nil && errBC == nil && errAC == nil {
			if ab <= 0 && bc <= 0 && ac > 0 {
				t.Fatalf("transitivity violation for %q: cmp(%q,%q)=%d cmp(%q,%q)=%d cmp(%q,%q)=%d", eco, a, b, ab, b, c, bc, a, c, ac)
			}
			if ab <= 0 && bc <= 0 && (ab < 0 || bc < 0) && ac >= 0 {
				t.Fatalf("strict transitivity violation for %q: cmp(%q,%q)=%d cmp(%q,%q)=%d cmp(%q,%q)=%d", eco, a, b, ab, b, c, bc, a, c, ac)
			}
			if ab == 0 && bc == 0 && ac != 0 {
				t.Fatalf("equality transitivity violation for %q: cmp(%q,%q)=0 cmp(%q,%q)=0 cmp(%q,%q)=%d", eco, a, b, b, c, a, c, ac)
			}
		}

		if fuzzZeroEpochEcosystem(eco) && !strings.Contains(a, ":") && len(a)+2 <= maxVersionStringLength {
			if cmp, err := CompareEcosystem(eco, a, "0:"+a); err == nil && cmp != 0 {
				t.Fatalf("zero epoch mismatch for %q: cmp(%q, %q) = %d", eco, a, "0:"+a, cmp)
			}
		}
	})
}
