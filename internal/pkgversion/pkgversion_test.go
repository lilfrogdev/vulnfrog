package pkgversion

import "testing"

func TestCompareNumeric(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"0", "0", 0},
		{"", "0", 0},
		{"001", "1", 0},
		{"2", "10", -1},
		{"10", "2", 1},
		{"12", "13", -1},
		{"9", "8", 1},
	}
	for _, tc := range cases {
		if got := CompareNumeric(tc.left, tc.right); got != tc.want {
			t.Fatalf("CompareNumeric(%q, %q) = %d, want %d", tc.left, tc.right, got, tc.want)
		}
	}
}

func TestCompareDebianPart(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"1.0", "1.0", 0},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0~rc1", 1},
		{"1.0a", "1.0b", -1},
		{"1.0+", "1.0a", 1},
		{"1.00", "1.0", 0},
		{"1.001", "1.02", -1},
		{"1.10", "1.2", 1},
		{"", "0", 0},
	}
	for _, tc := range cases {
		if got := CompareDebianPart(tc.left, tc.right); got != tc.want {
			t.Fatalf("CompareDebianPart(%q, %q) = %d, want %d", tc.left, tc.right, got, tc.want)
		}
	}
}

func TestSplitAlpineRevision(t *testing.T) {
	cases := []struct {
		version  string
		base     string
		revision string
		ok       bool
	}{
		{"1.2.3-r4", "1.2.3", "4", true},
		{"1.2.3-r0", "1.2.3", "0", true},
		{"-r1", "-r1", "", false},
		{"1.2.3-r", "1.2.3-r", "", false},
		{"1.2.3-rx", "1.2.3-rx", "", false},
		{"1.2.3", "1.2.3", "", false},
		{"1.2-r3-r5", "1.2-r3", "5", true},
	}
	for _, tc := range cases {
		base, revision, ok := SplitAlpineRevision(tc.version)
		if base != tc.base || revision != tc.revision || ok != tc.ok {
			t.Fatalf("SplitAlpineRevision(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.version, base, revision, ok, tc.base, tc.revision, tc.ok)
		}
	}
}

func TestSupportedEcosystem(t *testing.T) {
	for _, ecosystem := range []string{"Debian", "ubuntu:24.04", " Alpine ", "RHEL", "npm", "pypi", "maven", "semver"} {
		if !SupportedEcosystem(ecosystem) {
			t.Fatalf("SupportedEcosystem(%q) = false, want true", ecosystem)
		}
	}
	for _, ecosystem := range []string{"", "unknown", "gem"} {
		if SupportedEcosystem(ecosystem) {
			t.Fatalf("SupportedEcosystem(%q) = true, want false", ecosystem)
		}
	}
}

func TestCompareEcosystem(t *testing.T) {
	cases := []struct {
		ecosystem, installed, target string
		want                         int
	}{
		{"debian", "1:1.0-1", "2.0-1", 1},
		{"ubuntu", "1.0~rc1-1", "1.0-1", -1},
		{"debian", "1.0-2", "1.0-10", -1},
		{"alpine", "1.2.3-r2", "1.2.3-r10", -1},
		{"alpine", "1.2.3_rc1", "1.2.3", -1},
		{"alpine", "1.2.3_p1", "1.2.3", 1},
		{"rhel", "1.0~rc1-1", "1.0-1", -1},
		{"centos", "1:2.0-1", "0:3.0-1", 1},
		{"semver", "v1.2.3-alpha.1", "1.2.3-alpha.beta", -1},
		{"npm", "1.2.3+build", "1.2.3", 0},
		{"cargo", "1.2.3", "1.2.4", -1},
		{"pypi", "1.0.dev1", "1.0a1", -1},
		{"pypi", "1.0.post1", "1.0", 1},
		{"maven", "1.0-SNAPSHOT", "1.0", -1},
		{"maven", "1.0.sp1", "1.0", 1},
	}
	for _, tc := range cases {
		got, err := CompareEcosystem(tc.ecosystem, tc.installed, tc.target)
		if err != nil {
			t.Fatalf("CompareEcosystem(%q, %q, %q) error: %v", tc.ecosystem, tc.installed, tc.target, err)
		}
		if got != tc.want {
			t.Fatalf("CompareEcosystem(%q, %q, %q) = %d, want %d", tc.ecosystem, tc.installed, tc.target, got, tc.want)
		}
	}
}

func TestCompareEcosystemErrors(t *testing.T) {
	cases := []struct {
		ecosystem, installed, target string
		wantErr                      string
	}{
		{"unknown", "1.0", "1.0", `unsupported ecosystem "unknown"`},
		{"debian", "", "1.0", "invalid installed version: version is empty"},
		{"debian", "1.0", "bad version", "invalid target version: version contains invalid character ' '"},
		{"debian", "1.0", string(make([]byte, maxVersionStringLength+1)), "invalid target version: version exceeds 512 bytes"},
		{"debian", "1.0:2", "1.0", `invalid debian epoch "1.0"`},
		{"rhel", "1.0-", "1.0", "rpm release is empty"},
		{"pypi", "1.0+local", "1.0", "unsupported PEP 440 local version"},
		{"maven", "1.0!", "1.0", `invalid maven version character '!'`},
	}
	for _, tc := range cases {
		_, err := CompareEcosystem(tc.ecosystem, tc.installed, tc.target)
		if err == nil || err.Error() != tc.wantErr {
			t.Fatalf("CompareEcosystem(%q, %q, %q) error = %v, want %q", tc.ecosystem, tc.installed, tc.target, err, tc.wantErr)
		}
	}
}

func TestNormalizeEcosystem(t *testing.T) {
	cases := map[string]string{
		"Red Hat":                    "rhel",
		"Red Hat:Enterprise Linux:9": "rhel",
		"redhat:9":                   "rhel",
		"RHEL":                       "rhel",
		"Oracle":                     "oracle",
		"ol:8":                       "oracle",
		"Oracle Linux:9":             "oracle",
		"Rocky Linux:9":              "rocky",
		"AlmaLinux:9":                "almalinux",
		"Alma Linux:9":               "almalinux",
		"amzn":                       "amazon",
		"amzn:2023":                  "amazon",
		"Amazon Linux:2023":          "amazon",
		"sles":                       "suse",
		"sles:15.5":                  "suse",
		"openSUSE Leap:15.5":         "opensuse",
		"Ubuntu:24.04":               "ubuntu",
		"Debian":                     "debian",
		"Alpine:v3.20":               "alpine",
		"":                           "",
	}
	for input, want := range cases {
		if got := NormalizeEcosystem(input); got != want {
			t.Fatalf("NormalizeEcosystem(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCompareEcosystemNormalizedDistroAliases(t *testing.T) {
	cases := []struct {
		ecosystem, installed, target string
		want                         int
	}{
		{"Red Hat", "1.0-1.el9", "1.0-2.el9", -1},
		{"Red Hat:Enterprise Linux:9", "1.0-2.el9", "1.0-10.el9", -1},
		{"redhat", "1.0-2.el9", "1.0-2.el9", 0},
		{"oracle", "1.0-2.el9", "1.0-10.el9", -1},
		{"ol:9", "2:2.0-1", "1:3.0-1", 1},
		{"amzn", "1.0-1.amzn2023", "1.0-2.amzn2023", -1},
		{"Amazon Linux:2023", "1.0-1.amzn2023", "1.0-2.amzn2023", -1},
		{"Rocky Linux:9", "1.0-1.el9", "2.0-1.el9", -1},
		{"sles:15.5", "1.0-1", "1.0-2", -1},
	}
	for _, tc := range cases {
		if !SupportedEcosystem(tc.ecosystem) {
			t.Fatalf("SupportedEcosystem(%q) = false, want true", tc.ecosystem)
		}
		got, err := CompareEcosystem(tc.ecosystem, tc.installed, tc.target)
		if err != nil {
			t.Fatalf("CompareEcosystem(%q, %q, %q) error: %v", tc.ecosystem, tc.installed, tc.target, err)
		}
		if got != tc.want {
			t.Fatalf("CompareEcosystem(%q, %q, %q) = %d, want %d", tc.ecosystem, tc.installed, tc.target, got, tc.want)
		}
	}
	if _, err := CompareEcosystem("plan9:1", "1.0-1", "1.0-2"); err == nil {
		t.Fatal("unsupported ecosystem alias should fail closed")
	}
}
