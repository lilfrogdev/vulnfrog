package version_test

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func TestParseSemverValid(t *testing.T) {
	cases := []struct {
		raw  string
		want version.Semver
	}{
		{raw: "0.0.0", want: version.Semver{}},
		{raw: " v1.2.3 ", want: version.Semver{Major: 1, Minor: 2, Patch: 3}},
		{raw: "v0.21.0-rc.1+build.5", want: version.Semver{Minor: 21, Prerelease: "rc.1", Build: "build.5"}},
		{raw: "1.0.0-alpha-beta.01a", want: version.Semver{Major: 1, Prerelease: "alpha-beta.01a"}},
		{raw: "2.3.4+20261227.abc-def", want: version.Semver{Major: 2, Minor: 3, Patch: 4, Build: "20261227.abc-def"}},
		{raw: "1.0.0-0", want: version.Semver{Major: 1, Prerelease: "0"}},
	}
	for _, tc := range cases {
		got, err := version.ParseSemver(tc.raw)
		if err != nil {
			t.Fatalf("ParseSemver(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParseSemver(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
}

func TestParseSemverInvalid(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"v",
		"1.2",
		"1.2.3.4",
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"-1.2.3",
		"1.2.x",
		"1.2.3-",
		"1.2.3+",
		"1.2.3-alpha..1",
		"1.2.3-01",
		"1.2.3-alpha.02",
		"1.2.3+build..1",
		"1.2.3+bad_char",
		"1.2.3-a+b+c",
		"2147483648.0.0",
		"1.2.3 4",
	}
	for _, raw := range invalid {
		if got, err := version.ParseSemver(raw); err == nil {
			t.Errorf("ParseSemver(%q) unexpectedly succeeded: %+v", raw, got)
		}
	}
}

func TestCompareSemverPrecedence(t *testing.T) {
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"1.0.1",
		"1.1.0",
		"2.0.0",
	}
	for i := 0; i < len(ordered); i++ {
		for j := 0; j < len(ordered); j++ {
			got, err := version.CompareVersionStrings(ordered[i], ordered[j])
			if err != nil {
				t.Fatalf("CompareVersionStrings(%q, %q): %v", ordered[i], ordered[j], err)
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("CompareVersionStrings(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if cmp, err := version.CompareVersionStrings("v1.0.0+build.1", "1.0.0+build.2"); err != nil || cmp != 0 {
		t.Fatalf("build metadata must be ignored, got cmp=%d err=%v", cmp, err)
	}
	if cmp, err := version.CompareVersionStrings("1.0.0-alpha", "1.0.0-1"); err != nil || cmp != 1 {
		t.Fatalf("numeric prerelease must sort below alphanumeric, got cmp=%d err=%v", cmp, err)
	}
	if _, err := version.CompareVersionStrings("1.0.0", "bad"); err == nil {
		t.Fatal("expected invalid version error")
	}
}

func TestSemverCanonicalAndExactTag(t *testing.T) {
	v, err := version.ParseSemver("v0.21.0-rc.1+build.9")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := v.Canonical(), "v0.21.0-rc.1"; got != want {
		t.Errorf("Canonical() = %q, want %q", got, want)
	}
	if got, want := v.ExactTag(), "v0.21.0-rc.1+build.9"; got != want {
		t.Errorf("ExactTag() = %q, want %q", got, want)
	}
	if !v.IsPrerelease() {
		t.Error("IsPrerelease() = false, want true")
	}
	stable, err := version.ParseSemver("0.21.0")
	if err != nil {
		t.Fatal(err)
	}
	if stable.IsPrerelease() {
		t.Error("stable IsPrerelease() = true")
	}
	if got, want := stable.ExactTag(), "v0.21.0"; got != want {
		t.Errorf("ExactTag() = %q, want %q", got, want)
	}
}

func TestExtractAgentVersionOutput(t *testing.T) {
	v, err := version.ExtractAgentVersionOutput("\n  \nvulnfrog-agent 0.21.0 (commit abc, built now)\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := v.ExactTag(), "v0.21.0"; got != want {
		t.Errorf("ExactTag() = %q, want %q", got, want)
	}
	v, err = version.ExtractAgentVersionOutput("vulnfrog-agent v1.2.3-rc.1+build.4 (commit x)\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := v.ExactTag(), "v1.2.3-rc.1+build.4"; got != want {
		t.Errorf("ExactTag() = %q, want %q", got, want)
	}
	for _, out := range []string{"", "  \n\t\n", "other v1.2.3\n", "vulnfrog-agent\n", "vulnfrog-agent nope\n"} {
		if _, err := version.ExtractAgentVersionOutput(out); err == nil {
			t.Errorf("ExtractAgentVersionOutput(%q) unexpectedly succeeded", out)
		}
	}
}
