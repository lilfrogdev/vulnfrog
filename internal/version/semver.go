package version

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const maxSemverComponent = math.MaxInt32

type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Build      string
}

func ParseSemver(raw string) (Semver, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Semver{}, errors.New("semver is empty")
	}
	if strings.HasPrefix(s, "v") {
		s = s[1:]
	}
	if s == "" {
		return Semver{}, fmt.Errorf("invalid semver %q", raw)
	}
	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if err := validateIdentifiers("build metadata", build, false); err != nil {
			return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
		}
	}
	var prerelease string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prerelease = s[idx+1:]
		s = s[:idx]
		if err := validateIdentifiers("prerelease", prerelease, true); err != nil {
			return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("invalid semver %q: expected MAJOR.MINOR.PATCH", raw)
	}
	nums := make([]int, 3)
	for i, part := range parts {
		n, err := parseComponent(part)
		if err != nil {
			return Semver{}, fmt.Errorf("invalid semver %q: %w", raw, err)
		}
		nums[i] = n
	}
	return Semver{Major: nums[0], Minor: nums[1], Patch: nums[2], Prerelease: prerelease, Build: build}, nil
}

func parseComponent(part string) (int, error) {
	if part == "" {
		return 0, errors.New("empty version component")
	}
	if len(part) > 1 && part[0] == '0' {
		return 0, fmt.Errorf("leading zero in version component %q", part)
	}
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			return 0, fmt.Errorf("non-numeric version component %q", part)
		}
	}
	n, err := strconv.ParseInt(part, 10, 32)
	if err != nil || n < 0 || n > maxSemverComponent {
		return 0, fmt.Errorf("version component %q out of range", part)
	}
	return int(n), nil
}

func validateIdentifiers(label, value string, rejectNumericLeadingZeros bool) error {
	if value == "" {
		return fmt.Errorf("empty %s", label)
	}
	for _, id := range strings.Split(value, ".") {
		if id == "" {
			return fmt.Errorf("empty %s identifier", label)
		}
		allDigits := true
		for i := 0; i < len(id); i++ {
			c := id[i]
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' {
				if c < '0' || c > '9' {
					allDigits = false
				}
				continue
			}
			return fmt.Errorf("invalid %s identifier %q", label, id)
		}
		if rejectNumericLeadingZeros && allDigits && len(id) > 1 && id[0] == '0' {
			return fmt.Errorf("leading zero in numeric %s identifier %q", label, id)
		}
	}
	return nil
}

func CompareSemver(a, b Semver) int {
	if c := compareInt(a.Major, b.Major); c != 0 {
		return c
	}
	if c := compareInt(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := compareInt(a.Patch, b.Patch); c != 0 {
		return c
	}
	if a.Prerelease == "" && b.Prerelease == "" {
		return 0
	}
	if a.Prerelease == "" {
		return 1
	}
	if b.Prerelease == "" {
		return -1
	}
	ap, bp := strings.Split(a.Prerelease, "."), strings.Split(b.Prerelease, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if c := compareIdentifier(ap[i], bp[i]); c != 0 {
			return c
		}
	}
	return compareInt(len(ap), len(bp))
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func compareIdentifier(a, b string) int {
	an, bn := isNumericID(a), isNumericID(b)
	switch {
	case an && bn:
		at, bt := strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if at == "" {
			at = "0"
		}
		if bt == "" {
			bt = "0"
		}
		if c := compareInt(len(at), len(bt)); c != 0 {
			return c
		}
		return strings.Compare(at, bt)
	case an:
		return -1
	case bn:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func isNumericID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func CompareVersionStrings(a, b string) (int, error) {
	av, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	bv, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	return CompareSemver(av, bv), nil
}

func (s Semver) Canonical() string {
	base := fmt.Sprintf("v%d.%d.%d", s.Major, s.Minor, s.Patch)
	if s.Prerelease != "" {
		return base + "-" + s.Prerelease
	}
	return base
}

func (s Semver) ExactTag() string {
	tag := s.Canonical()
	if s.Build != "" {
		return tag + "+" + s.Build
	}
	return tag
}

func (s Semver) IsPrerelease() bool { return s.Prerelease != "" }

func ExtractAgentVersionOutput(output string) (Semver, error) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "vulnfrog-agent ") {
			return Semver{}, fmt.Errorf("unexpected agent version output: %q", line)
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "vulnfrog-agent" {
			return Semver{}, fmt.Errorf("unexpected agent version output: %q", line)
		}
		v, err := ParseSemver(fields[1])
		if err != nil {
			return Semver{}, fmt.Errorf("parse agent version output: %w", err)
		}
		return v, nil
	}
	return Semver{}, errors.New("agent version output is empty")
}
