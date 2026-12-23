package pkgversion

import (
	"errors"
	"fmt"
	"strings"
)

type semverValue struct {
	core       []string
	prerelease []string
}

func parseSemver(value string) (semverValue, error) {
	rest := value
	if len(rest) > 1 && (rest[0] == 'v' || rest[0] == 'V') && isASCIIDigit(rest[1]) {
		rest = rest[1:]
	}
	if plus := strings.IndexByte(rest, '+'); plus >= 0 {
		build := rest[plus+1:]
		if build == "" {
			return semverValue{}, errors.New("semver build metadata is empty")
		}
		rest = rest[:plus]
	}
	pre := ""
	if dash := strings.IndexByte(rest, '-'); dash >= 0 {
		pre = rest[dash+1:]
		rest = rest[:dash]
		if pre == "" {
			return semverValue{}, errors.New("semver prerelease is empty")
		}
	}
	parts := strings.Split(rest, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
	}
	core := make([]string, 3)
	for i := 0; i < 3; i++ {
		if i >= len(parts) {
			core[i] = "0"
			continue
		}
		if parts[i] == "" {
			return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
		}
		for j := 0; j < len(parts[i]); j++ {
			if !isASCIIDigit(parts[i][j]) {
				return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
			}
		}
		core[i] = parts[i]
	}
	var prerelease []string
	if pre != "" {
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if id == "" {
				return semverValue{}, errors.New("semver prerelease identifier is empty")
			}
			for k := 0; k < len(id); k++ {
				c := id[k]
				if !isASCIIAlnum(c) && c != '-' {
					return semverValue{}, fmt.Errorf("invalid semver prerelease identifier %q", id)
				}
			}
		}
		prerelease = ids
	}
	return semverValue{core: core, prerelease: prerelease}, nil
}

func compareSemver(installed, target string) (int, error) {
	left, err := parseSemver(installed)
	if err != nil {
		return 0, err
	}
	right, err := parseSemver(target)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if result := CompareNumeric(left.core[i], right.core[i]); result != 0 {
			return result, nil
		}
	}
	return compareSemverPrerelease(left.prerelease, right.prerelease), nil
}

func compareSemverPrerelease(left, right []string) int {
	if len(left) == 0 && len(right) == 0 {
		return 0
	}
	if len(left) == 0 {
		return 1
	}
	if len(right) == 0 {
		return -1
	}
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] == right[i] {
			continue
		}
		leftNum := isNumericIdentifier(left[i])
		rightNum := isNumericIdentifier(right[i])
		switch {
		case leftNum && rightNum:
			if result := CompareNumeric(left[i], right[i]); result != 0 {
				return result
			}
		case leftNum:
			return -1
		case rightNum:
			return 1
		default:
			return strings.Compare(left[i], right[i])
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	}
	return 0
}

func isNumericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIDigit(value[i]) {
			return false
		}
	}
	return true
}
