package pkgversion

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const maxVersionStringLength = 512

func NormalizeEcosystem(ecosystem string) string {
	value := strings.ToLower(strings.TrimSpace(ecosystem))
	if idx := strings.IndexByte(value, ':'); idx >= 0 {
		value = value[:idx]
	}
	switch value {
	case "red hat", "redhat", "rhel", "oracle", "ol":
		return "rhel"
	case "amzn":
		return "amazon"
	case "sles":
		return "suse"
	}
	return value
}

func normalizeEcosystem(ecosystem string) string {
	return NormalizeEcosystem(ecosystem)
}

func SupportedEcosystem(ecosystem string) bool {
	switch NormalizeEcosystem(ecosystem) {
	case "debian", "ubuntu", "alpine", "rhel", "centos", "rocky", "almalinux",
		"fedora", "amazon", "suse", "opensuse",
		"go", "npm", "pypi", "cargo", "maven", "semver":
		return true
	}
	return false
}

func validateVersionString(version string) error {
	if version == "" {
		return errors.New("version is empty")
	}
	if len(version) > maxVersionStringLength {
		return fmt.Errorf("version exceeds %d bytes", maxVersionStringLength)
	}
	for _, r := range version {
		if r > 0x7e || r < 0x21 || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("version contains invalid character %q", r)
		}
	}
	return nil
}

func CompareEcosystem(ecosystem, installed, target string) (int, error) {
	if !SupportedEcosystem(ecosystem) {
		return 0, fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
	if err := validateVersionString(installed); err != nil {
		return 0, fmt.Errorf("invalid installed version: %w", err)
	}
	if err := validateVersionString(target); err != nil {
		return 0, fmt.Errorf("invalid target version: %w", err)
	}
	base := NormalizeEcosystem(ecosystem)
	switch base {
	case "debian", "ubuntu":
		return compareDebianVersions(installed, target)
	case "alpine":
		return compareAlpineVersions(installed, target)
	case "rhel", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse":
		return compareRPMVersions(installed, target)
	case "go", "npm", "cargo", "semver":
		return compareSemver(installed, target)
	case "pypi":
		return comparePEP440(installed, target)
	case "maven":
		return compareMavenVersions(installed, target)
	}
	return 0, fmt.Errorf("unsupported ecosystem %q", ecosystem)
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || isASCIIAlpha(c)
}

func CompareNumeric(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if left == "" {
		left = "0"
	}
	if right == "" {
		right = "0"
	}
	if len(left) != len(right) {
		if len(left) > len(right) {
			return 1
		}
		return -1
	}
	return strings.Compare(left, right)
}

func parseNumericEpoch(raw, context string) (string, error) {
	if raw == "" {
		return "0", nil
	}
	for i := 0; i < len(raw); i++ {
		if !isASCIIDigit(raw[i]) {
			return "", fmt.Errorf("invalid %s epoch %q", context, raw)
		}
	}
	return raw, nil
}

func byteAt(value string, index int) byte {
	if index < 0 || index >= len(value) {
		return 0
	}
	return value[index]
}
