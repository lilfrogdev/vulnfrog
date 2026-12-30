package pkgversion

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const maxVersionStringLength = 512

func NormalizeEcosystem(ecosystem string) string {
	raw := strings.TrimSpace(ecosystem)
	if idx := strings.IndexByte(raw, ':'); idx >= 0 {
		raw = strings.TrimSpace(raw[:idx])
	}
	switch raw {
	case "", "linux", "ubuntu", "debian", "alpine", "rhel", "oracle", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse", "pypi", "go", "npm":
		return raw
	case "Linux":
		return "linux"
	case "Ubuntu":
		return "ubuntu"
	case "Debian":
		return "debian"
	case "Alpine":
		return "alpine"
	case "Red Hat":
		return "rhel"
	}
	value := strings.ToLower(raw)
	switch value {
	case "red hat", "redhat", "red-hat", "rhel", "ubi":
		return "rhel"
	case "oracle", "oracle linux", "oracle-linux", "oraclelinux", "ol":
		return "oracle"
	case "centos", "centos linux", "centos stream", "centos-linux", "centos-stream":
		return "centos"
	case "rocky", "rocky linux", "rocky-linux", "rockylinux":
		return "rocky"
	case "almalinux", "alma", "alma linux", "alma-linux":
		return "almalinux"
	case "amzn", "amazon", "amazon linux", "amazon-linux", "amazonlinux":
		return "amazon"
	case "sles", "sles_sap", "sles-sap", "sles sap", "suse", "suse linux", "suse-linux", "suse linux enterprise", "suse linux enterprise server for sap applications":
		return "suse"
	case "opensuse", "opensuse leap", "opensuse-leap", "opensuse tumbleweed", "opensuse-tumbleweed":
		return "opensuse"
	}
	return value
}

func RPMDistribution(raw string) string {
	switch NormalizeEcosystem(raw) {
	case "rhel":
		return "Red Hat"
	case "oracle":
		return "Oracle Linux"
	case "centos":
		return "CentOS"
	case "rocky":
		return "Rocky Linux"
	case "almalinux":
		return "AlmaLinux"
	case "fedora":
		return "Fedora"
	case "amazon":
		return "Amazon Linux"
	case "suse":
		return "SUSE"
	case "opensuse":
		return "openSUSE"
	}
	return ""
}

func normalizeEcosystem(ecosystem string) string {
	return NormalizeEcosystem(ecosystem)
}

func SupportedEcosystem(ecosystem string) bool {
	switch NormalizeEcosystem(ecosystem) {
	case "debian", "ubuntu", "alpine", "rhel", "oracle", "centos", "rocky", "almalinux",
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
	case "rhel", "oracle", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse":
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
