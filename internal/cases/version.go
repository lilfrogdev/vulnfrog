package cases

import (
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
)

const maxVersionStringLength = 512

func normalizeEcosystem(ecosystem string) string {
	value := strings.ToLower(strings.TrimSpace(ecosystem))
	if idx := strings.IndexByte(value, ':'); idx >= 0 {
		value = value[:idx]
	}
	return value
}

func SupportedVersionEcosystem(ecosystem string) bool {
	return pkgversion.SupportedEcosystem(ecosystem)
}

func CompareEcosystemVersion(ecosystem, installed, target string) (int, error) {
	return pkgversion.CompareEcosystem(ecosystem, installed, target)
}
