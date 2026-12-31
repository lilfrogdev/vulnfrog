package pkgdb

import (
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// Budget accounts for a JSON array including brackets and separators.
type Budget struct {
	rowsLeft, bytesLeft int
	nonempty, capped    bool
}

func NewBudget(maxRows, maxBytes int) Budget {
	return Budget{rowsLeft: maxRows, bytesLeft: max(0, maxBytes) - 2}
}

func (b *Budget) Take(jsonBytes int) bool {
	remaining := b.bytesLeft
	if b.nonempty {
		remaining--
	}
	if b.capped || b.rowsLeft <= 0 || jsonBytes < 0 || jsonBytes > remaining {
		b.capped = true
		return false
	}
	b.rowsLeft--
	b.bytesLeft = remaining - jsonBytes
	b.nonempty = true
	return true
}

func (b Budget) Capped() bool { return b.capped }

var jsonEscapeTable = func() [256]bool {
	var t [256]bool
	for i := range t {
		t[i] = i < 0x20 || i == '"' || i == '\\' || i == '<' || i == '>' || i == '&' || i >= utf8.RuneSelf
	}
	return t
}()

// Count the encoded string contents using encoding/json's default HTML escaping.
func escapedLen(s string) int {
	n := len(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !jsonEscapeTable[c] {
			continue
		}
		if c >= utf8.RuneSelf {
			r, width := utf8.DecodeRuneInString(s[i:])
			if width == 1 {
				n += 5
			} else if r == '\u2028' || r == '\u2029' {
				n += 3
			}
			i += width - 1
			continue
		}
		switch c {
		case '"', '\\', '\b', '\f', '\n', '\r', '\t':
			n++
		case '<', '>', '&':
			n += 5
		default:
			if c < 0x20 {
				n += 5
			}
		}
	}
	return n
}

func optionalLen(field, value string) int {
	if value == "" {
		return 0
	}
	return len(field) + escapedLen(value)
}

func packageLen(name, version, arch, ecosystem, manager, origin string) int {
	return len(`{"name":"","version":"","ecosystem":"","manager":""}`) +
		escapedLen(name) + escapedLen(version) + escapedLen(ecosystem) + escapedLen(manager) +
		optionalLen(`,"arch":""`, arch) + optionalLen(`,"origin":""`, origin)
}

func PackageInfoJSONLen(p models.PackageInfo) int {
	n := packageLen(p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager, p.Origin) + optionalLen(`,"source":""`, p.Source)
	if p.RPMDistroRefined {
		n += len(`,"rpm_distro_refined":true`)
	}
	return n
}

func ContainerPackageInfoJSONLen(p models.ContainerPackageInfo) int {
	return packageLen(p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager, p.Origin) +
		len(`,"container_id":"","container_name":"","image":""`) +
		escapedLen(p.ContainerID) + escapedLen(p.ContainerName) + escapedLen(p.Image) +
		optionalLen(`,"image_digest":""`, p.ImageDigest)
}
