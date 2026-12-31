package pkgdb

import (
	"strings"
	"unicode/utf8"
)

// SanitizeText strips ASCII controls and bounds decoded metadata without splitting UTF-8.
func SanitizeText(s string, limit int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if limit > 0 && b.Len()+utf8.RuneLen(r) > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

var releaseEscapes = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`")

func ParseOSRelease(content string) (distro, version string) {
	for line := range strings.SplitSeq(content, "\n") {
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || (key != "ID" && key != "VERSION_ID") {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
			value = releaseEscapes.Replace(value[1 : len(value)-1])
		}
		value = SanitizeText(value, 64)
		if key == "ID" {
			distro = strings.ToLower(value)
		} else {
			version = value
		}
	}
	return distro, version
}
