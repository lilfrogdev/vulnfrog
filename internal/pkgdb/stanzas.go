package pkgdb

import "strings"

type DpkgStanza struct {
	Name, Version, Arch, Source, Origin, Maintainer string
}

type ApkStanza struct {
	Name, Version, Arch, Origin string
}

func ValidDpkgStatus(status string) (installed, valid bool) {
	return validDpkgStatus(status, false)
}

func validDpkgStatus(status string, allowTrailing bool) (installed, valid bool) {
	if status == "install ok installed" || status == "hold ok installed" {
		return true, true
	}
	var fields [3]string
	n := 0
	for field := range strings.FieldsSeq(status) {
		if n == len(fields) {
			if allowTrailing {
				break
			}
			return false, false
		}
		fields[n] = field
		n++
	}
	if n != len(fields) {
		return false, false
	}
	switch fields[0] {
	case "install", "hold", "deinstall", "purge":
	default:
		return false, false
	}
	if fields[1] != "ok" && fields[1] != "reinstreq" {
		return false, false
	}
	switch fields[2] {
	case "installed", "not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
	default:
		return false, false
	}
	installed = fields[2] == "installed" && (fields[0] == "install" || fields[0] == "hold") && fields[1] == "ok"
	return installed, true
}

func WalkDpkgStatus(raw string, visit func(DpkgStanza) bool) (malformed, stopped bool) {
	return walkDpkg(raw, false, visit)
}

// Image scans tolerate malformed extra fields and report unconsumed nonblank input after a stop.
func WalkImageDpkgStatus(raw string, visit func(DpkgStanza) bool) (limited bool) {
	_, limited = walkDpkg(raw, true, visit)
	return limited
}

func walkDpkg(raw string, image bool, visit func(DpkgStanza) bool) (malformed, stopped bool) {
	var (
		s                                                DpkgStanza
		status                                           string
		seenName, seenStatus, seenVersion, seenArch      bool
		stanzaMalformed, stanzaSeen, anyStanza, nonblank bool
	)

	flush := func() bool {
		if stanzaSeen {
			anyStanza = true
			installed, valid := validDpkgStatus(status, image)
			if (stanzaMalformed && !image) || s.Name == "" || !valid || (installed && s.Version == "") {
				malformed = true
			} else if installed && !visit(s) {
				return false
			}
		}
		s, status = DpkgStanza{}, ""
		seenName, seenStatus, seenVersion, seenArch = false, false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for raw != "" {
		var line string
		line, raw, _ = strings.Cut(raw, "\n")
		if line == "" || line[0] <= ' ' || line[0] >= 0x80 {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				if !flush() {
					return malformed, !image || strings.TrimSpace(raw) != ""
				}
				continue
			}
			nonblank = true
			if trimmed[0] == '#' {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				if !stanzaSeen {
					stanzaMalformed = true
				}
				continue
			}
		} else {
			nonblank = true
			if line[0] == '#' {
				continue
			}
		}
		stanzaSeen = true
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			stanzaMalformed = true
			continue
		}
		key := strings.TrimSpace(line[:colon])
		if key == "" {
			stanzaMalformed = true
			continue
		}
		value := line[colon+1:]
		switch key {
		case "Package":
			if seenName {
				stanzaMalformed = true
			}
			seenName = true
			s.Name = strings.TrimSpace(value)
		case "Status":
			if seenStatus {
				stanzaMalformed = true
			}
			seenStatus = true
			status = strings.TrimSpace(value)
		case "Version":
			if seenVersion {
				stanzaMalformed = true
			}
			seenVersion = true
			s.Version = strings.TrimSpace(value)
		case "Architecture":
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			s.Arch = strings.TrimSpace(value)
		case "Source":
			s.Source = strings.TrimSpace(value)
		case "Origin":
			s.Origin = strings.TrimSpace(value)
		case "Maintainer":
			s.Maintainer = strings.TrimSpace(value)
		}
	}
	stopped = !flush()
	return malformed || (nonblank && !anyStanza), stopped && !image
}

func WalkApkInstalled(raw string, visit func(ApkStanza) bool) (malformed, stopped bool) {
	return walkApk(raw, false, visit)
}

func WalkImageApkInstalled(raw string, visit func(ApkStanza) bool) (limited bool) {
	_, limited = walkApk(raw, true, visit)
	return limited
}

func walkApk(raw string, image bool, visit func(ApkStanza) bool) (malformed, stopped bool) {
	var (
		s                               ApkStanza
		seenName, seenVersion, seenArch bool
		stanzaMalformed, stanzaSeen     bool
		anyStanza, nonblank             bool
	)

	flush := func() bool {
		if stanzaSeen {
			anyStanza = true
			if (stanzaMalformed && !image) || s.Name == "" || s.Version == "" {
				malformed = true
			} else if !visit(s) {
				return false
			}
		}
		s = ApkStanza{}
		seenName, seenVersion, seenArch = false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for raw != "" {
		var line string
		line, raw, _ = strings.Cut(raw, "\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if !flush() {
				return malformed, !image || strings.TrimSpace(raw) != ""
			}
			continue
		}
		nonblank = true
		if trimmed[0] == '#' {
			continue
		}
		stanzaSeen = true
		if len(line) < 2 || line[1] != ':' {
			stanzaMalformed = true
			continue
		}
		switch line[0] {
		case 'P':
			if seenName {
				stanzaMalformed = true
			}
			seenName = true
			s.Name = strings.TrimSpace(line[2:])
		case 'V':
			if seenVersion {
				stanzaMalformed = true
			}
			seenVersion = true
			s.Version = strings.TrimSpace(line[2:])
		case 'A':
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			s.Arch = strings.TrimSpace(line[2:])
		case 'o':
			s.Origin = strings.TrimSpace(line[2:])
		}
	}
	stopped = !flush()
	return malformed || (nonblank && !anyStanza), stopped && !image
}
