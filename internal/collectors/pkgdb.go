package collectors

import "strings"

type dpkgStanza struct {
	name       string
	version    string
	arch       string
	source     string
	origin     string
	maintainer string
}

type apkStanza struct {
	name    string
	version string
	arch    string
}

func validDpkgStatus(status string) (installed, valid bool) {
	var fields [3]string
	n := 0
	for field := range strings.FieldsSeq(status) {
		if n == len(fields) {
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

// walkDpkgStatus streams validated installed dpkg stanzas to visit.
func walkDpkgStatus(raw string, visit func(dpkgStanza) bool) (malformed, stopped bool) {
	var (
		name, status, version, arch, source, origin, maintainer string
		seenName, seenStatus, seenVersion, seenArch             bool
		stanzaMalformed, stanzaSeen, anyValidStanza             bool
	)

	flush := func() bool {
		if stanzaSeen {
			installed, valid := validDpkgStatus(status)
			if stanzaMalformed || name == "" || !valid || (installed && version == "") {
				malformed = true
			} else {
				anyValidStanza = true
				if installed && !visit(dpkgStanza{
					name:       name,
					version:    version,
					arch:       arch,
					source:     source,
					origin:     origin,
					maintainer: maintainer,
				}) {
					stopped = true
					return false
				}
			}
		}
		name, status, version, arch, source, origin, maintainer = "", "", "", "", "", "", ""
		seenName, seenStatus, seenVersion, seenArch = false, false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			if !flush() {
				break
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if !stanzaSeen {
				stanzaMalformed = true
			}
			continue
		}
		stanzaSeen = true
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) == "" {
			stanzaMalformed = true
			continue
		}
		switch strings.TrimSpace(key) {
		case "Package":
			if seenName {
				stanzaMalformed = true
			}
			seenName = true
			name = strings.TrimSpace(value)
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
			version = strings.TrimSpace(value)
		case "Architecture":
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			arch = strings.TrimSpace(value)
		case "Source":
			source = strings.TrimSpace(value)
		case "Origin":
			origin = strings.TrimSpace(value)
		case "Maintainer":
			maintainer = strings.TrimSpace(value)
		}
	}
	if !stopped {
		flush()
	}
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
	return malformed, stopped
}

// walkApkInstalled streams validated apk stanzas to visit.
func walkApkInstalled(raw string, visit func(apkStanza) bool) (malformed, stopped bool) {
	var (
		name, version, arch             string
		seenName, seenVersion, seenArch bool
		stanzaMalformed, stanzaSeen     bool
		anyValidStanza                  bool
	)

	flush := func() bool {
		if stanzaSeen {
			if stanzaMalformed || name == "" || version == "" {
				malformed = true
			} else {
				anyValidStanza = true
				if !visit(apkStanza{name: name, version: version, arch: arch}) {
					stopped = true
					return false
				}
			}
		}
		name, version, arch = "", "", ""
		seenName, seenVersion, seenArch = false, false, false
		stanzaMalformed, stanzaSeen = false, false
		return true
	}

	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			if !flush() {
				break
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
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
			name = strings.TrimSpace(line[2:])
		case 'V':
			if seenVersion {
				stanzaMalformed = true
			}
			seenVersion = true
			version = strings.TrimSpace(line[2:])
		case 'A':
			if seenArch {
				stanzaMalformed = true
			}
			seenArch = true
			arch = strings.TrimSpace(line[2:])
		}
	}
	if !stopped {
		flush()
	}
	if strings.TrimSpace(raw) != "" && !anyValidStanza && !malformed {
		malformed = true
	}
	return malformed, stopped
}
