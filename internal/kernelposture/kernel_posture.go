package kernelposture

import (
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

type Assessment struct {
	RebootRequired    bool
	RebootObservation models.Observation
	RunningRelease    string
	RunningBuild      string
	RunningFlavor     string
	RunningArch       string
	RunningPackage    *models.PackageInfo
	InstalledLatest   *models.PackageInfo
	Livepatched       bool
	CustomKernel      bool
}

const (
	familyDebian = "debian"
	familyRPM    = "rpm"
	familyAlpine = "alpine"
)

var (
	debianReleasePattern = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)+(?:-[0-9][0-9A-Za-z.]*)?(?:\+[0-9A-Za-z.+~]+)?)-(.+)$`)
	alpineReleasePattern = regexp.MustCompile(`^([0-9][0-9A-Za-z._+~]*)-([0-9]+)-(.+)$`)
)

type candidate struct {
	pkg      models.PackageInfo
	arch     string
	flavor   string
	abi      string
	release  string
	unsigned bool
	core     bool
	pairBase string
	family   string
}

func isLinuxMetaSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	return source == "linux-meta" || strings.HasPrefix(source, "linux-meta-")
}

func isDebianKernelImageName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasPrefix(n, "linux-image-") {
		return false
	}
	if strings.HasSuffix(n, "-dbg") || strings.HasSuffix(n, "-dbgsym") {
		return false
	}
	rest := strings.TrimPrefix(n, "linux-image-")
	if strings.HasPrefix(rest, "unsigned-") {
		rest = strings.TrimPrefix(rest, "unsigned-")
	}
	if rest == "" {
		return false
	}
	first := rest[0]
	return first >= '0' && first <= '9'
}

func isRPMKernelImageName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "kernel", "kernel-core", "kernel-uek", "kernel-uek-core",
		"kernel-rt", "kernel-rt-core", "kernel-64k", "kernel-64k-core",
		"kernel-default", "kernel-default-base", "kernel-lt", "kernel-lt-core",
		"kernel-ml", "kernel-ml-core", "kernel-debug", "kernel-debug-core":
		return true
	}
	return false
}

func isAlpineKernelImageName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "linux-lts", "linux-virt", "linux-edge", "linux-rpi", "linux-rpi2",
		"linux-rpi4", "linux-stable", "linux-vanilla":
		return true
	}
	return false
}

func IsKernelImagePackageName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	return isDebianKernelImageName(n) || isRPMKernelImageName(n) || isAlpineKernelImageName(n)
}

func IsKernelImagePackage(pkg models.PackageInfo) bool {
	switch strings.ToLower(strings.TrimSpace(pkg.Manager)) {
	case "dpkg", "apt", "apt-get":
		if isLinuxMetaSource(pkg.Source) {
			return false
		}
		return isDebianKernelImageName(pkg.Name)
	case "rpm", "dnf", "yum", "zypper":
		return isRPMKernelImageName(pkg.Name)
	case "apk":
		return isAlpineKernelImageName(pkg.Name)
	}
	return IsKernelImagePackageName(pkg.Name)
}

func CanonicalArch(arch string) string {
	switch a := purl.CanonicalArch(arch); a {
	case "amd64", "arm64", "ppc64le", "s390x", "riscv64":
		return a
	case "arm":
		return "armhf"
	case "386":
		return "i386"
	default:
		return ""
	}
}

func familyFromEcosystem(ecosystem string) string {
	if pkgversion.RPMDistribution(ecosystem) != "" {
		return familyRPM
	}
	switch pkgversion.NormalizeEcosystem(ecosystem) {
	case "debian", "ubuntu":
		return familyDebian
	case "alpine":
		return familyAlpine
	default:
		return ""
	}
}

func packageFamily(pkg models.PackageInfo) string {
	switch strings.ToLower(strings.TrimSpace(pkg.Manager)) {
	case "dpkg", "apt", "apt-get":
		return familyDebian
	case "rpm", "dnf", "yum", "zypper":
		return familyRPM
	case "apk":
		return familyAlpine
	}
	return familyFromEcosystem(pkg.Ecosystem)
}

func parseDebianKernelPackage(pkg models.PackageInfo) (candidate, bool) {
	name := strings.ToLower(strings.TrimSpace(pkg.Name))
	if !strings.HasPrefix(name, "linux-image-") {
		return candidate{}, false
	}
	if strings.HasSuffix(name, "-dbg") || strings.HasSuffix(name, "-dbgsym") {
		return candidate{}, false
	}
	rest := strings.TrimPrefix(name, "linux-image-")
	unsigned := false
	if strings.HasPrefix(rest, "unsigned-") {
		unsigned = true
		rest = strings.TrimPrefix(rest, "unsigned-")
	}
	if strings.HasSuffix(rest, "-unsigned") {
		unsigned = true
		rest = strings.TrimSuffix(rest, "-unsigned")
	}
	match := debianReleasePattern.FindStringSubmatch(rest)
	if len(match) != 3 {
		return candidate{}, false
	}
	abi := match[1]
	flavor := strings.ToLower(match[2])
	return candidate{
		pkg:      pkg,
		arch:     CanonicalArch(pkg.Arch),
		flavor:   flavor,
		abi:      abi,
		release:  abi + "-" + flavor,
		unsigned: unsigned,
		family:   familyDebian,
	}, true
}

func parseDebianRelease(release string) (abi, flavor, normalized string, ok bool) {
	rel := strings.TrimSpace(release)
	match := debianReleasePattern.FindStringSubmatch(rel)
	if len(match) != 3 {
		return "", "", "", false
	}
	abi = match[1]
	flavor = strings.ToLower(match[2])
	return abi, flavor, abi + "-" + flavor, true
}

func dedupDebianUnsigned(cands []candidate) []candidate {
	signed := make(map[string]bool, len(cands))
	for _, c := range cands {
		if !c.unsigned {
			signed[c.pkg.Version+"\x00"+c.release+"\x00"+c.flavor+"\x00"+c.arch] = true
		}
	}
	out := make([]candidate, 0, len(cands))
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		if c.unsigned && signed[c.pkg.Version+"\x00"+c.release+"\x00"+c.flavor+"\x00"+c.arch] {
			continue
		}
		key := c.pkg.Name + "\x00" + c.pkg.Version + "\x00" + c.release + "\x00" + c.arch + "\x00" + c.flavor
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func rpmNameInfo(name string) (flavor string, core bool, pairBase string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "kernel":
		return "default", false, "kernel", true
	case "kernel-core":
		return "default", true, "kernel", true
	case "kernel-uek":
		return "uek", false, "kernel-uek", true
	case "kernel-uek-core":
		return "uek", true, "kernel-uek", true
	case "kernel-rt":
		return "rt", false, "kernel-rt", true
	case "kernel-rt-core":
		return "rt", true, "kernel-rt", true
	case "kernel-64k":
		return "64k", false, "kernel-64k", true
	case "kernel-64k-core":
		return "64k", true, "kernel-64k", true
	case "kernel-default":
		return "default", false, "", true
	case "kernel-default-base":
		return "default", false, "", true
	case "kernel-lt":
		return "lt", false, "", true
	case "kernel-lt-core":
		return "lt", true, "kernel-lt", true
	case "kernel-ml":
		return "ml", false, "", true
	case "kernel-ml-core":
		return "ml", true, "kernel-ml", true
	case "kernel-debug":
		return "debug", false, "kernel-debug", true
	case "kernel-debug-core":
		return "debug", true, "kernel-debug", true
	}
	return "", false, "", false
}

func parseRPMKernelPackage(pkg models.PackageInfo) (candidate, bool) {
	flavor, core, pairBase, ok := rpmNameInfo(pkg.Name)
	if !ok {
		return candidate{}, false
	}
	return candidate{
		pkg:      pkg,
		arch:     CanonicalArch(pkg.Arch),
		flavor:   flavor,
		core:     core,
		pairBase: pairBase,
		family:   familyRPM,
	}, true
}

func dedupRPMPaired(cands []candidate) []candidate {
	coreKeys := make(map[string]bool, len(cands))
	for _, c := range cands {
		if c.core && c.pairBase != "" {
			key := c.pairBase + "\x00" + c.pkg.Version + "\x00" + c.arch + "\x00" + c.flavor + "\x00" + pkgversion.NormalizeEcosystem(c.pkg.Ecosystem)
			coreKeys[key] = true
		}
	}
	out := make([]candidate, 0, len(cands))
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		key := c.pkg.Name + "\x00" + c.pkg.Version + "\x00" + c.arch + "\x00" + c.flavor + "\x00" + pkgversion.NormalizeEcosystem(c.pkg.Ecosystem)
		if seen[key] {
			continue
		}
		seen[key] = true
		if !c.core && c.pairBase != "" {
			pairKey := c.pairBase + "\x00" + c.pkg.Version + "\x00" + c.arch + "\x00" + c.flavor + "\x00" + pkgversion.NormalizeEcosystem(c.pkg.Ecosystem)
			if coreKeys[pairKey] {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func alpineFlavorFromName(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasPrefix(n, "linux-") || !IsKernelImagePackageName(n) {
		return "", false
	}
	flavor := strings.TrimPrefix(n, "linux-")
	if flavor == "" {
		return "", false
	}
	return flavor, true
}

func packageFlavor(pkg models.PackageInfo, family string) (string, bool) {
	switch family {
	case familyDebian:
		c, ok := parseDebianKernelPackage(pkg)
		if !ok {
			return "", false
		}
		return c.flavor, true
	case familyRPM:
		flavor, _, _, ok := rpmNameInfo(pkg.Name)
		return flavor, ok
	case familyAlpine:
		return alpineFlavorFromName(pkg.Name)
	default:
		return "", false
	}
}

func SameKernelTrack(a, b models.PackageInfo) bool {
	if !IsKernelImagePackage(a) || !IsKernelImagePackage(b) {
		return false
	}
	familyA := packageFamily(a)
	familyB := packageFamily(b)
	if familyA == "" || familyA != familyB {
		return false
	}
	archA := CanonicalArch(a.Arch)
	archB := CanonicalArch(b.Arch)
	if archA == "" || archA != archB {
		return false
	}
	flavorA, okA := packageFlavor(a, familyA)
	flavorB, okB := packageFlavor(b, familyB)
	if !okA || !okB || flavorA == "" || flavorA != flavorB {
		return false
	}
	return true
}

func detectFamily(host models.Host, facts models.SnapshotFacts) string {
	distro := strings.ToLower(strings.TrimSpace(facts.Host.Distro))
	if distro == "" {
		distro = strings.ToLower(strings.TrimSpace(host.Distro))
	}
	switch {
	case distro == "debian" || distro == "ubuntu" || strings.HasPrefix(distro, "debian") || strings.HasPrefix(distro, "ubuntu"):
		return familyDebian
	case distro == "alpine" || strings.HasPrefix(distro, "alpine"):
		return familyAlpine
	case isRPMDistro(distro):
		return familyRPM
	}
	for _, pkg := range facts.Packages {
		if !IsKernelImagePackage(pkg) {
			continue
		}
		if family := packageFamily(pkg); family != "" {
			return family
		}
	}
	for _, pkg := range facts.Packages {
		if family := packageFamily(pkg); family != "" {
			return family
		}
	}
	return ""
}

func isRPMDistro(distro string) bool {
	if pkgversion.RPMDistribution(distro) != "" {
		return true
	}
	switch {
	case distro == "rhel" || distro == "redhat" || distro == "red hat" ||
		strings.HasPrefix(distro, "rhel") || strings.Contains(distro, "red hat"):
		return true
	case distro == "centos" || strings.HasPrefix(distro, "centos") ||
		distro == "rocky" || strings.HasPrefix(distro, "rocky") ||
		distro == "almalinux" || strings.HasPrefix(distro, "almalinux") ||
		distro == "fedora" || strings.HasPrefix(distro, "fedora") ||
		distro == "amazon" || distro == "amzn" || strings.HasPrefix(distro, "amazon") ||
		distro == "oracle" || distro == "ol" || strings.Contains(distro, "oracle linux") ||
		distro == "suse" || distro == "sles" || strings.HasPrefix(distro, "suse") ||
		strings.HasPrefix(distro, "opensuse") || strings.HasPrefix(distro, "sles"):
		return true
	default:
		return false
	}
}

func normalizeReason(reason string) string {
	if reason == "" || !models.ValidObservationReason(reason) {
		return models.ObservationReasonPartial
	}
	return reason
}

func unknownAssessment(reason string, base Assessment) Assessment {
	base.RebootRequired = false
	base.RebootObservation = models.Observation{
		State:         models.ObservationStateUnknown,
		Reason:        normalizeReason(reason),
		SchemaVersion: models.CurrentObservationSchemaVersion,
	}
	return base
}

func finalizeAssessment(base Assessment, cmp int, observedAt time.Time) Assessment {
	state := models.ObservationStateAbsent
	base.RebootRequired = false
	if cmp < 0 {
		state = models.ObservationStatePresent
		base.RebootRequired = true
	}
	at := observedAt
	base.RebootObservation = models.Observation{
		State:         state,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &at,
	}
	return base
}

func Evaluate(host models.Host, facts models.SnapshotFacts, refNow time.Time, carried map[string]bool) Assessment {
	return EvaluateAt(host, facts, time.Time{}, refNow, carried)
}

func EvaluateAt(host models.Host, facts models.SnapshotFacts, ingestedAt, now time.Time, carried map[string]bool) Assessment {
	base := Assessment{
		RunningRelease: strings.TrimSpace(facts.Host.Kernel),
		RunningBuild:   strings.TrimSpace(facts.Host.KernelBuild),
	}
	for i, refNow := range [...]time.Time{now, ingestedAt} {
		if i == 1 && (ingestedAt.IsZero() || ingestedAt.Equal(now)) {
			break
		}
		hostOK, hostReason := models.EvaluateCollectorAuthority(facts, "host", models.CollectorAuthorityOptions{
			ReferenceNow:       refNow,
			RequireRawReport:   true,
			RequireSchemaVer:   models.CurrentEvidenceSchemaVersion,
			RequiredCapability: models.CapabilityKernelPosture,
			CarriedCollectors:  carried,
		})
		if !hostOK {
			return unknownAssessment(hostReason, base)
		}
		packagesOK, packagesReason := models.EvaluateCollectorAuthority(facts, "packages", models.CollectorAuthorityOptions{
			ReferenceNow:      refNow,
			RequireRawReport:  true,
			CarriedCollectors: carried,
		})
		if !packagesOK {
			return unknownAssessment(packagesReason, base)
		}
		state, reason := models.EvaluateResourceObservation(facts.Host.KernelObservation, refNow, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, true)
		if state != models.ObservationStatePresent {
			return unknownAssessment(reason, base)
		}
	}
	obsTime := now
	if facts.Host.KernelObservation != nil && facts.Host.KernelObservation.ObservedAt != nil && !facts.Host.KernelObservation.ObservedAt.IsZero() {
		obsTime = *facts.Host.KernelObservation.ObservedAt
	}
	livepatch := facts.Host.KernelLivepatch
	if livepatch == nil {
		return unknownAssessment(models.ObservationReasonPartial, base)
	}
	if livepatch.Active {
		base.Livepatched = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	if livepatch.State != models.ObservationStateAbsent {
		reason := models.ObservationReasonPartial
		if livepatch.State == models.ObservationStateUnknown && livepatch.Reason != "" && models.ValidObservationReason(livepatch.Reason) {
			reason = livepatch.Reason
		}
		return unknownAssessment(reason, base)
	}
	hostArch := CanonicalArch(facts.Host.Arch)
	if hostArch == "" {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	base.RunningArch = hostArch
	if strings.TrimSpace(facts.Host.Kernel) == "" || len(facts.Packages) == 0 {
		return unknownAssessment(models.ObservationReasonPartial, base)
	}
	switch detectFamily(host, facts) {
	case familyDebian:
		return evaluateDebian(host, facts, hostArch, obsTime, base)
	case familyRPM:
		return evaluateRPM(host, facts, hostArch, obsTime, base)
	case familyAlpine:
		return evaluateAlpine(host, facts, hostArch, obsTime, base)
	default:
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
}

func isUbuntuHost(host models.Host, facts models.SnapshotFacts, cands []candidate) bool {
	for _, c := range cands {
		if pkgversion.NormalizeEcosystem(c.pkg.Ecosystem) == "ubuntu" {
			return true
		}
	}
	distro := strings.ToLower(strings.TrimSpace(facts.Host.Distro))
	if distro == "" {
		distro = strings.ToLower(strings.TrimSpace(host.Distro))
	}
	return strings.Contains(distro, "ubuntu")
}

func evaluateDebian(host models.Host, facts models.SnapshotFacts, hostArch string, obsTime time.Time, base Assessment) Assessment {
	abi, flavor, releaseNorm, ok := parseDebianRelease(facts.Host.Kernel)
	if !ok {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	base.RunningFlavor = flavor
	build := strings.TrimSpace(facts.Host.KernelBuild)
	if build == "" {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	cands := make([]candidate, 0)
	for _, pkg := range facts.Packages {
		if isLinuxMetaSource(pkg.Source) {
			continue
		}
		if packageFamily(pkg) != familyDebian {
			continue
		}
		c, ok := parseDebianKernelPackage(pkg)
		if !ok {
			continue
		}
		cands = append(cands, c)
	}
	for _, c := range cands {
		if c.arch == "" {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
	}
	cands = dedupDebianUnsigned(cands)
	track := make([]candidate, 0, len(cands))
	for _, c := range cands {
		if c.arch == hostArch && c.flavor == flavor {
			track = append(track, c)
		}
	}
	if len(track) == 0 {
		base.CustomKernel = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	releaseMatches := make([]candidate, 0, 1)
	for _, c := range track {
		if c.release == releaseNorm {
			releaseMatches = append(releaseMatches, c)
		}
	}
	if len(releaseMatches) == 0 {
		base.CustomKernel = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	runningVersion := build
	if isUbuntuHost(host, facts, cands) {
		runningVersion = abi + "." + build
	}
	var running candidate
	if len(releaseMatches) == 1 {
		running = releaseMatches[0]
	} else {
		equal := make([]candidate, 0, 1)
		for _, c := range releaseMatches {
			cmp, err := pkgversion.CompareEcosystem(c.pkg.Ecosystem, c.pkg.Version, runningVersion)
			if err != nil {
				return unknownAssessment(models.ObservationReasonAmbiguous, base)
			}
			if cmp == 0 {
				equal = append(equal, c)
			}
		}
		if len(equal) != 1 {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		running = equal[0]
	}
	if _, err := pkgversion.CompareEcosystem(running.pkg.Ecosystem, runningVersion, running.pkg.Version); err != nil {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	latest := track[0]
	for _, c := range track[1:] {
		cmp, err := pkgversion.CompareEcosystem(c.pkg.Ecosystem, c.pkg.Version, latest.pkg.Version)
		if err != nil {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		if cmp > 0 || (cmp == 0 && c.pkg.Name < latest.pkg.Name) {
			latest = c
		}
	}
	cmp, err := pkgversion.CompareEcosystem(running.pkg.Ecosystem, runningVersion, latest.pkg.Version)
	if err != nil {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	runningPkg := running.pkg
	runningPkg.Version = runningVersion
	latestPkg := latest.pkg
	base.RunningPackage = &runningPkg
	base.InstalledLatest = &latestPkg
	return finalizeAssessment(base, cmp, obsTime)
}

func isSUSEDistro(distro string) bool {
	d := strings.ToLower(strings.TrimSpace(distro))
	return d == "suse" || d == "sles" || strings.HasPrefix(d, "suse") ||
		strings.HasPrefix(d, "sles") || strings.HasPrefix(d, "opensuse")
}

func suseOmittedArchAllowed(lowerRelease, distro string) bool {
	if strings.Contains(lowerRelease, ".el") || strings.Contains(lowerRelease, ".fc") ||
		strings.Contains(lowerRelease, ".amzn") || strings.Contains(lowerRelease, "uek") {
		return false
	}
	explicit := strings.HasSuffix(lowerRelease, "-default") ||
		strings.HasSuffix(lowerRelease, "-azure") || strings.HasSuffix(lowerRelease, "-rt")
	if !explicit {
		return false
	}
	return isSUSEDistro(distro)
}

func parseRPMRunningRelease(release, hostArch string) (version, flavor, arch string, ok bool) {
	return parseRPMRunningReleaseForDistro(release, hostArch, "")
}

func parseRPMRunningReleaseForDistro(release, hostArch, distro string) (version, flavor, arch string, ok bool) {
	rel := strings.TrimSpace(release)
	if rel == "" {
		return "", "", "", false
	}
	wantArch := CanonicalArch(hostArch)
	lower := strings.ToLower(rel)
	for _, fl := range []string{"64k", "debug", "rt"} {
		suffix := "+" + fl
		if strings.HasSuffix(lower, suffix) {
			flavor = fl
			rel = rel[:len(rel)-len(suffix)]
			lower = strings.ToLower(rel)
			break
		}
	}
	for _, token := range []string{"x86_64", "amd64", "aarch64", "arm64", "armv7l", "armv7hl", "armv7", "i686", "i586", "ppc64le", "ppc64el", "s390x", "riscv64"} {
		matched := false
		for _, sep := range []string{".", "-", "+"} {
			suffix := sep + token
			if strings.HasSuffix(lower, suffix) {
				arch = CanonicalArch(token)
				rel = rel[:len(rel)-len(suffix)]
				lower = strings.ToLower(rel)
				matched = true
				break
			}
		}
		if matched {
			break
		}
	}
	if arch == "" {
		if !suseOmittedArchAllowed(lower, distro) {
			return "", "", "", false
		}
		arch = wantArch
	}
	if wantArch == "" || arch != wantArch {
		return "", "", "", false
	}
	if flavor == "" {
		for _, fl := range []string{"default", "rt", "64k", "debug", "lt", "ml"} {
			suffix := "-" + fl
			if strings.HasSuffix(lower, suffix) {
				flavor = fl
				rel = rel[:len(rel)-len(suffix)]
				lower = strings.ToLower(rel)
				break
			}
		}
	}
	if flavor == "" {
		switch {
		case strings.Contains(lower, "uek"):
			flavor = "uek"
		case strings.Contains(lower, ".rt") || strings.Contains(lower, "-rt") || strings.Contains(lower, "_rt"):
			flavor = "rt"
		case strings.Contains(lower, "64k"):
			flavor = "64k"
		case strings.Contains(lower, "debug"):
			flavor = "debug"
		case strings.Contains(lower, ".lt") || strings.Contains(lower, "-lt"):
			flavor = "lt"
		case strings.Contains(lower, ".ml") || strings.Contains(lower, "-ml"):
			flavor = "ml"
		default:
			flavor = "default"
		}
	}
	version = strings.TrimSpace(rel)
	if version == "" {
		return "", "", "", false
	}
	return version, flavor, arch, true
}

func evaluateRPM(host models.Host, facts models.SnapshotFacts, hostArch string, obsTime time.Time, base Assessment) Assessment {
	distro := strings.ToLower(strings.TrimSpace(facts.Host.Distro))
	if distro == "" {
		distro = strings.ToLower(strings.TrimSpace(host.Distro))
	}
	runningVersion, flavor, runningArch, ok := parseRPMRunningReleaseForDistro(facts.Host.Kernel, hostArch, distro)
	if !ok {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	base.RunningFlavor = flavor
	base.RunningArch = runningArch
	cands := make([]candidate, 0)
	for _, pkg := range facts.Packages {
		if packageFamily(pkg) != familyRPM {
			continue
		}
		c, ok := parseRPMKernelPackage(pkg)
		if !ok {
			continue
		}
		cands = append(cands, c)
	}
	for _, c := range cands {
		if c.arch == "" {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
	}
	for _, c := range cands {
		if !pkgversion.SupportedEcosystem(c.pkg.Ecosystem) || pkgversion.NormalizeEcosystem(c.pkg.Ecosystem) == "" {
			return unknownAssessment(models.ObservationReasonUnsupported, base)
		}
	}
	cands = dedupRPMPaired(cands)
	track := make([]candidate, 0, len(cands))
	for _, c := range cands {
		if c.arch == hostArch && c.flavor == flavor {
			track = append(track, c)
		}
	}
	if len(track) == 0 {
		base.CustomKernel = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	matching := make([]candidate, 0, 1)
	for _, c := range track {
		cmp, err := pkgversion.CompareEcosystem(c.pkg.Ecosystem, c.pkg.Version, runningVersion)
		if err != nil {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		if cmp == 0 {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		base.CustomKernel = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	if len(matching) > 1 {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	running := matching[0]
	latest := track[0]
	for _, c := range track[1:] {
		cmp, err := pkgversion.CompareEcosystem(c.pkg.Ecosystem, c.pkg.Version, latest.pkg.Version)
		if err != nil {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		if cmp > 0 || (cmp == 0 && c.pkg.Name < latest.pkg.Name) {
			latest = c
		}
	}
	cmp, err := pkgversion.CompareEcosystem(running.pkg.Ecosystem, runningVersion, latest.pkg.Version)
	if err != nil {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	runningPkg := running.pkg
	runningPkg.Version = runningVersion
	latestPkg := latest.pkg
	base.RunningPackage = &runningPkg
	base.InstalledLatest = &latestPkg
	return finalizeAssessment(base, cmp, obsTime)
}

func evaluateAlpine(host models.Host, facts models.SnapshotFacts, hostArch string, obsTime time.Time, base Assessment) Assessment {
	release := strings.TrimSpace(facts.Host.Kernel)
	match := alpineReleasePattern.FindStringSubmatch(release)
	if len(match) != 4 {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	upstream := match[1]
	revision := match[2]
	flavor := strings.ToLower(match[3])
	base.RunningFlavor = flavor
	runningVersion := upstream + "-r" + revision
	targetName := "linux-" + flavor
	cands := make([]candidate, 0, 1)
	for _, pkg := range facts.Packages {
		if packageFamily(pkg) != familyAlpine {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(pkg.Name), targetName) {
			continue
		}
		arch := CanonicalArch(pkg.Arch)
		if arch == "" {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		cands = append(cands, candidate{pkg: pkg, arch: arch, flavor: flavor, release: flavor, family: familyAlpine})
	}
	if len(cands) == 0 {
		base.CustomKernel = true
		return unknownAssessment(models.ObservationReasonLivepatched, base)
	}
	track := make([]candidate, 0, len(cands))
	for _, c := range cands {
		if c.arch == hostArch {
			track = append(track, c)
		}
	}
	if len(track) == 0 {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	var running candidate
	if len(track) == 1 {
		running = track[0]
	} else {
		equal := make([]candidate, 0, 1)
		for _, c := range track {
			cmp, err := pkgversion.CompareEcosystem("alpine", c.pkg.Version, runningVersion)
			if err != nil {
				return unknownAssessment(models.ObservationReasonAmbiguous, base)
			}
			if cmp == 0 {
				equal = append(equal, c)
			}
		}
		if len(equal) != 1 {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		running = equal[0]
	}
	latest := track[0]
	for _, c := range track[1:] {
		cmp, err := pkgversion.CompareEcosystem("alpine", c.pkg.Version, latest.pkg.Version)
		if err != nil {
			return unknownAssessment(models.ObservationReasonAmbiguous, base)
		}
		if cmp > 0 {
			latest = c
		}
	}
	cmp, err := pkgversion.CompareEcosystem("alpine", runningVersion, latest.pkg.Version)
	if err != nil {
		return unknownAssessment(models.ObservationReasonAmbiguous, base)
	}
	runningPkg := running.pkg
	runningPkg.Version = runningVersion
	latestPkg := latest.pkg
	base.RunningPackage = &runningPkg
	base.InstalledLatest = &latestPkg
	return finalizeAssessment(base, cmp, obsTime)
}
