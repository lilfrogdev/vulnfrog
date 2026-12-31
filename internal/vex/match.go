package vex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/pkgversion"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const (
	MaxVEXBytes      = 4 << 20
	MaxVEXDepth      = 32
	MaxVEXStatements = 5000
	purlSchemePrefix = "pkg:"
)

var (
	ociDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ociTagPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	ociRepoComponent = regexp.MustCompile(`^[a-z0-9]+(?:[._-]+[a-z0-9]+)*$`)
	ociHostPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
)

type MatchDocument struct {
	Statements []MatchStatement
}

type MatchStatement struct {
	VulnIDs       []string
	Products      []string
	Status        string
	Justification string
}

type ImagePackage struct {
	Name      string
	Version   string
	Arch      string
	Ecosystem string
}

type MatchSuppression struct {
	VulnID        string
	Package       string
	Version       string
	Status        string
	Justification string
}

func ParseVEX(raw []byte) (*MatchDocument, error) {
	if len(raw) == 0 {
		return nil, errors.New("oci: VEX document is empty")
	}
	if len(raw) > MaxVEXBytes {
		return nil, fmt.Errorf("oci: VEX document exceeds %d bytes", MaxVEXBytes)
	}
	if err := ValidateVEXJSONBounds(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Statements []json.RawMessage `json:"statements"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("oci: VEX document is malformed")
	}
	if len(doc.Statements) > MaxVEXStatements {
		return nil, fmt.Errorf("oci: VEX statement count exceeds %d", MaxVEXStatements)
	}
	out := &MatchDocument{Statements: make([]MatchStatement, 0, len(doc.Statements))}
	for _, rawStmt := range doc.Statements {
		var stmt struct {
			Vulnerability json.RawMessage   `json:"vulnerability"`
			Products      []json.RawMessage `json:"products"`
			Status        string            `json:"status"`
			Justification string            `json:"justification"`
		}
		if err := json.Unmarshal(rawStmt, &stmt); err != nil {
			return nil, errors.New("oci: VEX statement is malformed")
		}
		var ids []string
		seenIDs := map[string]struct{}{}
		addID := func(id string) {
			id = vexSanitizeText(id, 256)
			if id == "" {
				return
			}
			key := strings.ToLower(id)
			if _, dup := seenIDs[key]; dup {
				return
			}
			seenIDs[key] = struct{}{}
			ids = append(ids, id)
		}
		if len(stmt.Vulnerability) > 0 {
			var vulnName string
			if err := json.Unmarshal(stmt.Vulnerability, &vulnName); err == nil {
				addID(vulnName)
			} else {
				var vulnObj struct {
					Name    string   `json:"name"`
					ID      string   `json:"@id"`
					Aliases []string `json:"aliases"`
				}
				if err := json.Unmarshal(stmt.Vulnerability, &vulnObj); err != nil {
					return nil, errors.New("oci: VEX vulnerability is malformed")
				}
				addID(vulnObj.Name)
				addID(vulnObj.ID)
				for _, alias := range vulnObj.Aliases {
					addID(alias)
				}
			}
		}
		var products []string
		addProduct := func(product string) {
			if strings.IndexFunc(product, unicode.IsControl) >= 0 {
				return
			}
			product = strings.TrimSpace(product)
			if len(products) < 4096 && product != "" && len(product) <= 2048 {
				products = append(products, product)
			}
		}
		for _, rawProduct := range stmt.Products {
			if len(products) >= 4096 {
				break
			}
			var productStr string
			if err := json.Unmarshal(rawProduct, &productStr); err == nil {
				addProduct(productStr)
				continue
			}
			var productObj struct {
				ID          string          `json:"@id"`
				AltID       string          `json:"id"`
				PURL        string          `json:"purl"`
				Identifiers json.RawMessage `json:"identifiers"`
			}
			if err := json.Unmarshal(rawProduct, &productObj); err != nil {
				continue
			}
			for _, candidate := range []string{productObj.ID, productObj.AltID, productObj.PURL} {
				addProduct(candidate)
			}
			if len(productObj.Identifiers) > 0 {
				var idMap map[string]string
				if err := json.Unmarshal(productObj.Identifiers, &idMap); err == nil {
					for _, candidate := range idMap {
						addProduct(candidate)
					}
				} else {
					var idList []string
					if err := json.Unmarshal(productObj.Identifiers, &idList); err == nil {
						for _, candidate := range idList {
							addProduct(candidate)
						}
					}
				}
			}
		}
		out.Statements = append(out.Statements, MatchStatement{
			VulnIDs:       ids,
			Products:      products,
			Status:        strings.ToLower(strings.TrimSpace(stmt.Status)),
			Justification: vexSanitizeText(stmt.Justification, 256),
		})
	}
	return out, nil
}

func ValidateVEXJSONBounds(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	started := false
	done := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !started {
				return errors.New("oci: VEX document is empty")
			}
			if !done || depth != 0 {
				return errors.New("oci: VEX document is incomplete")
			}
			return nil
		}
		if err != nil {
			return errors.New("oci: VEX document is malformed")
		}
		if done {
			return errors.New("oci: VEX document has trailing data")
		}
		started = true
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > MaxVEXDepth {
					return fmt.Errorf("oci: VEX document nesting exceeds %d", MaxVEXDepth)
				}
			case '}', ']':
				depth--
				if depth < 0 {
					return errors.New("oci: VEX document is malformed")
				}
				if depth == 0 {
					done = true
				}
			}
			continue
		}
		if depth == 0 {
			done = true
		}
	}
}

func (d *MatchDocument) Match(vulnIDs []string, imageDigest string, pkg ImagePackage, qualifiedEco ...string) (MatchSuppression, bool) {
	if d == nil || len(d.Statements) == 0 {
		return MatchSuppression{}, false
	}
	return MatchStatements(len(d.Statements), func(i int) MatchStatement {
		return d.Statements[i]
	}, vulnIDs, imageDigest, pkg, qualifiedEco...)
}

func MatchStatements(count int, at func(int) MatchStatement, vulnIDs []string, imageDigest string, pkg ImagePackage, qualifiedEco ...string) (MatchSuppression, bool) {
	if count <= 0 || at == nil {
		return MatchSuppression{}, false
	}
	pkgEco := pkg.Ecosystem
	fullDistroVer := ""
	if len(qualifiedEco) > 0 && strings.TrimSpace(qualifiedEco[0]) != "" {
		pkgEco = strings.TrimSpace(qualifiedEco[0])
	}
	if len(qualifiedEco) > 1 {
		fullDistroVer = strings.TrimSpace(qualifiedEco[1])
	}
	findingIDs := map[string]struct{}{}
	for _, id := range vulnIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		if id != "" {
			findingIDs[id] = struct{}{}
		}
	}
	if len(findingIDs) == 0 {
		return MatchSuppression{}, false
	}
	for i := 0; i < count; i++ {
		stmt := at(i)
		if stmt.Status != "not_affected" && stmt.Status != "fixed" {
			continue
		}
		idMatch := false
		for _, id := range stmt.VulnIDs {
			if _, ok := findingIDs[strings.ToLower(strings.TrimSpace(id))]; ok {
				idMatch = true
				break
			}
		}
		if !idMatch {
			continue
		}
		if len(stmt.Products) == 0 {
			continue
		}
		productMatch := false
		for _, product := range stmt.Products {
			if product == "" {
				continue
			}
			if ProductMatchesDigest(product, imageDigest) || ProductMatchesPURL(product, pkg, pkgEco, fullDistroVer) {
				productMatch = true
				break
			}
		}
		if !productMatch {
			continue
		}
		return MatchSuppression{
			VulnID:        vulnIDs[0],
			Package:       pkg.Name,
			Version:       pkg.Version,
			Status:        stmt.Status,
			Justification: stmt.Justification,
		}, true
	}
	return MatchSuppression{}, false
}

func ProductMatchesDigest(product, digest string) bool {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !ociDigestPattern.MatchString(digest) {
		return false
	}
	if strings.IndexFunc(product, unicode.IsControl) >= 0 {
		return false
	}
	product = strings.TrimSpace(product)
	if len(product) == 0 || len(product) > 2048 {
		return false
	}
	if strings.EqualFold(strings.TrimPrefix(product, "@"), digest) {
		return true
	}
	if len(product) >= 4 && strings.EqualFold(product[:4], purlSchemePrefix) {
		p, err := purl.Parse(product)
		return err == nil && (p.Type == "oci" || p.Type == "docker") && strings.EqualFold(p.Version, digest)
	}
	name, tail, ok := strings.Cut(product, "@")
	if !ok || !strings.EqualFold(tail, digest) {
		return false
	}
	return validImageReference(name + "@" + digest)
}

func ProductMatchesPURL(product string, pkg ImagePackage, qualifiedEco ...string) bool {
	p, err := purl.Parse(product)
	if err != nil || p.Version == "" {
		return false
	}
	purlType, qualifiers := p.Type, p.Qualifiers
	name, namespace, fullName := p.Name, p.Namespace, p.Name
	if namespace != "" {
		fullName = namespace + "/" + name
	}
	if purlType == "rpm" {
		productVersion, validProduct := purl.RPMVersion(p.Version, qualifiers["epoch"])
		packageVersion, validPackage := purl.RPMVersion(pkg.Version, "")
		if !validProduct || !validPackage || productVersion != packageVersion {
			return false
		}
	} else if p.Version != pkg.Version {
		return false
	}
	archQual := qualifiers["arch"]
	if archQual == "" {
		archQual = qualifiers["architecture"]
	}
	if archQual != "" {
		if !VexArchMatches(archQual, pkg.Arch) {
			return false
		}
	}
	effectiveEco := ""
	fullDistroVer := ""
	if len(qualifiedEco) > 0 {
		effectiveEco = strings.TrimSpace(qualifiedEco[0])
	}
	if len(qualifiedEco) > 1 {
		fullDistroVer = strings.TrimSpace(qualifiedEco[1])
	}
	if effectiveEco == "" {
		effectiveEco = strings.TrimSpace(pkg.Ecosystem)
	}
	pkgEco := CanonicalPackageEcosystem(effectiveEco)
	if purlType == "rpm" {
		family, release, ok := purl.RPMDistro(namespace, qualifiers["distro"])
		if !ok || family != pkgversion.RPMDistribution(effectiveEco) || !VEXReleaseMatches(release, effectiveEco, fullDistroVer) {
			return false
		}
		return name == pkg.Name
	}
	if distroQual := qualifiers["distro"]; distroQual != "" {
		family, release, ok := purl.ParseDistro(distroQual)
		if family == "" && (purlType == "deb" || purlType == "apk") {
			family = strings.ToLower(namespace)
		}
		if !ok || family != pkgEco || !VEXReleaseMatches(release, effectiveEco, fullDistroVer) {
			return false
		}
	}
	purlEco := ""
	switch purlType {
	case "deb":
		switch strings.ToLower(namespace) {
		case "ubuntu":
			purlEco = "ubuntu"
		case "debian":
			purlEco = "debian"
		default:
			if namespace == "" {
				purlEco = "deb-" + pkgEco
			}
		}
	case "apk":
		if namespace == "" || strings.EqualFold(namespace, "alpine") {
			purlEco = "alpine"
		}
	case "golang":
		purlEco = "golang"
	case "npm":
		purlEco = "npm"
	case "pypi":
		purlEco = "pypi"
	default:
		purlEco = purlType
	}
	if purlEco != pkgEco {
		return false
	}
	switch purlType {
	case "npm", "golang":
		return fullName == pkg.Name
	case "pypi":
		return namespace == "" && name == pkg.Name
	case "deb", "apk":
		return name == pkg.Name
	default:
		return fullName == pkg.Name
	}
}

func VexArchMatches(purlArch, pkgArch string) bool {
	p, k := purl.CanonicalArch(purlArch), purl.CanonicalArch(pkgArch)
	return p != "" && k != "" && p == k
}

func ReleaseVersionMatches(a, b string) bool {
	return a != "" && b != "" && (a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+"."))
}

func VEXReleaseMatches(release, effectiveEco, fullDistroVer string) bool {
	if release == "" {
		return true
	}
	_, ecoVer, _ := strings.Cut(effectiveEco, ":")
	ecoVer = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ecoVer)), "v")
	imgVer := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fullDistroVer)), "v")
	if ecoVer != "" {
		if !ReleaseVersionMatches(ecoVer, release) {
			return false
		}
		if imgVer != "" && ReleaseVersionMatches(ecoVer, imgVer) {
			return ReleaseVersionMatches(imgVer, release)
		}
		return true
	}
	return ReleaseVersionMatches(imgVer, release)
}

func RPMDistroFromNamespace(namespace string) string {
	namespace = strings.Trim(strings.TrimSpace(namespace), "/")
	if namespace == "" || strings.Contains(namespace, "/") {
		return ""
	}
	family, _, _ := purl.RPMDistro(namespace, "")
	return CanonicalRPMDistro(family)
}

func CanonicalRPMDistro(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	if pkgversion.RPMDistribution(raw) == "" {
		return ""
	}
	if family := pkgversion.NormalizeEcosystem(raw); family == "rhel" {
		return "redhat"
	}
	return pkgversion.NormalizeEcosystem(raw)
}

func CanonicalPackageEcosystem(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	head, _, _ := strings.Cut(raw, ":")
	head = strings.TrimSpace(head)
	if CanonicalRPMDistro(head) != "" {
		return "rpm"
	}
	switch head {
	case "ubuntu", "deb", "dpkg", "apt":
		if head == "ubuntu" || strings.Contains(raw, "ubuntu") {
			return "ubuntu"
		}
		return "debian"
	case "debian":
		return "debian"
	case "alpine", "apk":
		return "alpine"
	case "rpm", "dnf", "yum", "zypper":
		return "rpm"
	case "go", "golang":
		return "golang"
	case "npm":
		return "npm"
	case "pypi", "pip":
		return "pypi"
	case "thirdparty":
		return "thirdparty"
	default:
		return head
	}
}

func vexSanitizeText(s string, max int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	s = b.String()
	if max > 0 && len(s) > max {
		s = s[:max]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return strings.Clone(strings.TrimSpace(s))
}

func validImageReference(raw string) bool {
	if raw == "" {
		return false
	}
	if raw != strings.TrimSpace(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f || raw[i] >= 0x80 {
			return false
		}
	}
	if strings.Contains(raw, "://") {
		return false
	}
	namePart := raw
	if idx := strings.Index(raw, "@"); idx >= 0 {
		if strings.Index(raw[idx+1:], "@") >= 0 {
			return false
		}
		if !ociDigestPattern.MatchString(raw[idx+1:]) {
			return false
		}
		namePart = raw[:idx]
		if namePart == "" {
			return false
		}
	}
	lastSlash := strings.LastIndex(namePart, "/")
	if colon := strings.LastIndex(namePart, ":"); colon > lastSlash {
		if !ociTagPattern.MatchString(namePart[colon+1:]) {
			return false
		}
		namePart = namePart[:colon]
	}
	if namePart == "" || strings.HasPrefix(namePart, "/") || strings.HasSuffix(namePart, "/") {
		return false
	}
	if strings.ContainsAny(namePart, " \t\r\n\\") || strings.Contains(namePart, "//") {
		return false
	}
	registry := "docker.io"
	repository := namePart
	if slash := strings.Index(namePart, "/"); slash >= 0 {
		first := namePart[:slash]
		if strings.EqualFold(first, "localhost") || strings.ContainsAny(first, ".:") {
			registry = first
			repository = namePart[slash+1:]
		}
	}
	normalized, ok := normalizeRegistryHost(registry)
	if !ok {
		return false
	}
	parts := strings.Split(repository, "/")
	for _, part := range parts {
		if len(part) == 0 || len(part) > 255 || !ociRepoComponent.MatchString(part) {
			return false
		}
	}
	if normalized == "docker.io" && !strings.Contains(repository, "/") {
		repository = "library/" + repository
	}
	return len(repository) <= 4096
}

func normalizeRegistryHost(raw string) (string, bool) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return "", false
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@\\") {
		return "", false
	}
	host := raw
	port := ""
	if strings.HasPrefix(raw, "[") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", false
		}
		host, port = h, p
	} else if strings.Count(raw, ":") == 1 {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", false
		}
		host, port = h, p
	} else if strings.Count(raw, ":") > 1 {
		return "", false
	}
	if host == "" || len(host) > 253 {
		return "", false
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
	}
	if net.ParseIP(host) == nil && !ociHostPattern.MatchString(host) {
		return "", false
	}
	if port == "443" {
		port = ""
	}
	if port == "" {
		switch host {
		case "docker.io", "index.docker.io", "registry-1.docker.io":
			host = "docker.io"
		}
	}
	if port != "" {
		return net.JoinHostPort(host, port), true
	}
	return host, true
}
