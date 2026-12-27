package oci

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const (
	maxVEXBytes      = 4 << 20
	maxVEXDepth      = 32
	maxVEXStatements = 5000
)

func ParseVEX(raw []byte) (*VEXDocument, error) {
	if len(raw) == 0 {
		return nil, errors.New("oci: VEX document is empty")
	}
	if len(raw) > maxVEXBytes {
		return nil, fmt.Errorf("oci: VEX document exceeds %d bytes", maxVEXBytes)
	}
	if err := validateVEXJSONBounds(raw); err != nil {
		return nil, err
	}
	var doc struct {
		Statements []json.RawMessage `json:"statements"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("oci: VEX document is malformed")
	}
	if len(doc.Statements) > maxVEXStatements {
		return nil, fmt.Errorf("oci: VEX statement count exceeds %d", maxVEXStatements)
	}
	out := &VEXDocument{Statements: make([]VEXStatement, 0, len(doc.Statements))}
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
			id = sanitizeText(id, 256)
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
		for _, rawProduct := range stmt.Products {
			if len(products) >= 4096 {
				break
			}
			var productStr string
			if err := json.Unmarshal(rawProduct, &productStr); err == nil {
				productStr = sanitizeText(productStr, 2048)
				if productStr != "" {
					products = append(products, productStr)
				}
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
				candidate = sanitizeText(candidate, 2048)
				if candidate != "" {
					products = append(products, candidate)
				}
			}
			if len(productObj.Identifiers) > 0 {
				var idMap map[string]string
				if err := json.Unmarshal(productObj.Identifiers, &idMap); err == nil {
					for _, candidate := range idMap {
						candidate = sanitizeText(candidate, 2048)
						if candidate != "" {
							products = append(products, candidate)
						}
					}
				} else {
					var idList []string
					if err := json.Unmarshal(productObj.Identifiers, &idList); err == nil {
						for _, candidate := range idList {
							candidate = sanitizeText(candidate, 2048)
							if candidate != "" {
								products = append(products, candidate)
							}
						}
					}
				}
			}
		}
		out.Statements = append(out.Statements, VEXStatement{
			VulnIDs:       ids,
			Products:      products,
			Status:        strings.ToLower(strings.TrimSpace(stmt.Status)),
			Justification: sanitizeText(stmt.Justification, 256),
		})
	}
	return out, nil
}

func validateVEXJSONBounds(raw []byte) error {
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
				if depth > maxVEXDepth {
					return fmt.Errorf("oci: VEX document nesting exceeds %d", maxVEXDepth)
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

func (d *VEXDocument) match(vulnIDs []string, imageDigest string, pkg ImagePackage) (VEXSuppression, bool) {
	if d == nil || len(d.Statements) == 0 {
		return VEXSuppression{}, false
	}
	findingIDs := map[string]struct{}{}
	for _, id := range vulnIDs {
		id = strings.ToLower(strings.TrimSpace(id))
		if id != "" {
			findingIDs[id] = struct{}{}
		}
	}
	if len(findingIDs) == 0 {
		return VEXSuppression{}, false
	}
	for _, stmt := range d.Statements {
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
			if productMatchesDigest(product, imageDigest) || productMatchesPURL(product, pkg) {
				productMatch = true
				break
			}
		}
		if !productMatch {
			continue
		}
		return VEXSuppression{
			VulnID:        vulnIDs[0],
			Package:       pkg.Name,
			Version:       pkg.Version,
			Status:        stmt.Status,
			Justification: stmt.Justification,
		}, true
	}
	return VEXSuppression{}, false
}

func productMatchesDigest(product, digest string) bool {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !ociDigestPattern.MatchString(digest) {
		return false
	}
	product = strings.TrimSpace(product)
	if strings.EqualFold(product, digest) {
		return true
	}
	if idx := strings.IndexAny(product, "?#"); idx >= 0 {
		product = product[:idx]
	}
	idx := strings.LastIndex(product, "@")
	if idx < 0 || idx+1 >= len(product) {
		return false
	}
	tail := strings.ToLower(strings.TrimSpace(product[idx+1:]))
	if !ociDigestPattern.MatchString(tail) {
		return false
	}
	return tail == digest
}

func productMatchesPURL(product string, pkg ImagePackage) bool {
	product = strings.TrimSpace(product)
	if len(product) < 5 || !strings.EqualFold(product[:4], "pkg:") {
		return false
	}
	rest := product[4:]
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		rest = rest[:idx]
	}
	typeEnd := strings.Index(rest, "/")
	if typeEnd <= 0 {
		return false
	}
	purlType := strings.ToLower(rest[:typeEnd])
	rest = rest[typeEnd+1:]
	at := strings.LastIndex(rest, "@")
	if at <= 0 || at+1 >= len(rest) {
		return false
	}
	versionRaw := rest[at+1:]
	pathRaw := rest[:at]
	segments := strings.Split(pathRaw, "/")
	if len(segments) == 0 {
		return false
	}
	decoded := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			return false
		}
		dec, err := url.PathUnescape(seg)
		if err != nil {
			return false
		}
		decoded = append(decoded, dec)
	}
	name := decoded[len(decoded)-1]
	namespace := strings.Join(decoded[:len(decoded)-1], "/")
	fullName := strings.Join(decoded, "/")
	version, err := url.PathUnescape(versionRaw)
	if err != nil || version != pkg.Version {
		return false
	}
	pkgEco := canonicalPackageEcosystem(pkg.Ecosystem)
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
	case "rpm":
		purlEco = "rpm"
	case "golang":
		purlEco = "golang"
	case "npm":
		purlEco = "npm"
	case "pypi":
		purlEco = "pypi"
	default:
		purlEco = purlType
	}
	if purlType == "rpm" {
		distro := rpmPURLDistro(namespace)
		if distro == "" || distro != canonicalRPMDistro(pkg.Ecosystem) {
			return false
		}
		return name == pkg.Name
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

func rpmPURLDistro(namespace string) string {
	namespace = strings.Trim(strings.TrimSpace(namespace), "/")
	if namespace == "" || strings.Contains(namespace, "/") {
		return ""
	}
	return canonicalRPMDistro(namespace)
}

func canonicalRPMDistro(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	head, _, _ := strings.Cut(raw, ":")
	head = strings.TrimSpace(head)
	switch head {
	case "red hat", "redhat", "rhel", "ubi":
		return "redhat"
	case "fedora":
		return "fedora"
	case "centos":
		return "centos"
	case "rocky", "rocky linux", "rockylinux":
		return "rocky"
	case "almalinux", "alma linux", "alma":
		return "almalinux"
	case "suse", "opensuse", "opensuse leap", "opensuse tumbleweed", "opensuse-leap", "opensuse-tumbleweed", "sles", "sles_sap":
		return "suse"
	case "amzn", "amazon", "amazon linux", "amazonlinux":
		return "amazon"
	case "ol", "oracle", "oracle linux", "oraclelinux":
		return "oracle"
	}
	return ""
}

func canonicalPackageEcosystem(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	head, _, _ := strings.Cut(raw, ":")
	head = strings.TrimSpace(head)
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
	case "red hat", "redhat", "rhel", "ubi", "centos", "rocky", "rocky linux", "rockylinux",
		"almalinux", "alma linux", "alma", "fedora", "suse", "opensuse", "opensuse leap",
		"opensuse tumbleweed", "opensuse-leap", "opensuse-tumbleweed", "sles", "sles_sap",
		"amzn", "amazon", "amazon linux", "amazonlinux", "ol", "oracle", "oracle linux",
		"oraclelinux", "rpm", "dnf", "yum":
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
