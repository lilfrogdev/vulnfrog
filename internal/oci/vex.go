package oci

import (
	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

const (
	maxVEXBytes      = vex.MaxVEXBytes
	maxVEXDepth      = vex.MaxVEXDepth
	maxVEXStatements = vex.MaxVEXStatements
)

func ParseVEX(raw []byte) (*VEXDocument, error) {
	doc, err := vex.ParseVEX(raw)
	if err != nil {
		return nil, err
	}
	out := &VEXDocument{Statements: make([]VEXStatement, 0, len(doc.Statements))}
	for _, stmt := range doc.Statements {
		out.Statements = append(out.Statements, VEXStatement{
			VulnIDs:       append([]string(nil), stmt.VulnIDs...),
			Products:      append([]string(nil), stmt.Products...),
			Status:        stmt.Status,
			Justification: stmt.Justification,
		})
	}
	return out, nil
}

func validateVEXJSONBounds(raw []byte) error {
	return vex.ValidateVEXJSONBounds(raw)
}

func (d *VEXDocument) match(vulnIDs []string, imageDigest string, pkg ImagePackage, qualifiedEco ...string) (VEXSuppression, bool) {
	if d == nil || len(d.Statements) == 0 {
		return VEXSuppression{}, false
	}
	suppression, ok := vex.MatchStatements(len(d.Statements), func(i int) vex.MatchStatement {
		stmt := d.Statements[i]
		return vex.MatchStatement{
			VulnIDs:       stmt.VulnIDs,
			Products:      stmt.Products,
			Status:        stmt.Status,
			Justification: stmt.Justification,
		}
	}, vulnIDs, imageDigest, vex.ImagePackage{
		Name:      pkg.Name,
		Version:   pkg.Version,
		Arch:      pkg.Arch,
		Ecosystem: pkg.Ecosystem,
	}, qualifiedEco...)
	if !ok {
		return VEXSuppression{}, false
	}
	return VEXSuppression{
		VulnID:        suppression.VulnID,
		Package:       suppression.Package,
		Version:       suppression.Version,
		Status:        suppression.Status,
		Justification: suppression.Justification,
	}, true
}

func productMatchesDigest(product, digest string) bool {
	return vex.ProductMatchesDigest(product, digest)
}

func productMatchesPURL(product string, pkg ImagePackage, qualifiedEco ...string) bool {
	return vex.ProductMatchesPURL(product, vex.ImagePackage{
		Name:      pkg.Name,
		Version:   pkg.Version,
		Arch:      pkg.Arch,
		Ecosystem: pkg.Ecosystem,
	}, qualifiedEco...)
}

func vexArchMatches(purlArch, pkgArch string) bool {
	return vex.VexArchMatches(purlArch, pkgArch)
}

func releaseVersionMatches(a, b string) bool {
	return vex.ReleaseVersionMatches(a, b)
}

func vexReleaseMatches(release, effectiveEco, fullDistroVer string) bool {
	return vex.VEXReleaseMatches(release, effectiveEco, fullDistroVer)
}

func rpmPURLDistro(namespace string) string {
	return vex.RPMDistroFromNamespace(namespace)
}

func canonicalRPMDistro(raw string) string {
	return vex.CanonicalRPMDistro(raw)
}

func canonicalPackageEcosystem(raw string) string {
	return vex.CanonicalPackageEcosystem(raw)
}
