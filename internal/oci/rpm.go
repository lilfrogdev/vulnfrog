package oci

import "github.com/lilfrogdev/vulnfrog/internal/pkgdb"

func parseRPMDatabase(path string, data []byte) ([]ImagePackage, bool, []string) {
	return parseRPMDatabaseBudget(path, data, pkgdb.MaxRPMPackages)
}

func parseRPMDatabaseBudget(path string, data []byte, remaining int) ([]ImagePackage, bool, []string) {
	var packages []ImagePackage
	partial, warnings := pkgdb.WalkRPMDatabaseLimit(path, data, remaining, func(p pkgdb.RPMPackage) bool {
		packages = append(packages, ImagePackage{
			Name: p.Name, Version: p.Version, Arch: p.Arch,
			Ecosystem: "RPM", Manager: "rpm", Location: path,
		})
		return true
	})
	return packages, partial, warnings
}

func rpmEcosystemForDistro(distro string) string {
	if name := rpmOSVEcosystemName(distro); name != "" {
		return name
	}
	return "RPM"
}
