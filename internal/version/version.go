package version

import "crypto/fips140"

var (
	Version   = "0.19.0"
	Commit    = "dev"
	BuildDate = "unknown"
	FIPSBuild = "false"
)

func IsFIPS() bool {
	return FIPSBuild == "true" || fips140.Enabled()
}

func FIPSEnabled() bool {
	return fips140.Enabled()
}

func FIPSEnforced() bool {
	return fips140.Enforced()
}

func FIPSModuleVersion() string {
	return fips140.Version()
}
