package version

import "crypto/fips140"

var (
	Version   = "0.11.1"
	Commit    = "dev"
	BuildDate = "unknown"
	FIPSBuild = "false"
)

func IsFIPS() bool {
	return FIPSBuild == "true" || fips140.Enabled()
}
