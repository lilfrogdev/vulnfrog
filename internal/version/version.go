package version

import "crypto/fips140"

var (
	Version   = "0.11.0"
	Commit    = "dev"
	BuildDate = "unknown"
	FIPSBuild = "false"
)

func IsFIPS() bool {
	return FIPSBuild == "true" || fips140.Enabled()
}
