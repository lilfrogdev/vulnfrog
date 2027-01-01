//go:build !linux

package ebpf

import "os"

type resolvConfVersion struct{}

func fileOwnerUID(os.FileInfo) (uint32, bool) { return 0, false }

func verifiedResolvConfVersion(string, uint32) (resolvConfVersion, bool) {
	return resolvConfVersion{}, false
}

func ReadVerifiedResolvConfNameservers(string) []string { return nil }

func readResolvConfVersion(string, uint32, resolvConfVersion) ([]string, bool) { return nil, false }
