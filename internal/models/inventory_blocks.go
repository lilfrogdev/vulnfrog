package models

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const (
	CapabilityHeader                   = "X-Vulnfrog-Capabilities"
	CapabilityInventoryRefsV1          = "inventory-refs-v1"
	InventoryBlockKindPackages         = "packages"
	InventoryBlockKindContainerPackage = "container_packages"
	ErrorCodeInventoryRefMissing       = "inventory_ref_missing"
)

type SnapshotInventoryRefs struct {
	PackagesSHA256          string `json:"packages_sha256,omitempty"`
	ContainerPackagesSHA256 string `json:"container_packages_sha256,omitempty"`
}

func (r *SnapshotInventoryRefs) IsEmpty() bool {
	return r == nil || (r.PackagesSHA256 == "" && r.ContainerPackagesSHA256 == "")
}

func HasCapability(header, capability string) bool {
	want := strings.ToLower(strings.TrimSpace(capability))
	if want == "" || strings.TrimSpace(header) == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		if strings.ToLower(strings.TrimSpace(part)) == want {
			return true
		}
	}
	return false
}

func IsValidInventoryDigest(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func InventoryBlockDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func CanonicalPackagesJSON(packages []PackageInfo) ([]byte, string, error) {
	if len(packages) == 0 {
		return nil, "", nil
	}
	raw, err := json.Marshal(packages)
	if err != nil {
		return nil, "", err
	}
	return raw, InventoryBlockDigest(raw), nil
}

func CanonicalContainerPackagesJSON(packages []ContainerPackageInfo) ([]byte, string, error) {
	if len(packages) == 0 {
		return nil, "", nil
	}
	raw, err := json.Marshal(packages)
	if err != nil {
		return nil, "", err
	}
	return raw, InventoryBlockDigest(raw), nil
}
