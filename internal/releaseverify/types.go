package releaseverify

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

const (
	MaxChecksumsBytes     = 256 << 10
	MaxReleaseSigBytes    = 4 << 10
	MaxReleasePubKeyBytes = 16 << 10
	MaxVersionMetaBytes   = 16 << 10
	CosignOIDCIssuer      = "https://token.actions.githubusercontent.com"
	CosignWorkflowPrefix  = "https://github.com/lilfrogdev/vulnfrog/.github/workflows/release.yml@refs/tags/"
	CosignIdentityRegexp  = `^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$`
)

type AgentVersionResponse struct {
	Version       string `json:"version"`
	VersionSource string `json:"version_source,omitempty"`
	Generation    string `json:"generation,omitempty"`
	SignedECDSA   bool   `json:"signed_ecdsa"`
	SignedCosign  bool   `json:"signed_cosign"`
	PublishedAt   string `json:"published_at"`
}

type MirrorManifest struct {
	Version          string `json:"version"`
	PublishedAt      string `json:"published_at"`
	Generation       string `json:"generation,omitempty"`
	SHA256SUMSSHA256 string `json:"sha256sums_sha256,omitempty"`
}

type FileTrustOptions struct {
	RequireTrustedPath bool
	EnforceOwnership   bool
}

func ValidateGenerationID(gen string) error {
	if len(gen) == 0 || len(gen) > 64 {
		return fmt.Errorf("invalid generation id %q", gen)
	}
	for i := 0; i < len(gen); i++ {
		c := gen[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if i == 0 {
			ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		}
		if !ok {
			return fmt.Errorf("invalid generation id %q", gen)
		}
	}
	return nil
}

func IsUnsafeTrustPath(cleanPOSIX string) bool {
	for _, prefix := range []string{
		"/var/lib/vulnfrog-agent",
		"/var/lib/vulnfrog",
		"/tmp",
		"/var/tmp",
		"/dev/shm",
		"/home",
		"/root",
	} {
		if cleanPOSIX == prefix || strings.HasPrefix(cleanPOSIX, prefix+"/") {
			return true
		}
	}
	return false
}

func validateNoFollowPath(raw string, opts FileTrustOptions) (string, error) {
	if raw == "" {
		return "", errors.New("file path is empty")
	}
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("file path %q contains control characters", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("file path %q must not contain '..' segments", raw)
		}
	}
	if opts.RequireTrustedPath && !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("file path %q must be absolute", raw)
	}
	clean := path.Clean(raw)
	if clean == "/" || clean == "." {
		return "", fmt.Errorf("file path %q must refer to a file", raw)
	}
	if opts.RequireTrustedPath && IsUnsafeTrustPath(clean) {
		return "", fmt.Errorf("file path %q is in an untrusted location", clean)
	}
	return clean, nil
}
