package releaseverify

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
)

func LoadReleasePublicKey(spec string, opts FileTrustOptions) (*ecdsa.PublicKey, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("release public key is empty")
	}
	var pemBytes []byte
	if strings.Contains(spec, "-----BEGIN ") {
		pemBytes = []byte(spec)
	} else {
		raw, err := ReadRegularFileNoFollow(spec, MaxReleasePubKeyBytes, opts)
		if err != nil {
			return nil, fmt.Errorf("read release public key: %w", err)
		}
		pemBytes = raw
	}
	return keymaterial.ParsePublicKeyPEM(pemBytes, "release", MaxReleasePubKeyBytes)
}
