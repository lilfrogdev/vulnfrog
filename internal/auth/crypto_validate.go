package auth

import "github.com/lilfrogdev/vulnfrog/internal/secret"

// MinHMACSecretBytes is Vulnfrog's minimum HMAC key length (16 bytes; Go strict FIPS requires at least 14).
const MinHMACSecretBytes = secret.MinHMACSecretBytes

func ValidateHMACSecret(name, value string) error {
	return secret.ValidateHMACSecret(name, value)
}

func ValidateOptionalHMACSecret(name, value string) error {
	return secret.ValidateOptionalHMACSecret(name, value)
}
