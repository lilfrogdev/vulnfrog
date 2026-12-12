package auth

import "github.com/lilfrogdev/vulnfrog/internal/secret"

// MinHMACSecretBytes is the minimum HMAC key length accepted by Go FIPS 140-3.
const MinHMACSecretBytes = secret.MinHMACSecretBytes

func ValidateHMACSecret(name, value string) error {
	return secret.ValidateHMACSecret(name, value)
}

func ValidateOptionalHMACSecret(name, value string) error {
	return secret.ValidateOptionalHMACSecret(name, value)
}
