package webhooks

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	HeaderSignature  = "X-Vulnfrog-Signature"
	HeaderTimestamp  = "X-Vulnfrog-Timestamp"
	HeaderEvent      = "X-Vulnfrog-Event"
	HeaderDeliveryID = "X-Vulnfrog-Delivery-ID"
	HeaderMCPToken   = "X-Vulnfrog-MCP-Token"

	DefaultMaxSignatureSkew = 5 * time.Minute
)

var (
	ErrInvalidSignature = errors.New("webhook: invalid signature")
	ErrSignatureExpired = errors.New("webhook: signature timestamp outside allowed skew")
	ErrInvalidTimestamp = errors.New("webhook: invalid signature timestamp")
)

func GenerateSigningSecret() (string, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(key[:]), nil
}

func SignPayload(signingSecret string, ts time.Time, body []byte) (string, string, error) {
	if err := secret.ValidateHMACSecret("webhook signing_secret", signingSecret); err != nil {
		return "", "", err
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	timestampHeader := strconv.FormatInt(ts.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(signingSecret))
	_, _ = mac.Write([]byte(timestampHeader))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil)), timestampHeader, nil
}

func VerifySignature(signingSecret, timestampHeader string, body []byte, signatureHeader string, now time.Time, maxSkew time.Duration) error {
	if err := secret.ValidateHMACSecret("webhook signing_secret", signingSecret); err != nil {
		return err
	}
	ts, ok := parseStrictUnixTimestamp(timestampHeader)
	if !ok {
		return ErrInvalidTimestamp
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSignatureSkew
	}
	diff := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return ErrSignatureExpired
	}

	hexSig, ok := strings.CutPrefix(signatureHeader, "sha256=")
	if !ok || len(hexSig) != sha256.Size*2 {
		return ErrInvalidSignature
	}
	presented, err := hex.DecodeString(hexSig)
	if err != nil || len(presented) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, []byte(signingSecret))
	_, _ = mac.Write([]byte(timestampHeader))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	if !hmac.Equal(presented, mac.Sum(nil)) {
		return ErrInvalidSignature
	}
	return nil
}

func parseStrictUnixTimestamp(raw string) (int64, bool) {
	if raw == "" {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}
