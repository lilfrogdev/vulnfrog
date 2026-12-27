package releaseverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"path"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func ReadAllBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, errors.New("read limit must be non-negative")
	}
	var reader io.Reader = r
	if limit < math.MaxInt64 {
		reader = io.LimitReader(r, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

type ecdsaSignature struct {
	R, S *big.Int
}

func DecodeECDSASignatureDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("ECDSA signature is empty")
	}
	if len(raw) > MaxReleaseSigBytes {
		return nil, fmt.Errorf("ECDSA signature exceeds %d bytes", MaxReleaseSigBytes)
	}
	der := raw
	if raw[0] != 0x30 {
		cleaned := make([]byte, 0, len(raw))
		for _, b := range raw {
			switch b {
			case '\r', '\n', ' ', '\t':
			default:
				cleaned = append(cleaned, b)
			}
		}
		if len(cleaned) == 0 {
			return nil, errors.New("ECDSA signature base64 is empty")
		}
		if len(cleaned) > MaxReleaseSigBytes {
			return nil, fmt.Errorf("ECDSA signature exceeds %d bytes", MaxReleaseSigBytes)
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(string(cleaned))
		if err != nil {
			return nil, fmt.Errorf("decode ECDSA signature base64: %w", err)
		}
		der = decoded
	}
	if len(der) == 0 {
		return nil, errors.New("ECDSA signature is empty")
	}
	var sig ecdsaSignature
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, fmt.Errorf("parse ECDSA signature DER: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("ECDSA signature has trailing bytes")
	}
	if sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
		return nil, errors.New("ECDSA signature R and S must be positive")
	}
	canonical, err := asn1.Marshal(ecdsaSignature{R: sig.R, S: sig.S})
	if err != nil {
		return nil, fmt.Errorf("marshal ECDSA signature DER: %w", err)
	}
	if !bytes.Equal(der, canonical) {
		return nil, errors.New("ECDSA signature DER is not canonical")
	}
	return canonical, nil
}

func VerifyECDSASignature(pub *ecdsa.PublicKey, message, sigRaw []byte) error {
	if err := keymaterial.ValidatePublicKey(pub, "release"); err != nil {
		return err
	}
	der, err := DecodeECDSASignatureDER(sigRaw)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(pub, digest[:], der) {
		return errors.New("release signature verification failed")
	}
	return nil
}

func ParseSHA256SumsStrict(data []byte, assetName string) (string, error) {
	if assetName == "" || path.Base(assetName) != assetName || assetName == "." || assetName == ".." || strings.ContainsAny(assetName, "/\\") || strings.IndexFunc(assetName, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("invalid asset name %q", assetName)
	}
	var digest string
	count := 0
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(line) < 67 {
			return "", fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		hexPart := line[:64]
		if _, err := hex.DecodeString(hexPart); err != nil {
			return "", fmt.Errorf("malformed SHA256SUMS digest %q", hexPart)
		}
		if line[64] != ' ' || (line[65] != ' ' && line[65] != '*') {
			return "", fmt.Errorf("malformed SHA256SUMS separator in %q", line)
		}
		name := line[66:]
		if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return "", fmt.Errorf("invalid SHA256SUMS filename %q", name)
		}
		if name == assetName {
			digest = strings.ToLower(hexPart)
			count++
		}
	}
	if count == 0 {
		return "", fmt.Errorf("SHA256SUMS has no entry for %s", assetName)
	}
	if count != 1 {
		return "", fmt.Errorf("SHA256SUMS has %d entries for %s", count, assetName)
	}
	return digest, nil
}

func ExtractSignedReleaseHeader(sums []byte) (version.Semver, bool, error) {
	var found version.Semver
	seen := false
	for _, rawLine := range strings.Split(string(sums), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if !strings.HasPrefix(line, "#") {
			continue
		}
		comment := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if !strings.HasPrefix(comment, "vulnfrog-release:") {
			continue
		}
		if seen {
			return version.Semver{}, false, errors.New("multiple vulnfrog-release headers in SHA256SUMS")
		}
		value := strings.TrimSpace(strings.TrimPrefix(comment, "vulnfrog-release:"))
		parsed, err := version.ParseSemver(value)
		if err != nil {
			return version.Semver{}, false, fmt.Errorf("invalid vulnfrog-release header %q: %w", value, err)
		}
		found, seen = parsed, true
	}
	return found, seen, nil
}

func CosignCertificateIdentity(targetVersion version.Semver, hasTarget bool) (string, string) {
	if hasTarget {
		return "--certificate-identity", CosignWorkflowPrefix + targetVersion.ExactTag()
	}
	return "--certificate-identity-regexp", CosignIdentityRegexp
}
