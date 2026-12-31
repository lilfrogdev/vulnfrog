package auth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const stage1TestSecret = "vulnfrog-hkdf-stage1-test-vector-secret"

const (
	stage1FrozenSessionKeyHex = "757fab47e750a43b275178c3fddc5fb8312621dbd9772f92af30c1a4731d795c"
	stage1FrozenCSRFKeyHex    = "92312362847a42dd20de7ef9def5a317291298e1fac60d79a8d019e0b0bfd104"
	stage1FrozenOIDCKeyHex    = "35982d1d09a4f7b2d9ace45d972f359687579958511f1d66f162803424636a0a"
	stage1FrozenCursorKeyHex  = "12b427f1d609f040c0ae74e78514a3f34ca7d7402a29037a8b447bf8338c1574"
)

func stage1FrozenKey(t *testing.T, hexKey string) []byte {
	t.Helper()
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != 32 {
		t.Fatalf("decode frozen key %q: len=%d err=%v", hexKey, len(key), err)
	}
	return key
}

func stage1AuthPair(t *testing.T) (*LocalAdminAuth, *LocalAdminAuth) {
	t.Helper()
	st := newTestStore(t)
	v1 := NewLocalAdminAuth(st, stage1TestSecret, false)
	return v1, v1.WithTokenFormatV2ForTest()
}

func stage1HMAC(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func stage1B64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func stage1Nonce(label string) string {
	return stage1B64([]byte(label))
}

func stage1LegacyAEAD(t *testing.T, secret string) cipher.AEAD {
	t.Helper()
	sum := sha256.Sum256([]byte("vf-seal-v1|" + secret))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatalf("cipher.NewGCMWithRandomNonce: %v", err)
	}
	return aead
}

func stage1SetSegment(token string, idx int, segment string) string {
	parts := strings.Split(token, ".")
	parts[idx] = segment
	return strings.Join(parts, ".")
}

func stage1InsertNewline(s string) string {
	mid := len(s) / 2
	if mid == 0 {
		mid = 1
	}
	return s[:mid] + "\n" + s[mid:]
}

func stage1NonCanonicalTrailingBits(t *testing.T, canonical string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(canonical)
	if err != nil {
		t.Fatalf("decode canonical %q: %v", canonical, err)
	}
	if len(raw)%3 == 0 {
		t.Fatalf("canonical encoding %q has no trailing unused bits", canonical)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := canonical[len(canonical)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 || idx+1 >= len(alphabet) {
		t.Fatalf("unexpected last base64url character %q", last)
	}
	mutated := canonical[:len(canonical)-1] + string(alphabet[idx+1])
	decoded, err := base64.RawURLEncoding.DecodeString(mutated)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("mutated encoding %q did not preserve non-strict decode: %v", mutated, err)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(mutated); err == nil {
		t.Fatalf("mutated encoding %q was accepted by strict decoder", mutated)
	}
	if _, ok := decodeCanonicalBase64URL(mutated); ok {
		t.Fatalf("mutated encoding %q was accepted as canonical", mutated)
	}
	return mutated
}

func stage1SealOIDC(t *testing.T, a *LocalAdminAuth, plaintext []byte) string {
	t.Helper()
	sealed, err := a.SealOIDCTx(plaintext)
	if err != nil {
		t.Fatalf("SealOIDCTx: %v", err)
	}
	return sealed
}

func stage1SealCursor(t *testing.T, a *LocalAdminAuth, plaintext []byte) string {
	t.Helper()
	sealed, err := a.SealEventCursor(plaintext)
	if err != nil {
		t.Fatalf("SealEventCursor: %v", err)
	}
	return sealed
}

func stage1NewSession(t *testing.T, a *LocalAdminAuth, user models.User) string {
	t.Helper()
	token, err := a.CreateSessionToken(user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	return token
}

func stage1RequireOIDCRejected(t *testing.T, a *LocalAdminAuth, sealed string) {
	t.Helper()
	if got, err := a.OpenOIDCTx(sealed); got != nil || !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("OpenOIDCTx(%q) = (%q, %v), want (nil, ErrInvalidToken)", sealed, got, err)
	}
}

func stage1RequireCursorRejected(t *testing.T, a *LocalAdminAuth, sealed string) {
	t.Helper()
	if got, err := a.OpenEventCursor(sealed); got != nil || !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("OpenEventCursor(%q) = (%q, %v), want (nil, ErrInvalidToken)", sealed, got, err)
	}
}

func stage1RequireSessionRejected(t *testing.T, a *LocalAdminAuth, token string) {
	t.Helper()
	if p, err := a.parseSessionToken(token); p != nil || !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("parseSessionToken(%q) = (%+v, %v), want (nil, ErrInvalidToken)", token, p, err)
	}
	if p, err := a.VerifySessionToken(context.Background(), token); p != nil || !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifySessionToken(%q) = (%+v, %v), want (nil, ErrInvalidToken)", token, p, err)
	}
}

func stage1RequireCSRFRejected(t *testing.T, a *LocalAdminAuth, token, signedValue string) {
	t.Helper()
	if a.VerifyCSRFToken(token, func(string) string { return signedValue }) {
		t.Fatalf("VerifyCSRFToken(%q) accepted token", token)
	}
}

func TestHKDFStage1FrozenVectors(t *testing.T) {
	t.Parallel()
	secret := []byte(stage1TestSecret)
	legacy := sha256.Sum256([]byte("vf-seal-v1|" + stage1TestSecret))
	vectors := []struct {
		name    string
		info    string
		tag     string
		wantHex string
	}{
		{"session-hmac", hkdfInfoSessionHMAC, "vulnfrog/v2/session-hmac-sha256", stage1FrozenSessionKeyHex},
		{"csrf-hmac", hkdfInfoCSRFHMAC, "vulnfrog/v2/oauth-csrf-hmac-sha256", stage1FrozenCSRFKeyHex},
		{"oidc-aead", hkdfInfoOIDCAEAD, "vulnfrog/v2/oidc-tx-aes256-gcm", stage1FrozenOIDCKeyHex},
		{"cursor-aead", hkdfInfoCursorAEAD, "vulnfrog/v2/mcp-event-cursor-aes256-gcm", stage1FrozenCursorKeyHex},
	}
	seen := make(map[string]string, len(vectors))
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			if tc.info != tc.tag {
				t.Fatalf("info = %q, want %q", tc.info, tc.tag)
			}
			key, err := deriveKey(secret, tc.info)
			if err != nil {
				t.Fatalf("deriveKey: %v", err)
			}
			if len(key) != 32 {
				t.Fatalf("key length = %d, want 32", len(key))
			}
			if got := hex.EncodeToString(key); got != tc.wantHex {
				t.Fatalf("derived key = %s, want %s", got, tc.wantHex)
			}
			if bytes.Equal(key, secret) {
				t.Fatal("derived key equals raw secret")
			}
			if bytes.Equal(key, legacy[:]) {
				t.Fatal("derived key equals legacy seal key")
			}
			if prev, dup := seen[string(key)]; dup {
				t.Errorf("derived key duplicates %s", prev)
			}
			seen[string(key)] = tc.name
		})
	}
	if len(seen) != len(vectors) {
		t.Fatalf("derived %d unique keys, want %d", len(seen), len(vectors))
	}
	if got := hex.EncodeToString(legacy[:]); got != "fbb20c603d7bd25f89c6cbc561e793edbedb4db08856536c2aaffc5e983f0a73" {
		t.Fatalf("legacy key = %s, want frozen vector", got)
	}

	a := NewLocalAdminAuth(nil, stage1TestSecret, false)
	if got := hex.EncodeToString(a.keys.sessionHMAC[:]); got != vectors[0].wantHex {
		t.Fatalf("stored session HMAC key = %s, want %s", got, vectors[0].wantHex)
	}
	if got := hex.EncodeToString(a.keys.csrfHMAC[:]); got != vectors[1].wantHex {
		t.Fatalf("stored CSRF HMAC key = %s, want %s", got, vectors[1].wantHex)
	}
	if a.keys.oidcAEAD == nil || a.keys.cursorAEAD == nil || a.legacyAEAD == nil {
		t.Fatal("expected all AEAD instances to be initialized")
	}
}

func TestHKDFStage1EmptySecretPreserved(t *testing.T) {
	t.Parallel()
	a := NewLocalAdminAuth(nil, "", false)
	b := NewLocalAdminAuth(nil, "", false)
	if len(a.secret) != 32 || len(b.secret) != 32 {
		t.Fatalf("generated secret lengths = %d, %d, want 32", len(a.secret), len(b.secret))
	}
	if bytes.Equal(a.secret, b.secret) {
		t.Fatal("two empty-secret instances generated the same secret")
	}
	if a.keys.oidcAEAD == nil || a.keys.cursorAEAD == nil || a.legacyAEAD == nil {
		t.Fatal("empty-secret instance did not initialize ciphers")
	}
}

func TestHKDFStage1DefaultWriterIsV1(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	a := NewLocalAdminAuth(st, stage1TestSecret, false)
	if a.formatVersion != tokenFormatV1 || defaultTokenFormatVersion != tokenFormatV1 {
		t.Fatalf("formatVersion = %d, default = %d, want v1", a.formatVersion, defaultTokenFormatVersion)
	}
	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "default-v1@example.com", "supersecret")
	secret := []byte(stage1TestSecret)

	token, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("session token has %d segments, want 2", len(parts))
	}
	payload, ok := decodeCanonicalBase64URL(parts[0])
	if !ok {
		t.Fatalf("session payload %q is not canonical base64url", parts[0])
	}
	wantSessionSig := stage1B64(stage1HMAC(secret, string(payload)))
	if parts[1] != wantSessionSig {
		t.Fatalf("session MAC = %q, want legacy HMAC %q", parts[1], wantSessionSig)
	}
	if token != parts[0]+"."+wantSessionSig {
		t.Fatalf("session token = %q, want legacy wire format", token)
	}
	if _, err := a.VerifySessionToken(context.Background(), token); err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}

	signedValue := "csrf-signed-value"
	nonce := stage1Nonce("csrf-nonce")
	csrf := a.SignCSRFToken(nonce, signedValue)
	csrfParts := strings.Split(csrf, ".")
	if len(csrfParts) != 2 || csrfParts[0] != nonce {
		t.Fatalf("CSRF token = %q, want 2-segment legacy token with nonce %q", csrf, nonce)
	}
	wantCSRFSig := stage1B64(stage1HMAC(secret, signedValue))
	if csrf != nonce+"."+wantCSRFSig {
		t.Fatalf("CSRF token = %q, want legacy HMAC %q", csrf, wantCSRFSig)
	}
	if !a.VerifyCSRFToken(csrf, func(got string) string {
		if got != nonce {
			t.Errorf("CSRF nonce = %q, want %q", got, nonce)
		}
		return signedValue
	}) {
		t.Fatal("default v1 CSRF token did not verify")
	}

	legacy := stage1LegacyAEAD(t, stage1TestSecret)
	oidcPlaintext := []byte("oidc-state-nonce-pkce-verifier")
	oidcSealed := stage1SealOIDC(t, a, oidcPlaintext)
	if strings.Contains(oidcSealed, ".") {
		t.Fatalf("v1 OIDC sealed value %q contains a version tag", oidcSealed)
	}
	oidcRaw, ok := decodeCanonicalBase64URL(oidcSealed)
	if !ok || len(oidcRaw) < legacy.Overhead() {
		t.Fatalf("v1 OIDC sealed value %q is not canonical AEAD ciphertext", oidcSealed)
	}
	opened, err := legacy.Open(nil, nil, oidcRaw, nil)
	if err != nil || !bytes.Equal(opened, oidcPlaintext) {
		t.Fatalf("independent legacy AEAD open = (%q, %v), want %q", opened, err, oidcPlaintext)
	}
	independentlySealedOIDC := stage1B64(legacy.Seal(nil, nil, oidcPlaintext, nil))
	if opened, err := a.OpenOIDCTx(independentlySealedOIDC); err != nil || !bytes.Equal(opened, oidcPlaintext) {
		t.Fatalf("OpenOIDCTx(independent seal) = (%q, %v), want %q", opened, err, oidcPlaintext)
	}

	cursorPlaintext := []byte("mcp-event-cursor-payload")
	cursorSealed := stage1SealCursor(t, a, cursorPlaintext)
	if strings.Contains(cursorSealed, ".") {
		t.Fatalf("v1 cursor sealed value %q contains a version tag", cursorSealed)
	}
	cursorRaw, ok := decodeCanonicalBase64URL(cursorSealed)
	if !ok || len(cursorRaw) < legacy.Overhead() {
		t.Fatalf("v1 cursor sealed value %q is not canonical AEAD ciphertext", cursorSealed)
	}
	opened, err = legacy.Open(nil, nil, cursorRaw, nil)
	if err != nil || !bytes.Equal(opened, cursorPlaintext) {
		t.Fatalf("independent legacy AEAD open = (%q, %v), want %q", opened, err, cursorPlaintext)
	}
	independentlySealedCursor := stage1B64(legacy.Seal(nil, nil, cursorPlaintext, nil))
	if opened, err := a.OpenEventCursor(independentlySealedCursor); err != nil || !bytes.Equal(opened, cursorPlaintext) {
		t.Fatalf("OpenEventCursor(independent seal) = (%q, %v), want %q", opened, err, cursorPlaintext)
	}
}

func TestHKDFStage1RoundTripAndInterop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	v1, v2 := stage1AuthPair(t)
	if v2.formatVersion != tokenFormatV2 {
		t.Fatalf("v2 formatVersion = %d, want v2", v2.formatVersion)
	}
	user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "interop@example.com", "supersecret")
	readers := []struct {
		name string
		a    *LocalAdminAuth
	}{
		{"v1-reader", v1},
		{"v2-reader", v2},
	}
	writers := []struct {
		name string
		v2   bool
	}{
		{"v1-writer", false},
		{"v2-writer", true},
	}
	writerAuth := func(v2Format bool) *LocalAdminAuth {
		if v2Format {
			return v2
		}
		return v1
	}

	t.Run("session", func(t *testing.T) {
		for _, w := range writers {
			for _, r := range readers {
				t.Run(w.name+"-"+r.name, func(t *testing.T) {
					token := stage1NewSession(t, writerAuth(w.v2), *user)
					parts := strings.Split(token, ".")
					if w.v2 {
						if len(parts) != 3 || parts[0] != "s2" {
							t.Fatalf("v2 session token = %q, want s2.encoded.mac", token)
						}
					} else if len(parts) != 2 || strings.HasPrefix(token, "s2.") {
						t.Fatalf("v1 session token = %q, want encoded.mac", token)
					}
					principal, err := r.a.VerifySessionToken(ctx, token)
					if err != nil {
						t.Fatalf("VerifySessionToken: %v", err)
					}
					if principal.UserID != user.ID || principal.WorkspaceID != user.WorkspaceID {
						t.Fatalf("unexpected principal: %+v", principal)
					}
				})
			}
		}
	})

	nonce := stage1Nonce("interop-csrf-nonce")
	signedValue := "interop-csrf-binding"
	t.Run("csrf", func(t *testing.T) {
		for _, w := range writers {
			t.Run(w.name, func(t *testing.T) {
				token := writerAuth(w.v2).SignCSRFToken(nonce, signedValue)
				parts := strings.Split(token, ".")
				if w.v2 {
					if len(parts) != 3 || parts[0] != nonce || parts[1] != "c2" {
						t.Fatalf("v2 CSRF token = %q, want nonce.c2.mac", token)
					}
				} else if len(parts) != 2 || parts[0] != nonce {
					t.Fatalf("v1 CSRF token = %q, want nonce.mac", token)
				}
				for _, r := range readers {
					if !r.a.VerifyCSRFToken(token, func(got string) string {
						if got != nonce {
							t.Errorf("%s nonce = %q, want %q", r.name, got, nonce)
						}
						return signedValue
					}) {
						t.Fatalf("%s rejected %s token", r.name, w.name)
					}
					if r.a.VerifyCSRFToken(token, func(string) string { return "wrong-binding" }) {
						t.Fatalf("%s accepted %s token with wrong binding", r.name, w.name)
					}
				}
			})
		}
	})

	t.Run("oidc-tx", func(t *testing.T) {
		plaintext := []byte("interop-oidc-tx-state-nonce")
		for _, w := range writers {
			t.Run(w.name, func(t *testing.T) {
				sealed := stage1SealOIDC(t, writerAuth(w.v2), plaintext)
				if w.v2 {
					if !strings.HasPrefix(sealed, "o2.") || strings.Count(sealed, ".") != 1 {
						t.Fatalf("v2 OIDC sealed value = %q, want o2.<ciphertext>", sealed)
					}
				} else if strings.Contains(sealed, ".") {
					t.Fatalf("v1 OIDC sealed value = %q, want untagged ciphertext", sealed)
				}
				for _, r := range readers {
					opened, err := r.a.OpenOIDCTx(sealed)
					if err != nil || !bytes.Equal(opened, plaintext) {
						t.Fatalf("%s OpenOIDCTx = (%q, %v), want %q", r.name, opened, err, plaintext)
					}
				}
			})
		}
	})

	t.Run("event-cursor", func(t *testing.T) {
		plaintext := []byte("interop-mcp-event-cursor")
		for _, w := range writers {
			t.Run(w.name, func(t *testing.T) {
				sealed := stage1SealCursor(t, writerAuth(w.v2), plaintext)
				if w.v2 {
					if !strings.HasPrefix(sealed, "m2.") || strings.Count(sealed, ".") != 1 {
						t.Fatalf("v2 cursor sealed value = %q, want m2.<ciphertext>", sealed)
					}
				} else if strings.Contains(sealed, ".") {
					t.Fatalf("v1 cursor sealed value = %q, want untagged ciphertext", sealed)
				}
				for _, r := range readers {
					opened, err := r.a.OpenEventCursor(sealed)
					if err != nil || !bytes.Equal(opened, plaintext) {
						t.Fatalf("%s OpenEventCursor = (%q, %v), want %q", r.name, opened, err, plaintext)
					}
				}
			})
		}
	})
}

func TestHKDFStage1CrossPurposeAndCrossVersionRejections(t *testing.T) {
	t.Parallel()
	v1, v2 := stage1AuthPair(t)
	user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "reject@example.com", "supersecret")
	readers := []struct {
		name string
		a    *LocalAdminAuth
	}{
		{"v1", v1},
		{"v2", v2},
	}
	plaintext := []byte("stage1-cross-purpose-plaintext")
	v1OIDC := stage1SealOIDC(t, v1, plaintext)
	v2OIDC := stage1SealOIDC(t, v2, plaintext)
	v1Cursor := stage1SealCursor(t, v1, plaintext)
	v2Cursor := stage1SealCursor(t, v2, plaintext)
	v1Session := stage1NewSession(t, v1, *user)
	v2Session := stage1NewSession(t, v2, *user)
	nonce := stage1Nonce("cross-nonce")
	signedValue := "cross-signed-value"
	v1CSRF := v1.SignCSRFToken(nonce, signedValue)
	v2CSRF := v2.SignCSRFToken(nonce, signedValue)
	if !strings.HasPrefix(v2OIDC, "o2.") || !strings.HasPrefix(v2Cursor, "m2.") || !strings.HasPrefix(v2Session, "s2.") || !strings.Contains(v2CSRF, ".c2.") {
		t.Fatal("v2 fixture tokens missing expected tags")
	}
	if v1CSRF == "" || v2CSRF == "" {
		t.Fatal("canonical CSRF fixtures were not signed")
	}

	t.Run("cross-purpose", func(t *testing.T) {
		oidcAsCursor := "m2." + strings.TrimPrefix(v2OIDC, "o2.")
		cursorAsOIDC := "o2." + strings.TrimPrefix(v2Cursor, "m2.")
		csrfWithS2Nonce := "s2.c2." + stage1B64(stage1HMAC(v2.keys.csrfHMAC[:], "c2."+signedValue))
		for _, r := range readers {
			t.Run(r.name, func(t *testing.T) {
				stage1RequireCursorRejected(t, r.a, oidcAsCursor)
				stage1RequireOIDCRejected(t, r.a, cursorAsOIDC)
				stage1RequireCursorRejected(t, r.a, v2OIDC)
				stage1RequireOIDCRejected(t, r.a, v2Cursor)
				if r.a.VerifyCSRFToken(v2Session, func(string) string { return signedValue }) {
					t.Fatal("VerifyCSRFToken accepted v2 session token")
				}
				stage1RequireSessionRejected(t, r.a, v2CSRF)
				stage1RequireSessionRejected(t, r.a, csrfWithS2Nonce)
			})
		}
	})

	t.Run("version-prefix-tampering", func(t *testing.T) {
		v1SessionWithS2 := "s2." + v1Session
		v2SessionWithoutS2 := strings.TrimPrefix(v2Session, "s2.")
		v1OIDCWithO2 := "o2." + v1OIDC
		v2OIDCWithoutO2 := strings.TrimPrefix(v2OIDC, "o2.")
		v1CursorWithM2 := "m2." + v1Cursor
		v2CursorWithoutM2 := strings.TrimPrefix(v2Cursor, "m2.")
		v1CSRFWithC2 := strings.Replace(v1CSRF, ".", ".c2.", 1)
		v2CSRFWithoutC2 := strings.Replace(v2CSRF, ".c2.", ".", 1)
		oidcWithV1Cursor := "o2." + v1Cursor
		cursorWithV1OIDC := "m2." + v1OIDC
		for _, r := range readers {
			t.Run(r.name, func(t *testing.T) {
				stage1RequireSessionRejected(t, r.a, v1SessionWithS2)
				stage1RequireSessionRejected(t, r.a, v2SessionWithoutS2)
				stage1RequireOIDCRejected(t, r.a, v1OIDCWithO2)
				stage1RequireOIDCRejected(t, r.a, v2OIDCWithoutO2)
				stage1RequireOIDCRejected(t, r.a, oidcWithV1Cursor)
				stage1RequireCursorRejected(t, r.a, v1CursorWithM2)
				stage1RequireCursorRejected(t, r.a, v2CursorWithoutM2)
				stage1RequireCursorRejected(t, r.a, cursorWithV1OIDC)
				stage1RequireCSRFRejected(t, r.a, v1CSRFWithC2, signedValue)
				stage1RequireCSRFRejected(t, r.a, v2CSRFWithoutC2, signedValue)
			})
		}
	})

	t.Run("unknown-tags-and-segments", func(t *testing.T) {
		sessionCases := []string{
			"s3." + strings.TrimPrefix(v2Session, "s2."),
			"s1." + strings.TrimPrefix(v2Session, "s2."),
			"s3." + v1Session,
			"s1." + v1Session,
			v2Session + ".extra",
			v1Session + ".extra",
		}
		v2CSRFSig := strings.Split(v2CSRF, ".")[2]
		csrfKey := v2.keys.csrfHMAC[:]
		csrfCases := []string{
			nonce + ".c3." + stage1B64(stage1HMAC(csrfKey, "c3."+signedValue)),
			nonce + ".c1." + stage1B64(stage1HMAC(csrfKey, "c1."+signedValue)),
			nonce + ".c3." + v2CSRFSig,
			nonce + ".c1." + v2CSRFSig,
			v2CSRF + ".extra",
			v1CSRF + ".extra",
		}
		oidcCases := []string{
			"o9." + strings.TrimPrefix(v2OIDC, "o2."),
			"o9." + v1OIDC,
			v2OIDC + ".extra",
			v1OIDC + ".extra",
		}
		cursorCases := []string{
			"m9." + strings.TrimPrefix(v2Cursor, "m2."),
			"m9." + v1Cursor,
			v2Cursor + ".extra",
			v1Cursor + ".extra",
		}
		for _, r := range readers {
			t.Run(r.name, func(t *testing.T) {
				for _, token := range sessionCases {
					stage1RequireSessionRejected(t, r.a, token)
				}
				for _, token := range csrfCases {
					stage1RequireCSRFRejected(t, r.a, token, signedValue)
				}
				for _, sealed := range oidcCases {
					stage1RequireOIDCRejected(t, r.a, sealed)
				}
				for _, sealed := range cursorCases {
					stage1RequireCursorRejected(t, r.a, sealed)
				}
			})
		}
	})

	t.Run("non-canonical-base64", func(t *testing.T) {
		sessionFixtures := []struct {
			name      string
			token     string
			payloadAt int
			sigAt     int
		}{
			{"session-v1", v1Session, 0, 1},
			{"session-v2", v2Session, 1, 2},
		}
		for _, tc := range sessionFixtures {
			parts := strings.Split(tc.token, ".")
			payloadSeg := parts[tc.payloadAt]
			sigSeg := parts[tc.sigAt]
			mutations := []struct {
				name  string
				token string
			}{
				{"payload-padding", stage1SetSegment(tc.token, tc.payloadAt, payloadSeg+"=")},
				{"payload-newline", stage1SetSegment(tc.token, tc.payloadAt, stage1InsertNewline(payloadSeg))},
				{"sig-padding", stage1SetSegment(tc.token, tc.sigAt, sigSeg+"=")},
				{"sig-newline", stage1SetSegment(tc.token, tc.sigAt, stage1InsertNewline(sigSeg))},
				{"sig-trailing-bits", stage1SetSegment(tc.token, tc.sigAt, stage1NonCanonicalTrailingBits(t, sigSeg))},
			}
			for _, m := range mutations {
				for _, r := range readers {
					t.Run(tc.name+"-"+m.name+"-"+r.name, func(t *testing.T) {
						stage1RequireSessionRejected(t, r.a, m.token)
					})
				}
			}
		}

		csrfFixtures := []struct {
			name  string
			token string
			sigAt int
		}{
			{"csrf-v1", v1CSRF, 1},
			{"csrf-v2", v2CSRF, 2},
		}
		for _, tc := range csrfFixtures {
			parts := strings.Split(tc.token, ".")
			sigSeg := parts[tc.sigAt]
			mutations := []struct {
				name  string
				token string
			}{
				{"sig-padding", stage1SetSegment(tc.token, tc.sigAt, sigSeg+"=")},
				{"sig-newline", stage1SetSegment(tc.token, tc.sigAt, stage1InsertNewline(sigSeg))},
				{"sig-trailing-bits", stage1SetSegment(tc.token, tc.sigAt, stage1NonCanonicalTrailingBits(t, sigSeg))},
			}
			for _, m := range mutations {
				for _, r := range readers {
					t.Run(tc.name+"-"+m.name+"-"+r.name, func(t *testing.T) {
						stage1RequireCSRFRejected(t, r.a, m.token, signedValue)
					})
				}
			}
		}

		aeadPlaintext := []byte("0123456789")
		type aeadFixture struct {
			label  string
			prefix string
			sealed string
			open   func(*LocalAdminAuth, string) ([]byte, error)
		}
		fixtures := []aeadFixture{
			{"oidc-v1", "", stage1SealOIDC(t, v1, aeadPlaintext), (*LocalAdminAuth).OpenOIDCTx},
			{"oidc-v2", "o2.", stage1SealOIDC(t, v2, aeadPlaintext), (*LocalAdminAuth).OpenOIDCTx},
			{"cursor-v1", "", stage1SealCursor(t, v1, aeadPlaintext), (*LocalAdminAuth).OpenEventCursor},
			{"cursor-v2", "m2.", stage1SealCursor(t, v2, aeadPlaintext), (*LocalAdminAuth).OpenEventCursor},
		}
		for _, tc := range fixtures {
			if tc.prefix != "" && !strings.HasPrefix(tc.sealed, tc.prefix) {
				t.Fatalf("%s missing prefix %q", tc.label, tc.prefix)
			}
			body := strings.TrimPrefix(tc.sealed, tc.prefix)
			raw, err := base64.RawURLEncoding.DecodeString(body)
			if err != nil || len(raw)%3 == 0 {
				t.Fatalf("%s body length %d cannot carry trailing bits: %v", tc.label, len(raw), err)
			}
			mutations := []struct {
				name   string
				sealed string
			}{
				{"padding", tc.prefix + body + "="},
				{"newline", tc.prefix + stage1InsertNewline(body)},
				{"trailing-bits", tc.prefix + stage1NonCanonicalTrailingBits(t, body)},
			}
			for _, m := range mutations {
				for _, r := range readers {
					t.Run(tc.label+"-"+m.name+"-"+r.name, func(t *testing.T) {
						if got, err := tc.open(r.a, m.sealed); got != nil || !errors.Is(err, ErrInvalidToken) {
							t.Fatalf("%s(%q) = (%q, %v), want (nil, ErrInvalidToken)", tc.label, m.sealed, got, err)
						}
					})
				}
			}
		}
	})

	t.Run("mac-lengths", func(t *testing.T) {
		sessionFixtures := []struct {
			name  string
			token string
			sigAt int
		}{
			{"session-v1", v1Session, 1},
			{"session-v2", v2Session, 2},
		}
		for _, tc := range sessionFixtures {
			parts := strings.Split(tc.token, ".")
			sig, ok := decodeCanonicalBase64URL(parts[tc.sigAt])
			if !ok || len(sig) != sha256.Size {
				t.Fatalf("%s signature length = %d, want %d", tc.name, len(sig), sha256.Size)
			}
			oversized := append(append([]byte(nil), sig...), 0)
			for _, m := range []struct {
				name string
				sig  string
			}{
				{"empty", ""},
				{"truncated", stage1B64(sig[:len(sig)-1])},
				{"oversized", stage1B64(oversized)},
			} {
				bad := stage1SetSegment(tc.token, tc.sigAt, m.sig)
				for _, r := range readers {
					t.Run(tc.name+"-"+m.name+"-"+r.name, func(t *testing.T) {
						stage1RequireSessionRejected(t, r.a, bad)
					})
				}
			}
		}

		csrfFixtures := []struct {
			name  string
			token string
			sigAt int
		}{
			{"csrf-v1", v1CSRF, 1},
			{"csrf-v2", v2CSRF, 2},
		}
		for _, tc := range csrfFixtures {
			parts := strings.Split(tc.token, ".")
			sig, ok := decodeCanonicalBase64URL(parts[tc.sigAt])
			if !ok || len(sig) != sha256.Size {
				t.Fatalf("%s signature length = %d, want %d", tc.name, len(sig), sha256.Size)
			}
			oversized := append(append([]byte(nil), sig...), 0)
			for _, m := range []struct {
				name string
				sig  string
			}{
				{"empty", ""},
				{"truncated", stage1B64(sig[:len(sig)-1])},
				{"oversized", stage1B64(oversized)},
			} {
				bad := stage1SetSegment(tc.token, tc.sigAt, m.sig)
				for _, r := range readers {
					t.Run(tc.name+"-"+m.name+"-"+r.name, func(t *testing.T) {
						stage1RequireCSRFRejected(t, r.a, bad, signedValue)
					})
				}
			}
		}
	})

	t.Run("aead-lengths", func(t *testing.T) {
		type aeadFixture struct {
			label    string
			prefix   string
			sealed   string
			overhead int
			open     func(*LocalAdminAuth, string) ([]byte, error)
		}
		fixtures := []aeadFixture{
			{"oidc-v1", "", v1OIDC, v1.legacyAEAD.Overhead(), (*LocalAdminAuth).OpenOIDCTx},
			{"oidc-v2", "o2.", v2OIDC, v2.keys.oidcAEAD.Overhead(), (*LocalAdminAuth).OpenOIDCTx},
			{"cursor-v1", "", v1Cursor, v1.legacyAEAD.Overhead(), (*LocalAdminAuth).OpenEventCursor},
			{"cursor-v2", "m2.", v2Cursor, v2.keys.cursorAEAD.Overhead(), (*LocalAdminAuth).OpenEventCursor},
		}
		for _, tc := range fixtures {
			body := strings.TrimPrefix(tc.sealed, tc.prefix)
			raw, ok := decodeCanonicalBase64URL(body)
			if !ok {
				t.Fatalf("%s fixture body is not canonical", tc.label)
			}
			overhead := tc.overhead
			variants := []struct {
				name   string
				sealed string
			}{
				{"short", tc.prefix + stage1B64(raw[:overhead-1])},
				{"truncated", tc.prefix + stage1B64(raw[:len(raw)-1])},
				{"oversized", tc.prefix + stage1B64(append(append([]byte(nil), raw...), 0))},
			}
			for _, v := range variants {
				for _, r := range readers {
					t.Run(tc.label+"-"+v.name+"-"+r.name, func(t *testing.T) {
						if got, err := tc.open(r.a, v.sealed); got != nil || !errors.Is(err, ErrInvalidToken) {
							t.Fatalf("%s(%q) = (%q, %v), want (nil, ErrInvalidToken)", tc.label, v.sealed, got, err)
						}
					})
				}
			}
		}
	})
}

func TestHKDFStage1CSRFValidation(t *testing.T) {
	t.Parallel()
	v1, v2 := stage1AuthPair(t)
	nonce := stage1Nonce("csrf-validation-nonce")
	for _, a := range []*LocalAdminAuth{v1, v2} {
		if got := a.SignCSRFToken("", "value"); got != "" {
			t.Fatalf("SignCSRFToken empty nonce = %q, want empty", got)
		}
		if got := a.SignCSRFToken(nonce+".bad", "value"); got != "" {
			t.Fatalf("SignCSRFToken dotted nonce = %q, want empty", got)
		}
		valid := a.SignCSRFToken(nonce, "value")
		if valid == "" {
			t.Fatal("SignCSRFToken returned an empty token for a canonical nonce")
		}
		if a.VerifyCSRFToken(valid, nil) {
			t.Fatal("VerifyCSRFToken accepted token with nil callback")
		}
		for _, token := range []string{"", ".sig", nonce + ".", nonce + ".c2", nonce + ".c2.", ".c2.sig"} {
			if a.VerifyCSRFToken(token, func(string) string { return "value" }) {
				t.Fatalf("VerifyCSRFToken(%q) accepted malformed token", token)
			}
		}
	}
}

func TestHKDFStage1CSRFCanonicalNonceValidation(t *testing.T) {
	t.Parallel()
	v1, v2 := stage1AuthPair(t)
	baseNonce := stage1Nonce("0123456789abcdef")
	candidates := []struct {
		name  string
		nonce string
	}{
		{"padding", baseNonce + "="},
		{"trailing-bits", stage1NonCanonicalTrailingBits(t, baseNonce)},
		{"whitespace", baseNonce + " "},
		{"newline", baseNonce + "\n"},
		{"invalid-chars", baseNonce + "+/"},
		{"dotted", baseNonce + "." + baseNonce},
		{"empty", ""},
	}
	signedValue := "canonical-nonce-binding"
	for _, tc := range candidates {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, a := range []*LocalAdminAuth{v1, v2} {
				if got := a.SignCSRFToken(tc.nonce, signedValue); got != "" {
					t.Fatalf("SignCSRFToken(%q) = %q, want empty", tc.nonce, got)
				}
				tokens := []string{
					tc.nonce + "." + stage1B64(stage1HMAC(a.secret, signedValue)),
					tc.nonce + ".c2." + stage1B64(stage1HMAC(a.keys.csrfHMAC[:], "c2."+signedValue)),
				}
				for _, token := range tokens {
					called := false
					if a.VerifyCSRFToken(token, func(string) string {
						called = true
						return signedValue
					}) {
						t.Fatalf("VerifyCSRFToken(%q) accepted non-canonical nonce", token)
					}
					if called {
						t.Fatalf("VerifyCSRFToken(%q) invoked callback for non-canonical nonce", token)
					}
				}
			}
		})
	}
}

func TestHKDFStage1SessionRevocationParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	formats := []struct {
		name string
		v2   bool
	}{
		{"v1", false},
		{"v2", true},
	}
	t.Run("logout", func(t *testing.T) {
		t.Parallel()
		for _, format := range formats {
			t.Run(format.name, func(t *testing.T) {
				t.Parallel()
				v1, v2 := stage1AuthPair(t)
				user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "logout-"+format.name+"@example.com", "supersecret")
				writer := v1
				if format.v2 {
					writer = v2
				}
				for _, revoker := range []*LocalAdminAuth{v1, v2} {
					token := stage1NewSession(t, writer, *user)
					for _, reader := range []*LocalAdminAuth{v1, v2} {
						if _, err := reader.VerifySessionToken(ctx, token); err != nil {
							t.Fatalf("VerifySessionToken before revoke: %v", err)
						}
					}
					if err := revoker.RevokeSessionToken(ctx, token); err != nil {
						t.Fatalf("RevokeSessionToken: %v", err)
					}
					for _, reader := range []*LocalAdminAuth{v1, v2} {
						if _, err := reader.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
							t.Fatalf("VerifySessionToken after revoke error = %v, want ErrInvalidToken", err)
						}
					}
				}
			})
		}
	})

	t.Run("password-change", func(t *testing.T) {
		t.Parallel()
		for _, format := range formats {
			t.Run(format.name, func(t *testing.T) {
				t.Parallel()
				v1, v2 := stage1AuthPair(t)
				user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "pwchange-"+format.name+"@example.com", "supersecret")
				writer := v1
				if format.v2 {
					writer = v2
				}
				token := stage1NewSession(t, writer, *user)
				for _, reader := range []*LocalAdminAuth{v1, v2} {
					if _, err := reader.VerifySessionToken(ctx, token); err != nil {
						t.Fatalf("VerifySessionToken before password change: %v", err)
					}
				}
				if err := v1.ChangeUserPassword(ctx, user.ID, "newpassword123"); err != nil {
					t.Fatalf("ChangeUserPassword: %v", err)
				}
				for _, reader := range []*LocalAdminAuth{v1, v2} {
					if _, err := reader.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
						t.Fatalf("VerifySessionToken after password change error = %v, want ErrInvalidToken", err)
					}
				}
			})
		}
	})
}

func stage1RequirePanicContains(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		recovered := recover()
		if recovered == nil {
			t.Fatalf("expected panic containing %q, got none", want)
		}
		if msg, ok := recovered.(string); !ok || !strings.Contains(msg, want) {
			t.Fatalf("panic = %v, want message containing %q", recovered, want)
		}
	}()
	fn()
}

func stage1FrozenAEAD(t *testing.T, keyHex string) cipher.AEAD {
	t.Helper()
	key := stage1FrozenKey(t, keyHex)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatalf("cipher.NewGCMWithRandomNonce: %v", err)
	}
	return aead
}

func TestHKDFStage1UninitializedAuthFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		name string
		a    *LocalAdminAuth
	}{
		{"nil-receiver", nil},
		{"zero-value", &LocalAdminAuth{}},
	}
	v1, v2 := stage1AuthPair(t)
	seededUser := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "uninit@example.com", "supersecret")
	validV1Session := stage1NewSession(t, v1, *seededUser)
	validV2Session := stage1NewSession(t, v2, *seededUser)
	nonce := stage1Nonce("uninitialized-nonce")
	validV1CSRF := v1.SignCSRFToken(nonce, "value")
	validV2CSRF := v2.SignCSRFToken(nonce, "value")
	// Empty-key fixtures would verify against zero-value secret/keys without the initialized guard.
	var ipad, opad [64]byte
	for i := range ipad {
		ipad[i], opad[i] = 0x36, 0x5c
	}
	inner := sha256.Sum256(append(ipad[:], "value"...))
	emptyKeyMAC := sha256.Sum256(append(opad[:], inner[:]...))
	zeroSecretCSRFV1 := nonce + "." + stage1B64(emptyKeyMAC[:])
	zeroSecretCSRFV2 := nonce + ".c2." + stage1B64(stage1HMAC(make([]byte, 32), "c2.value"))
	validV1OIDC := stage1SealOIDC(t, v1, []byte("oidc-plaintext"))
	validV2OIDC := stage1SealOIDC(t, v2, []byte("oidc-plaintext"))
	validV1Cursor := stage1SealCursor(t, v1, []byte("cursor-plaintext"))
	validV2Cursor := stage1SealCursor(t, v2, []byte("cursor-plaintext"))
	user := models.User{ID: "usr_1", WorkspaceID: models.DefaultWorkspaceID, Email: "a@example.com", Role: "admin"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if token, err := tc.a.CreateSessionToken(user); token != "" || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("CreateSessionToken = (%q, %v), want empty token and ErrInvalidToken", token, err)
			}
			if token, err := tc.a.CreateSessionTokenContext(ctx, user); token != "" || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("CreateSessionTokenContext = (%q, %v), want empty token and ErrInvalidToken", token, err)
			}
			if token, err := tc.a.CreateSessionTokenWithPasswordHash(ctx, user, "hash"); token != "" || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("CreateSessionTokenWithPasswordHash = (%q, %v), want empty token and ErrInvalidToken", token, err)
			}
			for _, tok := range []string{validV1Session, validV2Session} {
				if p, err := tc.a.parseSessionToken(tok); p != nil || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("parseSessionToken(%q) = (%+v, %v), want nil and ErrInvalidToken", tok, p, err)
				}
				if p, err := tc.a.VerifySessionToken(ctx, tok); p != nil || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("VerifySessionToken(%q) = (%+v, %v), want nil and ErrInvalidToken", tok, p, err)
				}
				if err := tc.a.RevokeSessionToken(ctx, tok); err != nil {
					t.Fatalf("RevokeSessionToken(%q) = %v, want nil", tok, err)
				}
			}
			if token := tc.a.SignCSRFToken(nonce, "value"); token != "" {
				t.Fatalf("SignCSRFToken = %q, want empty", token)
			}
			for _, tok := range []string{validV1CSRF, validV2CSRF, zeroSecretCSRFV1, zeroSecretCSRFV2} {
				called := false
				if tc.a.VerifyCSRFToken(tok, func(string) string {
					called = true
					return "value"
				}) {
					t.Fatalf("VerifyCSRFToken(%q) accepted token on uninitialized auth", tok)
				}
				if called {
					t.Fatalf("VerifyCSRFToken(%q) invoked callback on uninitialized auth", tok)
				}
			}
			if sealed, err := tc.a.SealOIDCTx([]byte("plaintext")); sealed != "" || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("SealOIDCTx = (%q, %v), want empty string and ErrInvalidToken", sealed, err)
			}
			for _, sealed := range []string{validV1OIDC, validV2OIDC} {
				if opened, err := tc.a.OpenOIDCTx(sealed); opened != nil || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("OpenOIDCTx(%q) = (%q, %v), want nil and ErrInvalidToken", sealed, opened, err)
				}
			}
			if sealed, err := tc.a.SealEventCursor([]byte("plaintext")); sealed != "" || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("SealEventCursor = (%q, %v), want empty string and ErrInvalidToken", sealed, err)
			}
			for _, sealed := range []string{validV1Cursor, validV2Cursor} {
				if opened, err := tc.a.OpenEventCursor(sealed); opened != nil || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("OpenEventCursor(%q) = (%q, %v), want nil and ErrInvalidToken", sealed, opened, err)
				}
			}
			stage1RequirePanicContains(t, "WithTokenFormatV2ForTest requires an initialized LocalAdminAuth", func() {
				_ = tc.a.WithTokenFormatV2ForTest()
			})
		})
	}
}

func TestHKDFStage1EmptyPlaintextBoundaryRejected(t *testing.T) {
	t.Parallel()
	v1, v2 := stage1AuthPair(t)
	fixtures := []struct {
		label    string
		prefix   string
		sealed   string
		overhead int
		open     func(*LocalAdminAuth, string) ([]byte, error)
	}{
		{"oidc-v1", "", stage1SealOIDC(t, v1, []byte{}), v1.legacyAEAD.Overhead(), (*LocalAdminAuth).OpenOIDCTx},
		{"oidc-v2", "o2.", stage1SealOIDC(t, v2, []byte{}), v2.keys.oidcAEAD.Overhead(), (*LocalAdminAuth).OpenOIDCTx},
		{"cursor-v1", "", stage1SealCursor(t, v1, []byte{}), v1.legacyAEAD.Overhead(), (*LocalAdminAuth).OpenEventCursor},
		{"cursor-v2", "m2.", stage1SealCursor(t, v2, []byte{}), v2.keys.cursorAEAD.Overhead(), (*LocalAdminAuth).OpenEventCursor},
	}
	for _, tc := range fixtures {
		t.Run(tc.label, func(t *testing.T) {
			body := strings.TrimPrefix(tc.sealed, tc.prefix)
			raw, ok := decodeCanonicalBase64URL(body)
			if !ok || len(raw) != tc.overhead {
				t.Fatalf("sealed %q raw length = %d (ok=%v), want overhead %d", tc.sealed, len(raw), ok, tc.overhead)
			}
			for _, reader := range []*LocalAdminAuth{v1, v2} {
				if got, err := tc.open(reader, tc.sealed); got != nil || !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("%s open(%q) = (%q, %v), want nil and ErrInvalidToken", tc.label, tc.sealed, got, err)
				}
			}
		})
	}
}

func TestHKDFStage1IndependentV2Verification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t)
	v1 := NewLocalAdminAuth(st, stage1TestSecret, false)
	v2 := v1.WithTokenFormatV2ForTest()
	user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "independent-v2@example.com", "supersecret")
	readers := []struct {
		name string
		a    *LocalAdminAuth
	}{
		{"v1", v1},
		{"v2", v2},
	}

	t.Run("session-v2", func(t *testing.T) {
		sessionKey := stage1FrozenKey(t, stage1FrozenSessionKeyHex)
		token, err := v2.CreateSessionToken(*user)
		if err != nil {
			t.Fatalf("CreateSessionToken: %v", err)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 || parts[0] != "s2" {
			t.Fatalf("v2 session token = %q, want s2.<payload>.<mac>", token)
		}
		if _, err := base64.RawURLEncoding.Strict().DecodeString(parts[1]); err != nil {
			t.Fatalf("v2 session payload is not canonical base64url: %v", err)
		}
		mac := hmac.New(sha256.New, sessionKey)
		mac.Write([]byte("s2."))
		mac.Write([]byte(parts[1]))
		if want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)); parts[2] != want {
			t.Fatalf("v2 session MAC = %q, want independent %q", parts[2], want)
		}

		sid := "ses_independent_forged_v2"
		now := time.Now().UTC()
		expiresAt := now.Add(time.Hour)
		if err := st.CreateAuthSession(ctx, models.AuthSession{
			ID: sid, UserID: user.ID, WorkspaceID: user.WorkspaceID, CreatedAt: now, ExpiresAt: expiresAt,
		}); err != nil {
			t.Fatalf("CreateAuthSession: %v", err)
		}
		payload, err := json.Marshal(map[string]any{
			"sid":   sid,
			"uid":   user.ID,
			"wid":   user.WorkspaceID,
			"email": user.Email,
			"role":  user.Role,
			"exp":   expiresAt.Unix(),
		})
		if err != nil {
			t.Fatalf("marshal forged session payload: %v", err)
		}
		encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
		forgedMAC := hmac.New(sha256.New, sessionKey)
		forgedMAC.Write([]byte("s2."))
		forgedMAC.Write([]byte(encodedPayload))
		forged := "s2." + encodedPayload + "." + base64.RawURLEncoding.EncodeToString(forgedMAC.Sum(nil))
		for _, reader := range readers {
			principal, err := reader.a.VerifySessionToken(ctx, forged)
			if err != nil {
				t.Fatalf("%s VerifySessionToken(forged v2): %v", reader.name, err)
			}
			if principal.UserID != user.ID || principal.WorkspaceID != user.WorkspaceID {
				t.Fatalf("%s forged session principal = %+v", reader.name, principal)
			}
		}
	})

	t.Run("csrf-v2", func(t *testing.T) {
		csrfKey := stage1FrozenKey(t, stage1FrozenCSRFKeyHex)
		nonce := stage1Nonce("independent-v2-csrf-nonce")
		signedValue := "independent-v2-csrf-binding"
		token := v2.SignCSRFToken(nonce, signedValue)
		parts := strings.Split(token, ".")
		if len(parts) != 3 || parts[0] != nonce || parts[1] != "c2" {
			t.Fatalf("v2 CSRF token = %q, want nonce.c2.mac", token)
		}
		mac := hmac.New(sha256.New, csrfKey)
		mac.Write([]byte("c2."))
		mac.Write([]byte(signedValue))
		if want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)); parts[2] != want {
			t.Fatalf("v2 CSRF MAC = %q, want independent %q", parts[2], want)
		}
		forgedNonce := stage1Nonce("forged-v2-csrf-nonce")
		forgedMAC := hmac.New(sha256.New, csrfKey)
		forgedMAC.Write([]byte("c2."))
		forgedMAC.Write([]byte(signedValue))
		forged := forgedNonce + ".c2." + base64.RawURLEncoding.EncodeToString(forgedMAC.Sum(nil))
		for _, reader := range readers {
			if !reader.a.VerifyCSRFToken(forged, func(got string) string {
				if got != forgedNonce {
					t.Errorf("%s CSRF nonce = %q, want %q", reader.name, got, forgedNonce)
				}
				return signedValue
			}) {
				t.Fatalf("%s rejected forged v2 CSRF token", reader.name)
			}
		}
	})

	t.Run("oidc-v2", func(t *testing.T) {
		aead := stage1FrozenAEAD(t, stage1FrozenOIDCKeyHex)
		plaintext := []byte("independent-v2-oidc-tx-plaintext")
		sealed, err := v2.SealOIDCTx(plaintext)
		if err != nil {
			t.Fatalf("SealOIDCTx: %v", err)
		}
		if !strings.HasPrefix(sealed, "o2.") {
			t.Fatalf("v2 OIDC sealed value = %q, want o2. prefix", sealed)
		}
		body := strings.TrimPrefix(sealed, "o2.")
		raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != body {
			t.Fatalf("v2 OIDC ciphertext is not canonical base64url: %v", err)
		}
		opened, err := aead.Open(nil, nil, raw, []byte("o2."))
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatalf("independent v2 OIDC open = (%q, %v), want %q", opened, err, plaintext)
		}
		forged := "o2." + base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plaintext, []byte("o2.")))
		for _, reader := range readers {
			got, err := reader.a.OpenOIDCTx(forged)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("%s OpenOIDCTx(forged v2) = (%q, %v), want %q", reader.name, got, err, plaintext)
			}
		}
	})

	t.Run("cursor-v2", func(t *testing.T) {
		aead := stage1FrozenAEAD(t, stage1FrozenCursorKeyHex)
		plaintext := []byte("independent-v2-event-cursor-plaintext")
		sealed, err := v2.SealEventCursor(plaintext)
		if err != nil {
			t.Fatalf("SealEventCursor: %v", err)
		}
		if !strings.HasPrefix(sealed, "m2.") {
			t.Fatalf("v2 cursor sealed value = %q, want m2. prefix", sealed)
		}
		body := strings.TrimPrefix(sealed, "m2.")
		raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != body {
			t.Fatalf("v2 cursor ciphertext is not canonical base64url: %v", err)
		}
		opened, err := aead.Open(nil, nil, raw, []byte("m2."))
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatalf("independent v2 cursor open = (%q, %v), want %q", opened, err, plaintext)
		}
		forged := "m2." + base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plaintext, []byte("m2.")))
		for _, reader := range readers {
			got, err := reader.a.OpenEventCursor(forged)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("%s OpenEventCursor(forged v2) = (%q, %v), want %q", reader.name, got, err, plaintext)
			}
		}
	})
}

func TestHKDFStage1ConcurrentSharedInstances(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t)
	v1 := NewLocalAdminAuth(st, stage1TestSecret, false)
	v2 := v1.WithTokenFormatV2ForTest()
	user := mustSetupAdmin(t, v1, models.DefaultWorkspaceID, "concurrent-stage1@example.com", "supersecret")
	instances := []*LocalAdminAuth{v1, v2}

	const goroutines = 8
	const iterations = 6
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*iterations)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				a := instances[(g+i)%len(instances)]
				nonce := stage1Nonce(fmt.Sprintf("concurrent-nonce-%d-%d", g, i))
				signedValue := fmt.Sprintf("concurrent-binding-%d-%d", g, i)
				plaintext := []byte(fmt.Sprintf("concurrent-payload-%d-%d", g, i))

				token, err := a.CreateSessionToken(*user)
				if err != nil {
					errCh <- fmt.Errorf("goroutine %d iter %d CreateSessionToken: %w", g, i, err)
					return
				}
				for _, reader := range instances {
					principal, err := reader.VerifySessionToken(ctx, token)
					if err != nil || principal.UserID != user.ID {
						errCh <- fmt.Errorf("goroutine %d iter %d VerifySessionToken: principal=%+v err=%v", g, i, principal, err)
						return
					}
				}

				csrf := a.SignCSRFToken(nonce, signedValue)
				if csrf == "" {
					errCh <- fmt.Errorf("goroutine %d iter %d SignCSRFToken returned empty", g, i)
					return
				}
				for _, reader := range instances {
					if !reader.VerifyCSRFToken(csrf, func(gotNonce string) string {
						if gotNonce != nonce {
							return "wrong-nonce"
						}
						return signedValue
					}) {
						errCh <- fmt.Errorf("goroutine %d iter %d VerifyCSRFToken rejected token", g, i)
						return
					}
				}

				oidc, err := a.SealOIDCTx(plaintext)
				if err != nil {
					errCh <- fmt.Errorf("goroutine %d iter %d SealOIDCTx: %w", g, i, err)
					return
				}
				for _, reader := range instances {
					got, err := reader.OpenOIDCTx(oidc)
					if err != nil || !bytes.Equal(got, plaintext) {
						errCh <- fmt.Errorf("goroutine %d iter %d OpenOIDCTx: got=%q err=%v", g, i, got, err)
						return
					}
				}

				cursor, err := a.SealEventCursor(plaintext)
				if err != nil {
					errCh <- fmt.Errorf("goroutine %d iter %d SealEventCursor: %w", g, i, err)
					return
				}
				for _, reader := range instances {
					got, err := reader.OpenEventCursor(cursor)
					if err != nil || !bytes.Equal(got, plaintext) {
						errCh <- fmt.Errorf("goroutine %d iter %d OpenEventCursor: got=%q err=%v", g, i, got, err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
