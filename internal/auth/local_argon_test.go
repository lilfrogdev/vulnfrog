package auth

import (
	"strings"
	"testing"
)

func TestProductionArgon2ParamsUnchanged(t *testing.T) {
	restore := EnableFastArgon2ForTest()
	restore()
	prodHash, err := HashPassword("supersecret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(prodHash, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("default hash = %q, want production params", prodHash)
	}
	if !VerifyPassword(prodHash, "supersecret") || VerifyPassword(prodHash, "wrong") {
		t.Fatal("production hash verification mismatch")
	}

	restoreFast := EnableFastArgon2ForTest()
	fastHash, err := HashPassword("supersecret")
	if err != nil {
		t.Fatalf("fast HashPassword: %v", err)
	}
	if !strings.HasPrefix(fastHash, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("fast hash = %q, want fast params", fastHash)
	}
	if !VerifyPassword(fastHash, "supersecret") || VerifyPassword(fastHash, "wrong") {
		t.Fatal("fast hash verification mismatch")
	}
	dummyFast := currentDummyPasswordHash()
	if !strings.HasPrefix(dummyFast, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("fast dummy hash = %q, want fast params", dummyFast)
	}

	restoreFast()
	restoredHash, err := HashPassword("supersecret")
	if err != nil {
		t.Fatalf("restored HashPassword: %v", err)
	}
	if !strings.HasPrefix(restoredHash, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("restored hash = %q, want production params", restoredHash)
	}
	dummyRestored := currentDummyPasswordHash()
	if !strings.HasPrefix(dummyRestored, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("restored dummy hash = %q, want production params", dummyRestored)
	}
}
