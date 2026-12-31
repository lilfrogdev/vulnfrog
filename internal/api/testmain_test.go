package api_test

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
)

func TestMain(m *testing.M) {
	restore := auth.EnableFastArgon2ForTest()
	defer restore()
	m.Run()
}
