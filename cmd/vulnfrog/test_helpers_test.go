package main

import (
	"context"
	"io"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var cliTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) {
	return sqlite.Open(path)
})

var cliPrehashedAdminPassword = sync.OnceValues(func() (string, error) {
	return auth.HashPassword("supersecret")
})

var testHasPyYAML = sync.OnceValue(func() bool {
	return exec.Command("python3", "-c", "import yaml").Run() == nil
})

func seedCLIAdminUser(t *testing.T, st *sqlite.SQLiteStore, workspaceID string) models.User {
	t.Helper()
	hash, err := cliPrehashedAdminPassword()
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	user := models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        "admin@example.com",
		PasswordHash: hash,
		Role:         models.SystemRoleAdmin,
		AuthProvider: "local",
		CreatedAt:    time.Now().UTC(),
	}
	if err := st.BootstrapInitialAdmin(context.Background(), workspaceID, user); err != nil {
		t.Fatalf("bootstrap initial admin: %v", err)
	}
	return user
}
