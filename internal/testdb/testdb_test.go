package testdb_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func TestTemplateBuildsOnceAndRestoresSeedData(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	tmpl := testdb.NewTemplate(func(path string) (io.Closer, error) {
		calls.Add(1)
		st, err := sqlite.Open(path)
		if err != nil {
			return nil, err
		}
		if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_template_seed", Name: "Template Seed"}); err != nil {
			_ = st.Close()
			return nil, err
		}
		return st, nil
	})
	t.Cleanup(func() {
		if err := tmpl.Close(); err != nil {
			t.Errorf("close template: %v", err)
		}
	})

	stores := make(map[string]*sqlite.SQLiteStore)
	for _, name := range []string{"a", "b"} {
		st, _ := testdb.OpenFile(t, tmpl, "vulnfrog.db", sqlite.Open)
		stores["file-"+name] = st
	}
	for _, name := range []string{"c", "d"} {
		stores["mem-"+name] = testdb.OpenMemory(t, tmpl, sqlite.Open)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("template build calls = %d, want 1", got)
	}
	for name, st := range stores {
		ws, err := st.GetWorkspace(ctx, models.DefaultWorkspaceID)
		if err != nil || ws.Name != "Default" {
			t.Fatalf("%s GetWorkspace(default) = %+v, %v", name, ws, err)
		}
		seeded, err := st.GetWorkspace(ctx, "ws_template_seed")
		if err != nil || seeded.Name != "Template Seed" {
			t.Fatalf("%s GetWorkspace(ws_template_seed) = %+v, %v", name, seeded, err)
		}
		policy, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
		if err != nil || policy.MinAlertSeverity != models.SeverityHigh || !policy.EnableOSV {
			t.Fatalf("%s GetPolicy = %+v, %v", name, policy, err)
		}
		role, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleAdmin)
		if err != nil || role.Name != models.SystemRoleAdmin {
			t.Fatalf("%s GetWorkspaceRoleByName = %+v, %v", name, role, err)
		}
	}
}

func TestClonesAreIsolated(t *testing.T) {
	tmpl := testdb.NewTemplate(func(path string) (io.Closer, error) {
		return sqlite.Open(path)
	})
	t.Cleanup(func() {
		if err := tmpl.Close(); err != nil {
			t.Errorf("close template: %v", err)
		}
	})
	ctx := context.Background()

	check := func(t *testing.T, a, b *sqlite.SQLiteStore) {
		t.Helper()
		if err := a.EnsureWorkspace(ctx, models.Workspace{ID: "ws_only_a", Name: "Only A"}); err != nil {
			t.Fatalf("EnsureWorkspace: %v", err)
		}
		if err := a.UpsertHost(ctx, models.Host{ID: "host_a", WorkspaceID: "ws_only_a", Hostname: "alpha", Status: models.HostStatusOnline}); err != nil {
			t.Fatalf("UpsertHost ws_only_a: %v", err)
		}
		if err := a.UpsertHost(ctx, models.Host{ID: "host_default", WorkspaceID: models.DefaultWorkspaceID, Hostname: "default", Status: models.HostStatusOnline}); err != nil {
			t.Fatalf("UpsertHost default: %v", err)
		}

		if _, err := b.GetWorkspace(ctx, "ws_only_a"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetWorkspace(ws_only_a) error = %v, want ErrNotFound", err)
		}
		hosts, err := b.ListHosts(ctx, "ws_only_a")
		if err != nil || len(hosts) != 0 {
			t.Fatalf("ListHosts(ws_only_a) = %+v, %v, want empty", hosts, err)
		}
		if _, err := b.GetHost(ctx, "ws_only_a", "host_a"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetHost(ws_only_a) error = %v, want ErrNotFound", err)
		}
		defaultHosts, err := b.ListHosts(ctx, models.DefaultWorkspaceID)
		if err != nil || len(defaultHosts) != 0 {
			t.Fatalf("ListHosts(default) = %+v, %v, want empty", defaultHosts, err)
		}
	}

	t.Run("file", func(t *testing.T) {
		a, _ := testdb.OpenFile(t, tmpl, "vulnfrog.db", sqlite.Open)
		b, _ := testdb.OpenFile(t, tmpl, "vulnfrog.db", sqlite.Open)
		check(t, a, b)
	})
	t.Run("memory", func(t *testing.T) {
		a := testdb.OpenMemory(t, tmpl, sqlite.Open)
		b := testdb.OpenMemory(t, tmpl, sqlite.Open)
		check(t, a, b)
	})
}

func TestConcurrentClonesAreIsolated(t *testing.T) {
	ctx := context.Background()
	tmpl := testdb.NewTemplate(func(path string) (io.Closer, error) {
		return sqlite.Open(path)
	})
	t.Cleanup(func() {
		if err := tmpl.Close(); err != nil {
			t.Errorf("close template: %v", err)
		}
	})

	const workers = 8
	for i := range workers {
		t.Run(fmt.Sprintf("memory/%d", i), func(t *testing.T) {
			t.Parallel()
			st := testdb.OpenMemory(t, tmpl, sqlite.Open)
			id := fmt.Sprintf("host_mem_%d", i)
			if err := st.UpsertHost(ctx, models.Host{ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: id, Status: models.HostStatusOnline}); err != nil {
				t.Fatalf("UpsertHost: %v", err)
			}
			hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
			if err != nil || len(hosts) != 1 || hosts[0].ID != id {
				t.Fatalf("memory clone %d hosts = %+v, %v", i, hosts, err)
			}
		})
		t.Run(fmt.Sprintf("file/%d", i), func(t *testing.T) {
			t.Parallel()
			st, _ := testdb.OpenFile(t, tmpl, fmt.Sprintf("worker_%d.db", i), sqlite.Open)
			id := fmt.Sprintf("host_file_%d", i)
			if err := st.UpsertHost(ctx, models.Host{ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: id, Status: models.HostStatusOnline}); err != nil {
				t.Fatalf("UpsertHost: %v", err)
			}
			hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
			if err != nil || len(hosts) != 1 || hosts[0].ID != id {
				t.Fatalf("file clone %d hosts = %+v, %v", i, hosts, err)
			}
		})
	}
}

func TestCloneFileReopensCleanly(t *testing.T) {
	tmpl := testdb.NewTemplate(func(path string) (io.Closer, error) {
		return sqlite.Open(path)
	})
	t.Cleanup(func() {
		if err := tmpl.Close(); err != nil {
			t.Errorf("close template: %v", err)
		}
	})
	ctx := context.Background()
	path := tmpl.CloneFile(t, "reopen.db")

	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("open clone: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{ID: "host_reopen", WorkspaceID: models.DefaultWorkspaceID, Hostname: "reopen", Status: models.HostStatusOnline}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close clone: %v", err)
	}

	reopened, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reopen clone: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	host, err := reopened.GetHost(ctx, models.DefaultWorkspaceID, "host_reopen")
	if err != nil || host.Hostname != "reopen" {
		t.Fatalf("GetHost after reopen = %+v, %v", host, err)
	}
	ws, err := reopened.GetWorkspace(ctx, models.DefaultWorkspaceID)
	if err != nil || ws.Name != "Default" {
		t.Fatalf("GetWorkspace after reopen = %+v, %v", ws, err)
	}
}
