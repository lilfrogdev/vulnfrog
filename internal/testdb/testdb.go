package testdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	sqlite3 "modernc.org/sqlite"
)

var globalTemplateSeq atomic.Uint64

type restorer interface {
	NewRestore(srcUri string) (*sqlite3.Backup, error)
}

// Template builds a migrated SQLite database once per test binary and clones isolated copies per test.
type Template struct {
	open func(path string) (io.Closer, error)

	once      sync.Once
	mu        sync.Mutex
	closed    bool
	id        uint64
	bytes     []byte
	anchorURI string
	anchorDB  *sql.DB
	initErr   error
	seq       atomic.Uint64
}

func NewTemplate(open func(path string) (io.Closer, error)) *Template {
	return &Template{open: open}
}

func (tmpl *Template) ensure(t testing.TB) {
	t.Helper()
	tmpl.once.Do(tmpl.init)
	if tmpl.initErr != nil {
		t.Fatalf("init sqlite template: %v", tmpl.initErr)
	}
}

func (tmpl *Template) init() {
	if tmpl.open == nil {
		tmpl.initErr = errors.New("nil open callback")
		return
	}
	dir, err := os.MkdirTemp("", "vulnfrog-testdb-*")
	if err != nil {
		tmpl.initErr = fmt.Errorf("create temp dir: %w", err)
		return
	}
	defer os.RemoveAll(dir)

	tmplPath := filepath.Join(dir, "template.db")
	st, err := tmpl.open(tmplPath)
	if err != nil {
		tmpl.initErr = fmt.Errorf("open template store: %w", err)
		return
	}
	if err := st.Close(); err != nil {
		tmpl.initErr = fmt.Errorf("close template store: %w", err)
		return
	}

	tmplURI := fileURI(tmplPath)
	rawDB, err := sql.Open("sqlite", tmplURI)
	if err != nil {
		tmpl.initErr = fmt.Errorf("open raw template db: %w", err)
		return
	}
	rawDB.SetMaxOpenConns(1)
	rawDB.SetMaxIdleConns(1)
	_, chkErr := rawDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	_, jmErr := rawDB.Exec(`PRAGMA journal_mode=DELETE`)
	closeErr := rawDB.Close()
	if err := errors.Join(chkErr, jmErr, closeErr); err != nil {
		tmpl.initErr = fmt.Errorf("checkpoint template db: %w", err)
		return
	}

	data, err := os.ReadFile(tmplPath)
	if err != nil {
		tmpl.initErr = fmt.Errorf("read template db: %w", err)
		return
	}
	tmpl.bytes = data

	tmpl.id = globalTemplateSeq.Add(1)
	anchorURI := fmt.Sprintf("file:vf_testdb_tmpl_%d?mode=memory&cache=shared", tmpl.id)
	anchorDB, err := sql.Open("sqlite", anchorURI)
	if err != nil {
		tmpl.initErr = fmt.Errorf("open anchor memory db: %w", err)
		return
	}
	anchorDB.SetMaxOpenConns(1)
	anchorDB.SetMaxIdleConns(1)
	if err := restoreInto(context.Background(), anchorDB, tmplURI); err != nil {
		_ = anchorDB.Close()
		tmpl.initErr = fmt.Errorf("populate anchor memory db: %w", err)
		return
	}
	tmpl.mu.Lock()
	if tmpl.closed {
		tmpl.mu.Unlock()
		_ = anchorDB.Close()
		return
	}
	tmpl.anchorURI = anchorURI
	tmpl.anchorDB = anchorDB
	tmpl.mu.Unlock()
}

func (tmpl *Template) CloneFile(t testing.TB, filename string) string {
	t.Helper()
	tmpl.ensure(t)
	if filename == "" {
		filename = "vulnfrog.db"
	}
	dst := filepath.Join(t.TempDir(), filename)
	if err := os.WriteFile(dst, tmpl.bytes, 0o600); err != nil {
		t.Fatalf("write cloned sqlite db %s: %v", dst, err)
	}
	return dst
}

func (tmpl *Template) Close() error {
	tmpl.mu.Lock()
	tmpl.closed = true
	db := tmpl.anchorDB
	tmpl.anchorDB = nil
	tmpl.mu.Unlock()
	if db == nil {
		return nil
	}
	return db.Close()
}

func (tmpl *Template) CloneMemoryURI(t testing.TB) (string, func()) {
	t.Helper()
	tmpl.ensure(t)
	dsn := fmt.Sprintf("file:vf_testdb_mem_%d_%d?mode=memory&cache=shared", tmpl.id, tmpl.seq.Add(1))
	anchor, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open cloned memory db: %v", err)
	}
	anchor.SetMaxOpenConns(1)
	anchor.SetMaxIdleConns(1)

	tmpl.mu.Lock()
	if tmpl.closed || tmpl.anchorDB == nil {
		tmpl.mu.Unlock()
		_ = anchor.Close()
		t.Fatal("restore cloned memory db: template already closed")
	}
	err = restoreInto(context.Background(), anchor, tmpl.anchorURI)
	tmpl.mu.Unlock()
	if err != nil {
		_ = anchor.Close()
		t.Fatalf("restore cloned memory db: %v", err)
	}
	return dsn, func() { _ = anchor.Close() }
}

func OpenFile[T io.Closer](t testing.TB, tmpl *Template, filename string, open func(path string) (T, error)) (T, string) {
	t.Helper()
	path := tmpl.CloneFile(t, filename)
	st, err := open(path)
	if err != nil {
		t.Fatalf("open cloned sqlite file %s: %v", path, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

func OpenMemory[T io.Closer](t testing.TB, tmpl *Template, open func(path string) (T, error)) T {
	t.Helper()
	dsn, release := tmpl.CloneMemoryURI(t)
	st, err := open(dsn)
	release()
	if err != nil {
		t.Fatalf("open cloned sqlite memory db: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func restoreInto(ctx context.Context, dst *sql.DB, srcURI string) error {
	conn, err := dst.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	return conn.Raw(func(driverConn any) error {
		r, ok := driverConn.(restorer)
		if !ok {
			return fmt.Errorf("driver connection %T does not support NewRestore", driverConn)
		}
		b, err := r.NewRestore(srcURI)
		if err != nil {
			return err
		}
		_, stepErr := b.Step(-1)
		finErr := b.Finish()
		return errors.Join(stepErr, finErr)
	})
}

func fileURI(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	return u.String()
}
