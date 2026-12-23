package testdb

import (
	"database/sql"
	"io"
	"testing"
)

func TestTemplateCloseInterleavedWithInitDoesNotPublishAnchor(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	tmpl := NewTemplate(func(path string) (io.Closer, error) {
		close(started)
		<-release
		db, err := sql.Open("sqlite", fileURI(path))
		if err != nil {
			return nil, err
		}
		if _, err := db.Exec(`CREATE TABLE marker (id INTEGER PRIMARY KEY)`); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		tmpl.once.Do(tmpl.init)
	}()

	<-started
	if err := tmpl.Close(); err != nil {
		close(release)
		<-done
		t.Fatalf("Close during init: %v", err)
	}
	close(release)
	<-done

	if tmpl.initErr != nil {
		t.Fatalf("initErr = %v, want nil", tmpl.initErr)
	}
	tmpl.mu.Lock()
	leakedAnchor := tmpl.anchorDB
	closed := tmpl.closed
	tmpl.mu.Unlock()
	if !closed {
		t.Fatal("template should remain marked closed")
	}
	if leakedAnchor != nil {
		_ = leakedAnchor.Close()
		t.Fatal("init published a live anchorDB after Close")
	}
	if err := tmpl.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
