package testkit

import (
	"sync"
	"testing"
	"time"
)

func RequireSignal(t testing.TB, ch <-chan struct{}, timeout time.Duration, msg string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return
	case <-timer.C:
		t.Fatal(msg)
	}
}

func WaitUntil(t testing.TB, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	if cond() {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if cond() {
				return
			}
		case <-timer.C:
			if cond() {
				return
			}
			t.Fatal(msg)
			return
		}
	}
}

type Barrier struct {
	ch   chan struct{}
	once sync.Once
}

func NewBarrier() *Barrier {
	return &Barrier{ch: make(chan struct{})}
}

func (b *Barrier) Wait() {
	<-b.ch
}

func (b *Barrier) Release() {
	b.once.Do(func() { close(b.ch) })
}

func (b *Barrier) Done() <-chan struct{} {
	return b.ch
}

func (b *Barrier) Released() bool {
	select {
	case <-b.ch:
		return true
	default:
		return false
	}
}
