package testkit

import (
	"sync/atomic"
	"testing"
	"time"
)

type fakeTB struct {
	testing.TB
	failed bool
	msg    string
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Fatal(args ...any) {
	f.failed = true
}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.failed = true
}

func TestRequireSignal(t *testing.T) {
	ch := make(chan struct{})
	barrier := NewBarrier()
	go func() {
		barrier.Wait()
		close(ch)
	}()
	barrier.Release()
	RequireSignal(t, ch, time.Second, "signal not delivered")
	fake := &fakeTB{}
	RequireSignal(fake, make(chan struct{}), 5*time.Millisecond, "timeout")
	if !fake.failed {
		t.Fatal("expected timeout failure")
	}
}

func TestWaitUntil(t *testing.T) {
	var ready atomic.Bool
	barrier := NewBarrier()
	go func() {
		barrier.Wait()
		ready.Store(true)
	}()
	barrier.Release()
	WaitUntil(t, time.Second, ready.Load, "condition not met")
	fake := &fakeTB{}
	WaitUntil(fake, 5*time.Millisecond, func() bool { return false }, "timeout")
	if !fake.failed {
		t.Fatal("expected timeout failure")
	}
}

func TestBarrierCoordinatesGoroutines(t *testing.T) {
	barrier := NewBarrier()
	var entered atomic.Bool
	done := make(chan struct{})
	go func() {
		entered.Store(true)
		barrier.Wait()
		close(done)
	}()
	WaitUntil(t, time.Second, entered.Load, "goroutine did not enter barrier")
	if barrier.Released() {
		t.Fatal("barrier released early")
	}
	select {
	case <-done:
		t.Fatal("goroutine passed unreleased barrier")
	default:
	}
	barrier.Release()
	barrier.Release()
	RequireSignal(t, done, time.Second, "barrier did not unblock goroutine")
	if !barrier.Released() {
		t.Fatal("barrier not marked released")
	}
}
