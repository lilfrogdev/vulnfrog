package keylock

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLockerSerializesSameKeyAndEvicts(t *testing.T) {
	var l Locker
	var inFlight, maxInFlight int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := l.Lock("shared")
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				max := atomic.LoadInt32(&maxInFlight)
				if cur <= max || atomic.CompareAndSwapInt32(&maxInFlight, max, cur) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			unlock()
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&maxInFlight); got != 1 {
		t.Fatalf("max in-flight for same key = %d, want 1", got)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after release = %d, want 0", got)
	}
}

func TestLockerDistinctKeysProceedConcurrently(t *testing.T) {
	var l Locker
	const n = 8
	ready := make(chan struct{}, n)
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			unlock := l.Lock(fmt.Sprintf("key-%d", i))
			defer unlock()
			ready <- struct{}{}
			<-release
		}(i)
	}
	ok := true
	for i := 0; i < n; i++ {
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			ok = false
			i = n
		}
	}
	lenWhileHeld := l.Len()
	close(release)
	wg.Wait()
	if !ok {
		t.Fatal("distinct keys did not proceed concurrently")
	}
	if lenWhileHeld != n {
		t.Fatalf("Len with %d active keys = %d", n, lenWhileHeld)
	}
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after release = %d, want 0", got)
	}
}

func TestLockerDoubleUnlockIsSafe(t *testing.T) {
	var l Locker
	unlock := l.Lock("key")
	if got := l.Len(); got != 1 {
		t.Fatalf("Len while locked = %d, want 1", got)
	}
	unlock()
	unlock()
	if got := l.Len(); got != 0 {
		t.Fatalf("Len after double unlock = %d, want 0", got)
	}

	firstUnlock := l.Lock("key")
	secondDone := make(chan func(), 1)
	go func() {
		secondDone <- l.Lock("key")
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		l.mu.Lock()
		refs := 0
		if e := l.entries["key"]; e != nil {
			refs = e.refs
		}
		l.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refs = %d, want 2", refs)
		}
		time.Sleep(time.Millisecond)
	}
	firstUnlock()
	firstUnlock()
	select {
	case secondUnlock := <-secondDone:
		if got := l.Len(); got != 1 {
			t.Fatalf("Len while second holder active = %d, want 1", got)
		}
		secondUnlock()
		secondUnlock()
		if got := l.Len(); got != 0 {
			t.Fatalf("Len after all releases = %d, want 0", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second waiter did not acquire lock")
	}
}
