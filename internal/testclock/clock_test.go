package testclock

import (
	"sync"
	"testing"
	"time"
)

func TestClockDeterministicOperations(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c := New(start)
	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("Now() = %v, want %v", got, start)
	}
	if got := c.Advance(90 * time.Second); !got.Equal(start.Add(90 * time.Second)) {
		t.Fatalf("Advance() = %v, want %v", got, start.Add(90*time.Second))
	}
	if got := c.Now(); !got.Equal(start.Add(90 * time.Second)) {
		t.Fatalf("Now() after Advance = %v", got)
	}
	next := start.Add(24 * time.Hour)
	c.Set(next)
	if got := c.Now(); !got.Equal(next) {
		t.Fatalf("Now() after Set = %v, want %v", got, next)
	}
}

func TestClockConcurrentAccess(t *testing.T) {
	c := New(time.Unix(0, 0).UTC())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				c.Advance(time.Second)
				_ = c.Now()
				c.Set(c.Now())
			}
		}()
	}
	wg.Wait()
	if got := c.Now(); got.Before(time.Unix(0, 0)) {
		t.Fatalf("clock moved backwards: %v", got)
	}
}
