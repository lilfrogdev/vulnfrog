package api

import (
	"testing"
	"time"
)

func TestScheduleDeliveryOutboxWakeCoalescingAndCancel(t *testing.T) {
	t.Parallel()
	s := NewServer(Options{DisableOutboxWorkers: true, DisableAnalysisWorkers: true})
	t.Cleanup(func() {
		s.bgCancel()
		s.stopOutboxWakeTimer()
	})

	drainWake := func(timeout time.Duration) bool {
		select {
		case <-s.outboxWakeCh:
			return true
		case <-time.After(timeout):
			return false
		}
	}
	for drainWake(0) {
	}

	s.scheduleDeliveryOutboxWake(120 * time.Millisecond)
	s.scheduleDeliveryOutboxWake(25 * time.Millisecond)
	if !drainWake(250 * time.Millisecond) {
		t.Fatal("earlier coalesced outbox wake did not fire")
	}
	if !drainWake(400 * time.Millisecond) {
		t.Fatal("chained later outbox wake was dropped")
	}

	s.scheduleDeliveryOutboxWake(25 * time.Millisecond)
	s.scheduleDeliveryOutboxWake(120 * time.Millisecond)
	if !drainWake(250 * time.Millisecond) {
		t.Fatal("initial earlier outbox wake did not fire")
	}
	if !drainWake(400 * time.Millisecond) {
		t.Fatal("later-after-earlier chained outbox wake was dropped")
	}

	s.scheduleDeliveryOutboxWake(200 * time.Millisecond)
	s.bgCancel()
	s.stopOutboxWakeTimer()
	s.scheduleDeliveryOutboxWake(25 * time.Millisecond)
	s.outboxWakeMu.Lock()
	timerArmed := s.outboxWakeTimer != nil
	s.outboxWakeMu.Unlock()
	if timerArmed {
		t.Fatal("outbox wake timer armed after bgCtx cancel")
	}
	if drainWake(260 * time.Millisecond) {
		t.Fatal("stopped or post-cancel outbox wake timer fired")
	}
}
