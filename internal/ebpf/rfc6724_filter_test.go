package ebpf

import (
	"slices"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestPasswdOpenCoalescerWindowAndIdentity(t *testing.T) {
	start := time.Unix(1700000000, 0)
	c := newPasswdOpenCoalescer(passwdCoalesceWindow, passwdCoalesceMaxEntries)
	if !c.allow(7, 1, start) || !c.allow(8, 1, start) || !c.allow(7, 2, start) {
		t.Fatal("first access by a distinct UID or PID was suppressed")
	}
	if c.allow(7, 1, start.Add(5*time.Second-time.Nanosecond)) {
		t.Fatal("repeated access allowed within the window")
	}
	if !c.allow(7, 1, start.Add(5*time.Second)) || c.allow(7, 1, start.Add(6*time.Second)) {
		t.Fatal("only allowed accesses should start a new window")
	}
}

func TestPasswdOpenCoalescerSweepAndOldestEviction(t *testing.T) {
	start := time.Unix(1700000000, 0)
	c := newPasswdOpenCoalescer(5*time.Second, 3)
	c.allow(7, 9, start)
	c.allow(7, 2, start)
	c.allow(7, 3, start.Add(time.Second))
	if !c.allow(7, 4, start.Add(2*time.Second)) || c.allow(7, 2, start.Add(2*time.Second)) || !c.allow(7, 9, start.Add(2*time.Second)) {
		t.Fatal("full coalescer did not evict in arrival order for equal timestamps")
	}
	if !c.allow(7, 5, start.Add(6*time.Second)) || c.allow(7, 4, start.Add(6*time.Second)) {
		t.Fatal("expired entries displaced a live entry")
	}
	if !c.allow(7, 6, start.Add(8*time.Second)) || len(c.allowed) != 2 || c.allow(7, 5, start.Add(8*time.Second)) {
		t.Fatal("full coalescer did not sweep all expired entries")
	}
}

func probeEvent(id string, pid uint32, ip string) models.RuntimeEvent {
	return models.RuntimeEvent{
		ID: id, PID: pid, Kind: models.RuntimeKindNetConnect, DestPort: 53, DestIP: ip,
		Comm: "client", Exe: "/usr/bin/client",
	}
}

func TestRFC6724ProbeCandidate(t *testing.T) {
	base := probeEvent("a", 17, "8.8.8.8")
	if isRFC6724ProbeCandidate(nil, nil) {
		t.Fatal("nil event accepted")
	}
	if !isRFC6724ProbeCandidate(&base, []string{"invalid", "8.8.4.4"}) {
		t.Fatal("ordinary client connect to unrelated public IP rejected")
	}
	for _, tc := range []struct {
		name   string
		change func(*models.RuntimeEvent)
	}{
		{"other kind", func(e *models.RuntimeEvent) { e.Kind = models.RuntimeKindNetBind }},
		{"other port", func(e *models.RuntimeEvent) { e.DestPort = 443 }},
		{"missing pid", func(e *models.RuntimeEvent) { e.PID = 0 }},
		{"private", func(e *models.RuntimeEvent) { e.DestIP = "10.1.2.3" }},
		{"invalid", func(e *models.RuntimeEvent) { e.DestIP = "invalid" }},
		{"volatile", func(e *models.RuntimeEvent) { e.Exe = "/tmp/client" }},
		{"deleted", func(e *models.RuntimeEvent) { e.Exe, e.ExeDeleted = "/opt/client", true }},
		{"masquerade", func(e *models.RuntimeEvent) { e.Comm = "[kthreadd]" }},
		{"tunnel comm", func(e *models.RuntimeEvent) { e.Comm = "Dnscat2" }},
		{"outbound daemon exe", func(e *models.RuntimeEvent) { e.Exe = "/usr/sbin/nginx" }},
		{"exploit loop", func(e *models.RuntimeEvent) { e.Exe = "/usr/bin/curl" }},
		{"ruby", func(e *models.RuntimeEvent) { e.Comm = "ruby" }},
		{"python", func(e *models.RuntimeEvent) { e.Exe = "/usr/bin/python3.12" }},
		{"perl", func(e *models.RuntimeEvent) { e.Comm = "perl5.36.0" }},
		{"tool", func(e *models.RuntimeEvent) { e.Comm = "nmap" }},
		{"shell marker", func(e *models.RuntimeEvent) { e.Args = "/dev/tcp/" }},
		{"escape marker", func(e *models.RuntimeEvent) { e.ContainerID, e.Args = "container", "/run/docker.sock" }},
		{"miner", func(e *models.RuntimeEvent) { e.Args = "xmrig" }},
		{"trusted resolver", func(e *models.RuntimeEvent) { e.Exe = "/usr/sbin/unbound" }},
		{"resolver with volatile path", func(e *models.RuntimeEvent) { e.Exe = "/tmp/unbound" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evt := base
			tc.change(&evt)
			if isRFC6724ProbeCandidate(&evt, nil) {
				t.Fatalf("event should bypass holdback: %+v", evt)
			}
		})
	}
}

func TestRFC6724ProbeCandidateHostResolvers(t *testing.T) {
	for _, tc := range []struct{ dest, resolver string }{
		{"8.8.8.8", " ::ffff:8.8.8.8 "},
		{"::ffff:8.8.8.8", "8.8.8.8"},
		{"2001:4860:4860::8888", "2001:4860:4860:0:0:0:0:8888"},
	} {
		evt := probeEvent("a", 17, tc.dest)
		if !isRFC6724ProbeCandidate(&evt, nil) || isRFC6724ProbeCandidate(&evt, []string{"invalid", tc.resolver}) {
			t.Errorf("dest %q should bypass holdback only with resolver %q", tc.dest, tc.resolver)
		}
	}
}

func requireEventIDs(t *testing.T, events []models.RuntimeEvent, want ...string) {
	t.Helper()
	got := make([]string, len(events))
	for i := range events {
		got[i] = events[i].ID
	}
	if !slices.Equal(got, want) {
		t.Fatalf("event IDs = %v, want %v", got, want)
	}
}

func TestRFC6724RequiresDistinctIPsAndMatchingFollowup(t *testing.T) {
	const ms = time.Millisecond
	start := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name, secondIP string
		spread         time.Duration
		pid            uint32
		ip             string
		port           uint16
	}{
		{"single", "", 0, 17, "8.8.8.8", 443},
		{"duplicate", "8.8.8.8", ms, 17, "8.8.8.8", 443},
		{"mapped duplicate", "::ffff:8.8.8.8", ms, 17, "8.8.8.8", 443},
		{"spread too wide", "1.1.1.1", 50*ms + time.Nanosecond, 17, "8.8.8.8", 443},
		{"wrong pid", "1.1.1.1", ms, 18, "8.8.8.8", 443},
		{"no pid", "1.1.1.1", ms, 0, "8.8.8.8", 443},
		{"wrong target", "1.1.1.1", ms, 17, "9.9.9.9", 443},
		{"private", "1.1.1.1", ms, 17, "10.0.0.1", 443},
		{"invalid", "1.1.1.1", ms, 17, "bad", 443},
		{"no port", "1.1.1.1", ms, 17, "8.8.8.8", 0},
		{"DNS port", "1.1.1.1", ms, 17, "8.8.8.8", 53},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRFC6724ProbeFilter(rfc6724Holdback, rfc6724BurstSpread, rfc6724MaxPending)
			requireEventIDs(t, f.AddPort53(probeEvent("a", 17, "8.8.8.8"), start))
			want := []string{"a"}
			if tc.secondIP != "" {
				requireEventIDs(t, f.AddPort53(probeEvent("b", 17, tc.secondIP), start.Add(tc.spread)))
				want = append(want, "b")
			}
			if got := f.ObserveNon53Connect(tc.pid, tc.ip, tc.port, start.Add(100*ms)); got != 0 || f.Len() != len(want) {
				t.Fatalf("cancelled %d, pending %d", got, f.Len())
			}
			requireEventIDs(t, f.FlushExpired(start.Add(250*ms-time.Nanosecond)))
			requireEventIDs(t, f.FlushExpired(start.Add(250*ms+tc.spread)), want...)
			if _, ok := f.NextDeadline(); ok || f.Len() != 0 {
				t.Fatal("expired entries still pending")
			}
		})
	}
}

func TestRFC6724CancelsOnlyMatchingBurst(t *testing.T) {
	start := time.Unix(1700000000, 0)
	f := newRFC6724ProbeFilter(rfc6724Holdback, rfc6724BurstSpread, rfc6724MaxPending)
	add := func(id string, pid uint32, ip string, ms int) {
		requireEventIDs(t, f.AddPort53(probeEvent(id, pid, ip), start.Add(time.Duration(ms)*time.Millisecond)))
	}
	add("earlier", 17, "9.9.9.9", 0)
	add("first", 17, "1.1.1.1", 50)
	add("other pid", 18, "1.1.1.1", 60)
	add("match", 17, "::ffff:8.8.8.8", 100)
	add("duplicate", 17, "1.1.1.1", 125)
	add("last", 17, "2001:4860:4860::8888", 150)
	add("later", 17, "9.9.9.9", 151)
	if got := f.ObserveNon53Connect(17, "8.8.8.8", 80, start.Add(200*time.Millisecond)); got != 4 || f.Len() != 3 {
		t.Fatalf("cancelled %d, pending %d, want 4 and 3", got, f.Len())
	}
	requireEventIDs(t, f.FlushAll(), "earlier", "other pid", "later")
	requireEventIDs(t, f.FlushAll())
	if _, ok := f.NextDeadline(); ok || f.Len() != 0 {
		t.Fatal("flush left pending entries")
	}
}

func TestRFC6724HoldbackBoundary(t *testing.T) {
	start := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		delay time.Duration
		want  int
	}{
		{250 * time.Millisecond, 2},
		{250*time.Millisecond + time.Nanosecond, 0},
	} {
		f := newRFC6724ProbeFilter(rfc6724Holdback, rfc6724BurstSpread, 2)
		f.AddPort53(probeEvent("first", 17, "8.8.8.8"), start)
		f.AddPort53(probeEvent("match", 17, "1.1.1.1"), start.Add(time.Millisecond))
		now := start.Add(tc.delay)
		got := f.ObserveNon53Connect(17, "::ffff:1.1.1.1", 443, now)
		expired := f.FlushExpired(now)
		if got != tc.want {
			t.Fatalf("after %s cancelled %d, want %d", tc.delay, got, tc.want)
		}
		if tc.want == 0 {
			requireEventIDs(t, append(expired, f.FlushAll()...), "first", "match")
		} else if len(expired) != 0 || f.Len() != 0 {
			t.Fatalf("at inclusive boundary expired=%d pending=%d, want 0", len(expired), f.Len())
		}
	}
}

func TestRFC6724ExpiryCapacityAndDeadlines(t *testing.T) {
	start := time.Unix(1700000000, 0)
	f := newRFC6724ProbeFilter(rfc6724Holdback, rfc6724BurstSpread, 3)
	add := func(id string, pid uint32, ms int) []models.RuntimeEvent {
		return f.AddPort53(probeEvent(id, pid, "8.8.8.8"), start.Add(time.Duration(ms)*time.Millisecond))
	}
	requireEventIDs(t, add("oldest", 55, 0))
	requireEventIDs(t, add("same time", 1, 0))
	requireEventIDs(t, add("later", 55, 10))
	requireEventIDs(t, add("new", 2, 15), "oldest")
	if deadline, ok := f.NextDeadline(); !ok || !deadline.Equal(start.Add(250*time.Millisecond)) || f.Len() != 3 {
		t.Fatalf("deadline %v, ok %v, pending %d", deadline, ok, f.Len())
	}
	requireEventIDs(t, add("arrival", 3, 260), "same time", "later")
	if deadline, ok := f.NextDeadline(); !ok || !deadline.Equal(start.Add(265*time.Millisecond)) || f.Len() != 2 {
		t.Fatalf("deadline %v, ok %v, pending %d", deadline, ok, f.Len())
	}
	requireEventIDs(t, f.FlushExpired(start.Add(265*time.Millisecond)), "new")
	requireEventIDs(t, f.FlushAll(), "arrival")
}

func TestSensorPriorityEviction(t *testing.T) {
	s := NewSensor(SensorOptions{MaxBuffer: 5})
	for _, evt := range []models.RuntimeEvent{
		{ID: "low", Severity: models.SeverityLow},
		{ID: "first", Severity: models.SeverityInfo},
		{ID: "medium", Severity: models.SeverityMedium},
		{ID: "second"},
		{ID: "last", Severity: models.SeverityInfo},
		{ID: "rejected", Severity: models.SeverityMedium},
		{ID: "high1", Severity: models.SeverityHigh},
		{ID: "high2", Severity: models.SeverityHigh},
	} {
		s.Enqueue(evt)
	}
	if got := s.Status().EventsDropped; got != 3 {
		t.Fatalf("drops = %d, want one rejection and two evictions", got)
	}
	if len(s.UrgentNotify()) != 0 || s.HasPendingUrgent() {
		t.Fatal("non-critical event triggered urgent dispatch")
	}
	s.Enqueue(models.RuntimeEvent{ID: "critical", Severity: models.SeverityCritical})
	requireEventIDs(t, s.DrainEvents(), "critical", "low", "medium", "last", "high1", "high2")

	s = NewSensor(SensorOptions{MaxBuffer: 3})
	s.Enqueue(models.RuntimeEvent{ID: "low", Severity: models.SeverityLow})
	s.Enqueue(models.RuntimeEvent{ID: "medium", Severity: models.SeverityMedium})
	s.Enqueue(models.RuntimeEvent{ID: "high", Severity: models.SeverityHigh})
	s.Enqueue(models.RuntimeEvent{ID: "rejected", Severity: models.SeverityHigh})
	requireEventIDs(t, s.DrainEvents(), "low", "medium", "high")
	if got := s.Status().EventsDropped; got != 1 {
		t.Fatalf("drops = %d, want one rejection with no informational events", got)
	}
}

func TestSensorHighWaterNotify(t *testing.T) {
	s := NewSensor(SensorOptions{MaxBuffer: 5})
	s.Enqueue(models.RuntimeEvent{ID: "critical", Severity: models.SeverityCritical})
	for _, id := range []string{"a", "b", "c"} {
		s.Enqueue(models.RuntimeEvent{ID: id})
	}
	if s.HasHighWater() || len(s.HighWaterNotify()) != 0 {
		t.Fatal("critical queue counted toward the normal buffer threshold")
	}
	s.Enqueue(models.RuntimeEvent{ID: "d"})
	if !s.HasHighWater() || len(s.HighWaterNotify()) != 1 {
		t.Fatal("missing notification at four of five events")
	}
	s.Enqueue(models.RuntimeEvent{ID: "e"})
	if len(s.HighWaterNotify()) != 1 {
		t.Fatal("repeated notifications did not coalesce")
	}
	<-s.HighWaterNotify()
	s.Enqueue(models.RuntimeEvent{ID: "high", Severity: models.SeverityHigh})
	if !s.HasHighWater() || len(s.HighWaterNotify()) != 1 {
		t.Fatal("priority replacement did not signal a full buffer")
	}
	s.DrainEvents()
	if s.HasHighWater() {
		t.Fatal("stale notification kept drained buffer at high water")
	}
}

func TestSensorKernelDropsAndRateLimiting(t *testing.T) {
	s := NewSensor(SensorOptions{MaxBuffer: 1})
	s.Enqueue(models.RuntimeEvent{ID: "kept"})
	s.Enqueue(models.RuntimeEvent{ID: "dropped"})
	s.recordRateLimited(2)
	s.recordRateLimited(3)
	s.RecordDeliveryDropped(4)
	check := func(want int64) {
		t.Helper()
		st := s.Status()
		if st.EventsDropped != want || st.EventsRateLimited != 5 || st.DeliveryDropped != 4 {
			t.Fatalf("status = %+v, want %d capture drops, 5 rate limited, 4 delivery drops", st, want)
		}
	}
	check(1)
	kernel := int64(10)
	s.setKernelDropReader(func() int64 { return kernel })
	check(11)
	kernel = 20
	s.freezeKernelDropped()
	kernel = 50
	s.freezeKernelDropped()
	check(21)
	s.setKernelDropReader(func() int64 { return 3 })
	check(21)
	s.freezeKernelDropped()
	check(21)
}
