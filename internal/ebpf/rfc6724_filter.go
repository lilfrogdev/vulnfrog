package ebpf

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	passwdCoalesceWindow     = 5 * time.Second
	passwdCoalesceMaxEntries = 256
	rfc6724MaxPending        = 128
	rfc6724Holdback          = 250 * time.Millisecond
	rfc6724BurstSpread       = 50 * time.Millisecond
)

type passwdOpenKey struct{ uid, pid uint32 }

type observation struct {
	observedAt time.Time
	seq        uint64
}

// Break clock ties by arrival order, independent of map iteration.
func (o observation) before(other observation) bool {
	return o.observedAt.Before(other.observedAt) || o.observedAt.Equal(other.observedAt) && o.seq < other.seq
}

type passwdOpenCoalescer struct {
	window     time.Duration
	maxEntries int
	seq        uint64
	allowed    map[passwdOpenKey]observation
}

func newPasswdOpenCoalescer(window time.Duration, maxEntries int) *passwdOpenCoalescer {
	return &passwdOpenCoalescer{window: window, maxEntries: maxEntries, allowed: make(map[passwdOpenKey]observation)}
}

func (c *passwdOpenCoalescer) allow(uid, pid uint32, now time.Time) bool {
	if c.maxEntries <= 0 {
		return true
	}
	key := passwdOpenKey{uid, pid}
	if last, ok := c.allowed[key]; ok && now.Sub(last.observedAt) < c.window {
		return false
	}
	if len(c.allowed) >= c.maxEntries {
		var oldest passwdOpenKey
		var first observation
		for k, last := range c.allowed {
			if now.Sub(last.observedAt) >= c.window {
				delete(c.allowed, k)
			} else if first.seq == 0 || last.before(first) {
				oldest, first = k, last
			}
		}
		if len(c.allowed) >= c.maxEntries {
			delete(c.allowed, oldest)
		}
	}
	c.seq++
	c.allowed[key] = observation{now, c.seq}
	return true
}

func isRFC6724ProbeCandidate(evt *models.RuntimeEvent, hostResolvers []string) bool {
	if evt == nil || evt.Kind != models.RuntimeKindNetConnect || evt.DestPort != 53 || evt.PID == 0 || !IsPublicIP(evt.DestIP) {
		return false
	}
	v := newEvalView(evt)
	if isNetworkCorroborated(&v) {
		return false
	}
	for _, name := range binaryNames(evt) {
		_, tunnel := dnsTunnelBinaries[name]
		_, daemon := suspiciousOutboundDaemons[name]
		_, exploit := exploitLoopBinaries[name]
		if tunnel || daemon || exploit || name == "ruby" || isPythonInterpreterName(name) || isPerlInterpreterName(name) {
			return false
		}
	}
	if v.isOffensiveTooling() || v.isReverseShell() || v.isContainerEscape() || v.isCryptoMiner() || v.isSuspiciousOutbound() {
		return false
	}
	if !isUntrustedMaliciousExe(evt) && !isSuspiciousDeletedExe(evt) && v.hasAnyBinary(trustedDNSResolvers) {
		return false
	}
	ip, _ := netip.ParseAddr(strings.TrimSpace(evt.DestIP))
	for _, raw := range hostResolvers {
		if resolver, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && resolver.Unmap() == ip.Unmap() {
			return false
		}
	}
	return true
}

type rfc6724Probe struct {
	observation
	evt models.RuntimeEvent
	ip  netip.Addr
}

type rfc6724ProbeFilter struct {
	holdback, burstSpread    time.Duration
	maxPending, totalPending int
	seq                      uint64
	pending                  map[uint32][]*rfc6724Probe
}

func newRFC6724ProbeFilter(holdback, burstSpread time.Duration, maxPending int) *rfc6724ProbeFilter {
	return &rfc6724ProbeFilter{
		holdback: holdback, burstSpread: burstSpread, maxPending: maxPending,
		pending: make(map[uint32][]*rfc6724Probe),
	}
}

func (f *rfc6724ProbeFilter) AddPort53(evt models.RuntimeEvent, now time.Time) []models.RuntimeEvent {
	evicted := f.FlushExpired(now)
	ip, err := netip.ParseAddr(strings.TrimSpace(evt.DestIP))
	if err != nil || f.maxPending <= 0 {
		return append(evicted, evt)
	}
	if f.totalPending >= f.maxPending {
		evicted = append(evicted, f.pop(f.oldest()))
	}
	f.seq++
	p := &rfc6724Probe{observation: observation{now, f.seq}, evt: evt, ip: ip.Unmap()}
	entries := f.pending[evt.PID]
	i := len(entries)
	for i > 0 && p.before(entries[i-1].observation) {
		i--
	}
	f.pending[evt.PID] = slices.Insert(entries, i, p)
	f.totalPending++
	return evicted
}

func (f *rfc6724ProbeFilter) ObserveNon53Connect(pid uint32, destIP string, destPort uint16, now time.Time) int {
	entries := f.pending[pid]
	if pid == 0 || destPort == 0 || destPort == 53 || len(entries) < 2 || !IsPublicIP(destIP) {
		return 0
	}
	ip, _ := netip.ParseAddr(strings.TrimSpace(destIP))
	target := ip.Unmap()
	var match *rfc6724Probe
	for i := len(entries) - 1; i >= 0; i-- {
		p := entries[i]
		if age := now.Sub(p.observedAt); p.ip == target && age >= 0 && age <= f.holdback {
			match = p
			break
		}
	}
	if match == nil {
		return 0
	}
	inBurst := func(p *rfc6724Probe) bool {
		age := now.Sub(p.observedAt)
		return age >= 0 && age <= f.holdback && p.observedAt.Sub(match.observedAt).Abs() <= f.burstSpread
	}
	// The match supplies one IP. A second distinct IP is required before cancelling any probe.
	if !slices.ContainsFunc(entries, func(p *rfc6724Probe) bool { return p.ip != target && inBurst(p) }) {
		return 0
	}
	kept := slices.DeleteFunc(entries, inBurst)
	cancelled := len(entries) - len(kept)
	f.updatePending(pid, kept)
	return cancelled
}

func (f *rfc6724ProbeFilter) updatePending(pid uint32, entries []*rfc6724Probe) {
	f.totalPending -= len(f.pending[pid]) - len(entries)
	if len(entries) == 0 {
		delete(f.pending, pid)
	} else {
		f.pending[pid] = entries
	}
}

func (f *rfc6724ProbeFilter) oldest() *rfc6724Probe {
	var first *rfc6724Probe
	for _, entries := range f.pending {
		if first == nil || entries[0].before(first.observation) {
			first = entries[0]
		}
	}
	return first
}

func (f *rfc6724ProbeFilter) pop(p *rfc6724Probe) models.RuntimeEvent {
	entries := f.pending[p.evt.PID]
	entries[0] = nil
	f.updatePending(p.evt.PID, entries[1:])
	return p.evt
}

func (f *rfc6724ProbeFilter) FlushExpired(now time.Time) []models.RuntimeEvent {
	var out []models.RuntimeEvent
	for p := f.oldest(); p != nil && now.Sub(p.observedAt) >= f.holdback; p = f.oldest() {
		out = append(out, f.pop(p))
	}
	return out
}

func (f *rfc6724ProbeFilter) FlushAll() []models.RuntimeEvent {
	var out []models.RuntimeEvent
	for f.totalPending > 0 {
		out = append(out, f.pop(f.oldest()))
	}
	return out
}

func (f *rfc6724ProbeFilter) Len() int {
	return f.totalPending
}

func (f *rfc6724ProbeFilter) NextDeadline() (time.Time, bool) {
	if p := f.oldest(); p != nil {
		return p.observedAt.Add(f.holdback), true
	}
	return time.Time{}, false
}
