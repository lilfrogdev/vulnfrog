package mcp

import (
	"sync"
	"sync/atomic"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	defaultMaxStreamsPerPrincipal = 8
	defaultMaxStreamsPerWorkspace = 64
	defaultMaxStreamsPerServer    = 256
)

type brokerKey struct {
	workspaceID string
	kind        string
}

type streamLimitError struct {
	Limit string
	Max   int
}

type streamSubscription struct {
	broker       *signalBroker
	key          brokerKey
	principalKey string
	notify       chan struct{}
	released     atomic.Bool
}

func (s *streamSubscription) C() <-chan struct{} { return s.notify }

func (s *streamSubscription) Release() {
	if !s.released.CompareAndSwap(false, true) {
		return
	}
	b := s.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	subs := b.subs[s.key]
	if _, ok := subs[s]; !ok {
		return
	}
	delete(subs, s)
	if len(subs) == 0 {
		delete(b.subs, s.key)
	}
	b.total--
	if n := b.byWorkspace[s.key.workspaceID] - 1; n <= 0 {
		delete(b.byWorkspace, s.key.workspaceID)
	} else {
		b.byWorkspace[s.key.workspaceID] = n
	}
	if n := b.byPrincipal[s.principalKey] - 1; n <= 0 {
		delete(b.byPrincipal, s.principalKey)
	} else {
		b.byPrincipal[s.principalKey] = n
	}
}

type signalBroker struct {
	mu           sync.RWMutex
	maxPrincipal int
	maxWorkspace int
	maxServer    int
	total        int
	byWorkspace  map[string]int
	byPrincipal  map[string]int
	subs         map[brokerKey]map[*streamSubscription]struct{}
}

func newSignalBroker(maxPrincipal, maxWorkspace, maxServer int) *signalBroker {
	return &signalBroker{
		maxPrincipal: maxPrincipal,
		maxWorkspace: maxWorkspace,
		maxServer:    maxServer,
		byWorkspace:  map[string]int{},
		byPrincipal:  map[string]int{},
		subs:         map[brokerKey]map[*streamSubscription]struct{}{},
	}
}

func (b *signalBroker) Subscribe(workspaceID, kind, principalKey string) (*streamSubscription, *streamLimitError) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.byPrincipal[principalKey] >= b.maxPrincipal {
		return nil, &streamLimitError{Limit: "principal", Max: b.maxPrincipal}
	}
	if b.byWorkspace[workspaceID] >= b.maxWorkspace {
		return nil, &streamLimitError{Limit: "workspace", Max: b.maxWorkspace}
	}
	if b.total >= b.maxServer {
		return nil, &streamLimitError{Limit: "server", Max: b.maxServer}
	}
	key := brokerKey{workspaceID: workspaceID, kind: kind}
	sub := &streamSubscription{
		broker:       b,
		key:          key,
		principalKey: principalKey,
		notify:       make(chan struct{}, 1),
	}
	subs := b.subs[key]
	if subs == nil {
		subs = map[*streamSubscription]struct{}{}
		b.subs[key] = subs
	}
	subs[sub] = struct{}{}
	b.total++
	b.byWorkspace[workspaceID]++
	b.byPrincipal[principalKey]++
	return sub, nil
}

func (b *signalBroker) Notify(n store.SignalNotification) {
	if b == nil {
		return
	}
	b.mu.RLock()
	for sub := range b.subs[brokerKey{workspaceID: n.WorkspaceID, kind: n.Kind}] {
		select {
		case sub.notify <- struct{}{}:
		default:
		}
	}
	b.mu.RUnlock()
}

func (b *signalBroker) ActiveCount() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.total
}

func (b *signalBroker) Counts() (total, workspaces, principals int) {
	if b == nil {
		return 0, 0, 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.total, len(b.byWorkspace), len(b.byPrincipal)
}
