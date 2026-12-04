package proxy

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"mcpeserverproxy/internal/singboxcore"

	"golang.org/x/sync/singleflight"
)

// pooledTCPDialerIdleTTL bounds how long an unreferenced pooled TCP dialer is
// kept before it is closed. It is a package variable so tests can shrink it.
var pooledTCPDialerIdleTTL = OutboundIdleTimeout

// pooledTCPDialerMaxEntries caps the number of live pool entries; the sweep
// evicts least-recently-used idle entries beyond this bound.
const pooledTCPDialerMaxEntries = 256

var errTCPDialerPoolClosed = errors.New("tcp dialer pool is closed")

// pooledTCPDialer is one shared sing-box TCP dialer plus its bookkeeping.
// A dialer may be handed to many concurrent TCP connections; refs counts the
// outstanding leases. retired marks entries invalidated by a config change;
// they close once the last reference is released.
type pooledTCPDialer struct {
	key      string
	node     string
	deps     []string
	dialer   singboxcore.Dialer
	refs     int
	lastUsed time.Time
	retired  bool
	closed   bool // pool already closed the underlying dialer
}

// tcpDialerPool caches singboxcore.Dialer instances so repeated TCP dials
// (NetherNet signaling, health checks, API network tests) do not pay a full
// proxy handshake per connection. It has its own mutex and must never be
// called while holding outboundManagerImpl.mu for anything slow: creation
// and Close run outside the pool lock.
type tcpDialerPool struct {
	mu       sync.Mutex
	entries  map[string]*pooledTCPDialer
	draining map[*pooledTCPDialer]struct{}
	group    singleflight.Group
	stopped  bool
}

func newTCPDialerPool() *tcpDialerPool {
	return &tcpDialerPool{
		entries:  make(map[string]*pooledTCPDialer),
		draining: make(map[*pooledTCPDialer]struct{}),
	}
}

// acquire returns a shared dialer for key plus a release function that must
// be called exactly once per acquired reference. create builds the dialer on
// a cache miss; it runs inside a per-key singleflight without any pool lock
// held, and its errors are never cached.
func (p *tcpDialerPool) acquire(ctx context.Context, key, node string, deps []string, create func(context.Context) (singboxcore.Dialer, error)) (singboxcore.Dialer, func(), error) {
	for attempt := 0; attempt < 3; attempt++ {
		dialer, entry, err := p.acquireOnce(ctx, key, node, deps, create)
		if err != nil {
			return nil, nil, err
		}
		if entry == nil {
			// Entry was retired between creation and retain; retry for a fresh one.
			continue
		}
		return dialer, p.releaser(entry), nil
	}
	return nil, nil, fmt.Errorf("tcp dialer pool: could not acquire %s", key)
}

func (p *tcpDialerPool) acquireOnce(ctx context.Context, key, node string, deps []string, create func(context.Context) (singboxcore.Dialer, error)) (singboxcore.Dialer, *pooledTCPDialer, error) {
	p.mu.Lock()
	if !p.stopped {
		if e := p.entries[key]; e != nil && !e.retired {
			e.refs++
			e.lastUsed = time.Now()
			p.mu.Unlock()
			return e.dialer, e, nil
		}
	}
	p.mu.Unlock()

	v, err, _ := p.group.Do(key, func() (interface{}, error) {
		p.mu.Lock()
		if e := p.entries[key]; e != nil && !e.retired {
			p.mu.Unlock()
			return e, nil
		}
		p.mu.Unlock()

		d, cerr := create(ctx)
		if cerr != nil {
			return nil, cerr
		}

		e := &pooledTCPDialer{key: key, node: node, deps: deps, dialer: d, lastUsed: time.Now()}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.stopped {
			return nil, errTCPDialerPoolClosed
		}
		if old := p.entries[key]; old != nil && !old.retired {
			// Another creator won the race; share its entry and drop ours.
			p.mu.Unlock()
			_ = d.Close()
			p.mu.Lock()
			return old, nil
		}
		p.entries[key] = e
		return e, nil
	})
	if err != nil {
		return nil, nil, err
	}
	e := v.(*pooledTCPDialer)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || e.retired {
		return nil, nil, nil
	}
	e.refs++
	e.lastUsed = time.Now()
	return e.dialer, e, nil
}

func (p *tcpDialerPool) releaser(e *pooledTCPDialer) func() {
	var once sync.Once
	return func() {
		once.Do(func() { p.release(e) })
	}
}

func (p *tcpDialerPool) release(e *pooledTCPDialer) {
	var closing singboxcore.Dialer
	p.mu.Lock()
	if e.refs > 0 {
		e.refs--
	}
	e.lastUsed = time.Now()
	if e.retired && e.refs <= 0 && !e.closed {
		e.closed = true
		if p.entries[e.key] == e {
			delete(p.entries, e.key)
		}
		delete(p.draining, e)
		closing = e.dialer
	}
	p.mu.Unlock()
	if closing != nil {
		_ = closing.Close()
	}
}

// retireNode marks every entry belonging to node or depending on it retired.
// Entries with no references close asynchronously; referenced ones close when
// their last lease is released. Safe to call with outboundManagerImpl.mu held:
// all dialer Close calls run in a separate goroutine.
func (p *tcpDialerPool) retireNode(name string) {
	var closing []singboxcore.Dialer
	p.mu.Lock()
	for key, e := range p.entries {
		if e.node == name || containsString(e.deps, name) {
			delete(p.entries, key)
			e.retired = true
			if e.refs <= 0 {
				if !e.closed {
					e.closed = true
					closing = append(closing, e.dialer)
				}
			} else {
				p.draining[e] = struct{}{}
			}
		}
	}
	p.mu.Unlock()
	closeDialersAsync(closing)
}

// retireDialer retires the pool entry wrapping dialer (dead-dialer recovery).
func (p *tcpDialerPool) retireDialer(d singboxcore.Dialer) {
	var closing []singboxcore.Dialer
	p.mu.Lock()
	for key, e := range p.entries {
		if e.dialer == d {
			delete(p.entries, key)
			e.retired = true
			if e.refs <= 0 {
				if !e.closed {
					e.closed = true
					closing = append(closing, e.dialer)
				}
			} else {
				p.draining[e] = struct{}{}
			}
		}
	}
	p.mu.Unlock()
	closeDialersAsync(closing)
}

// sweep closes unreferenced entries idle longer than ttl and enforces the
// entry cap by evicting least-recently-used idle entries. Closes run in a
// goroutine so callers may hold outboundManagerImpl.mu.
func (p *tcpDialerPool) sweep(now time.Time) {
	ttl := pooledTCPDialerIdleTTL
	var closing []singboxcore.Dialer
	p.mu.Lock()
	for key, e := range p.entries {
		if e.refs <= 0 && now.Sub(e.lastUsed) > ttl {
			delete(p.entries, key)
			e.retired = true
			if !e.closed {
				e.closed = true
				closing = append(closing, e.dialer)
			}
		}
	}
	if len(p.entries) > pooledTCPDialerMaxEntries {
		type idleEntry struct {
			key string
			at  time.Time
		}
		var idle []idleEntry
		for key, e := range p.entries {
			if e.refs <= 0 {
				idle = append(idle, idleEntry{key: key, at: e.lastUsed})
			}
		}
		sort.Slice(idle, func(i, j int) bool { return idle[i].at.Before(idle[j].at) })
		for len(p.entries) > pooledTCPDialerMaxEntries && len(idle) > 0 {
			key := idle[0].key
			idle = idle[1:]
			if e := p.entries[key]; e != nil && e.refs <= 0 {
				delete(p.entries, key)
				e.retired = true
				if !e.closed {
					e.closed = true
					closing = append(closing, e.dialer)
				}
			}
		}
	}
	p.mu.Unlock()
	closeDialersAsync(closing)
}

// closeAll marks the pool stopped and closes every dialer, including entries
// still referenced. Runs its Close calls in a goroutine so it is safe under
// outboundManagerImpl.mu.
func (p *tcpDialerPool) closeAll() {
	var closing []singboxcore.Dialer
	p.mu.Lock()
	p.stopped = true
	for _, e := range p.entries {
		if !e.closed {
			e.closed = true
			closing = append(closing, e.dialer)
		}
	}
	for e := range p.draining {
		if !e.closed {
			e.closed = true
			closing = append(closing, e.dialer)
		}
	}
	p.entries = make(map[string]*pooledTCPDialer)
	p.draining = make(map[*pooledTCPDialer]struct{})
	p.mu.Unlock()
	closeDialersAsync(closing)
}

func closeDialersAsync(dialers []singboxcore.Dialer) {
	if len(dialers) == 0 {
		return
	}
	go func() {
		for _, d := range dialers {
			_ = d.Close()
		}
	}()
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
