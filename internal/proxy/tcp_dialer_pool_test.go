package proxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/singboxcore"
)

// fakeTCPDialer is a singboxcore.Dialer that returns in-memory conns.
type fakeTCPDialer struct {
	mu      sync.Mutex
	closed  bool
	dialErr error
	dials   int
	onClose func()
}

func (d *fakeTCPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dials++
	err := d.dialErr
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &fakeNetConn{Conn: c1}, nil
}

func (d *fakeTCPDialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	onClose := d.onClose
	d.mu.Unlock()
	if onClose != nil {
		onClose()
	}
	return nil
}

func (d *fakeTCPDialer) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// fakeNetConn wraps net.Conn; Close on one end of net.Pipe is enough.
type fakeNetConn struct{ net.Conn }

// countingDialerFactory counts CreateDialer/Close and hands out scripted dialers.
type countingDialerFactory struct {
	mu        sync.Mutex
	creates   int
	dialers   []*fakeTCPDialer
	createErr error
	block     chan struct{} // when non-nil, CreateDialer waits on it
	nextDial  func() *fakeTCPDialer
}

func (f *countingDialerFactory) CreateUDPOutbound(context.Context, *config.ProxyOutbound) (singboxcore.UDPOutbound, error) {
	return nil, errors.New("not implemented")
}

func (f *countingDialerFactory) CreateDialer(ctx context.Context, cfg *config.ProxyOutbound) (singboxcore.Dialer, error) {
	f.mu.Lock()
	f.creates++
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	var d *fakeTCPDialer
	if f.nextDial != nil {
		d = f.nextDial()
	} else {
		d = &fakeTCPDialer{}
	}
	f.mu.Lock()
	f.dialers = append(f.dialers, d)
	f.mu.Unlock()
	return d, nil
}

func (f *countingDialerFactory) createCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates
}

func (f *countingDialerFactory) allDialers() []*fakeTCPDialer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*fakeTCPDialer, len(f.dialers))
	copy(out, f.dialers)
	return out
}

func newPooledTestManager(t *testing.T, factory singboxcore.Factory, outbounds map[string]*config.ProxyOutbound) *outboundManagerImpl {
	t.Helper()
	mgr := NewOutboundManagerWithSingboxFactory(nil, factory)
	impl := mgr.(*outboundManagerImpl)
	impl.mu.Lock()
	for name, cfg := range outbounds {
		impl.outbounds[name] = cfg
	}
	impl.mu.Unlock()
	return impl
}

func testOutbound(name string) *config.ProxyOutbound {
	return &config.ProxyOutbound{
		Name:   name,
		Type:   config.ProtocolHysteria2,
		Server: "127.0.0.1",
		Port:   443,
		TLS:    true,
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPDialerPool_ConcurrentDialsShareOneDialer(t *testing.T) {
	factory := &countingDialerFactory{}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()

	const n = 50
	var wg sync.WaitGroup
	errs := make(chan error, n)
	conns := make(chan net.Conn, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
			if err != nil {
				errs <- err
				return
			}
			conns <- conn
		}()
	}
	wg.Wait()
	close(errs)
	close(conns)
	for err := range errs {
		t.Fatalf("dial failed: %v", err)
	}
	for conn := range conns {
		_ = conn.Close()
	}

	if got := factory.createCount(); got != 1 {
		t.Fatalf("expected 1 CreateDialer, got %d", got)
	}
	for _, d := range factory.allDialers() {
		if d.isClosed() {
			t.Fatal("dialer closed while connections were released")
		}
	}
}

func TestTCPDialerPool_IdleEvictionAfterTTL(t *testing.T) {
	old := pooledTCPDialerIdleTTL
	pooledTCPDialerIdleTTL = 60 * time.Millisecond
	defer func() { pooledTCPDialerIdleTTL = old }()

	factory := &countingDialerFactory{}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()

	conn, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	_ = conn.Close()

	time.Sleep(120 * time.Millisecond)
	mgr.tcpDialers.sweep(time.Now())
	waitForCondition(t, 2*time.Second, "dialer close after idle TTL", func() bool {
		for _, d := range factory.allDialers() {
			if !d.isClosed() {
				return false
			}
		}
		return len(factory.allDialers()) > 0
	})

	// Next dial creates a fresh dialer.
	conn2, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
	if err != nil {
		t.Fatalf("second dial failed: %v", err)
	}
	_ = conn2.Close()
	if got := factory.createCount(); got != 2 {
		t.Fatalf("expected 2 CreateDialer after eviction, got %d", got)
	}
}

func TestTCPDialerPool_ConfigChangeNewDialerOldClosesAfterLastConn(t *testing.T) {
	factory := &countingDialerFactory{}
	cfgV1 := testOutbound("n1")
	cfgV1.Server = "10.0.0.1"
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": cfgV1})
	defer mgr.Stop()

	conn1, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
	if err != nil {
		t.Fatalf("dial1 failed: %v", err)
	}

	// Simulate config update: replace config and retire the node.
	cfgV2 := testOutbound("n1")
	cfgV2.Server = "10.0.0.2"
	mgr.mu.Lock()
	mgr.outbounds["n1"] = cfgV2
	mgr.retireSingboxOutboundLocked("n1")
	mgr.mu.Unlock()

	conn2, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
	if err != nil {
		t.Fatalf("dial2 failed: %v", err)
	}
	if got := factory.createCount(); got != 2 {
		t.Fatalf("expected 2 CreateDialer after config change, got %d", got)
	}

	dialers := factory.allDialers()
	// conn1 still open: old dialer must NOT be closed yet.
	time.Sleep(50 * time.Millisecond)
	if dialers[0].isClosed() {
		t.Fatal("old dialer closed while its connection was still open")
	}
	_ = conn1.Close()
	waitForCondition(t, 2*time.Second, "old dialer close after last conn", func() bool {
		return dialers[0].isClosed()
	})
	if dialers[1].isClosed() {
		t.Fatal("new dialer closed unexpectedly")
	}
	_ = conn2.Close()
}

func TestTCPDialerPool_ChainSpecIncludesHopDeps(t *testing.T) {
	factory := &countingDialerFactory{}
	hop1 := testOutbound("hop1")
	hop2 := testOutbound("hop2")
	chainCfg := &config.ProxyOutbound{
		Name:  "chainA",
		Type:  config.ProtocolChain,
		Chain: []string{"hop1", "hop2"},
	}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{
		"hop1":   hop1,
		"hop2":   hop2,
		"chainA": chainCfg,
	})
	defer mgr.Stop()

	key1, node, deps, ok := mgr.tcpDialerSpec(chainCfg)
	if !ok {
		t.Fatal("chain spec should resolve")
	}
	if node != "chainA" {
		t.Fatalf("node = %q, want chainA", node)
	}
	if !containsString(deps, "hop1") || !containsString(deps, "hop2") {
		t.Fatalf("deps missing hops: %v", deps)
	}

	// A hop config change must change the pool key.
	hop1V2 := testOutbound("hop1")
	hop1V2.Server = "10.9.9.9"
	mgr.mu.Lock()
	mgr.outbounds["hop1"] = hop1V2
	mgr.mu.Unlock()
	key2, _, _, ok2 := mgr.tcpDialerSpec(chainCfg)
	if !ok2 {
		t.Fatal("chain spec should still resolve after hop edit")
	}
	if key1 == key2 {
		t.Fatal("hop config change must produce a different pool key")
	}
}

func TestTCPDialerPool_RetireNodeByDep(t *testing.T) {
	pool := newTCPDialerPool()
	defer pool.closeAll()

	create := func(context.Context) (singboxcore.Dialer, error) { return &fakeTCPDialer{}, nil }
	d1, rel1, err := pool.acquire(context.Background(), "k1", "chainA", []string{"hop1", "hop2"}, create)
	if err != nil {
		t.Fatalf("acquire failed: %v", err)
	}
	d2, rel2, err := pool.acquire(context.Background(), "k2", "other", nil, create)
	if err != nil {
		t.Fatalf("acquire2 failed: %v", err)
	}
	fd1 := d1.(*fakeTCPDialer)
	fd2 := d2.(*fakeTCPDialer)

	// Retire hop1: only the dependent entry is retired.
	pool.retireNode("hop1")
	rel1()
	waitForCondition(t, 2*time.Second, "dependent dialer closed after dep retire", func() bool {
		return fd1.isClosed()
	})
	if fd2.isClosed() {
		t.Fatal("unrelated dialer must survive dep retirement")
	}
	rel2()
}

func TestTCPDialerPool_StopClosesAll(t *testing.T) {
	factory := &countingDialerFactory{}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{
		"n1": testOutbound("n1"),
		"n2": testOutbound("n2"),
	})

	for _, name := range []string{"n1", "n2"} {
		conn, err := mgr.DialTCPContext(context.Background(), name, "example.com:443")
		if err != nil {
			t.Fatalf("dial %s failed: %v", name, err)
		}
		_ = conn.Close()
	}
	if got := factory.createCount(); got != 2 {
		t.Fatalf("expected 2 creates, got %d", got)
	}

	if err := mgr.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	waitForCondition(t, 2*time.Second, "all dialers closed on Stop", func() bool {
		for _, d := range factory.allDialers() {
			if !d.isClosed() {
				return false
			}
		}
		return true
	})
}

func TestTCPDialerPool_DeadDialerRetry(t *testing.T) {
	var attempt int32
	factory := &countingDialerFactory{
		nextDial: func() *fakeTCPDialer {
			if atomic.AddInt32(&attempt, 1) == 1 {
				return &fakeTCPDialer{dialErr: net.ErrClosed}
			}
			return &fakeTCPDialer{}
		},
	}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()

	conn, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
	if err != nil {
		t.Fatalf("dial should succeed after dead-dialer retry: %v", err)
	}
	_ = conn.Close()
	if got := factory.createCount(); got != 2 {
		t.Fatalf("expected 2 creates (dead + fresh), got %d", got)
	}
}

func TestTCPDialerPool_CreateErrorNotCached(t *testing.T) {
	factory := &countingDialerFactory{createErr: errors.New("boom")}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()

	for i := 0; i < 3; i++ {
		_, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
		if err == nil {
			t.Fatal("expected dial error")
		}
	}
	if got := factory.createCount(); got != 3 {
		t.Fatalf("creation errors must not be cached; expected 3 creates, got %d", got)
	}
}

func TestTCPDialerPool_BlockingFactoryDoesNotBlockManager(t *testing.T) {
	block := make(chan struct{})
	factory := &countingDialerFactory{block: block}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(block) }) }
	defer unblock()

	dialDone := make(chan struct{})
	go func() {
		defer close(dialDone)
		conn, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
		if err == nil {
			_ = conn.Close()
		}
	}()

	// Give the dialer creation a moment to block inside the factory.
	time.Sleep(50 * time.Millisecond)

	listDone := make(chan struct{})
	go func() {
		defer close(listDone)
		_ = mgr.ListOutbounds()
	}()
	select {
	case <-listDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ListOutbounds blocked while dialer factory was creating")
	}
	unblock()
	<-dialDone
}

func TestTCPDialerPool_DestinationErrorDoesNotEvict(t *testing.T) {
	factory := &countingDialerFactory{
		nextDial: func() *fakeTCPDialer {
			return &fakeTCPDialer{dialErr: errors.New("connection refused")}
		},
	}
	mgr := newPooledTestManager(t, factory, map[string]*config.ProxyOutbound{"n1": testOutbound("n1")})
	defer mgr.Stop()

	for i := 0; i < 3; i++ {
		_, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
		if err == nil {
			t.Fatal("expected dial error")
		}
	}
	// Destination failures must reuse the pooled dialer: only 1 create.
	if got := factory.createCount(); got != 1 {
		t.Fatalf("destination errors must not evict the dialer; expected 1 create, got %d", got)
	}
}

// Benchmarks for the pool acquire/release path.

func benchmarkPoolAcquireRelease(b *testing.B, parallel bool) {
	factory := &countingDialerFactory{}
	mgr := NewOutboundManagerWithSingboxFactory(nil, factory).(*outboundManagerImpl)
	mgr.mu.Lock()
	mgr.outbounds["n1"] = testOutbound("n1")
	mgr.mu.Unlock()
	b.Cleanup(func() { _ = mgr.Stop() })

	worker := func() {
		conn, err := mgr.DialTCPContext(context.Background(), "n1", "example.com:443")
		if err != nil {
			b.Error(err)
			return
		}
		_ = conn.Close()
	}
	if !parallel {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			worker()
		}
		return
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			worker()
		}
	})
}

func BenchmarkTCPDialerPoolAcquireRelease(b *testing.B) {
	benchmarkPoolAcquireRelease(b, false)
}

func BenchmarkTCPDialerPoolAcquireReleaseParallel(b *testing.B) {
	benchmarkPoolAcquireRelease(b, true)
}
