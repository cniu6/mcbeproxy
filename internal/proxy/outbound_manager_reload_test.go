package proxy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/singboxcore"
)

func reloadTestOutbound(name, server string) *config.ProxyOutbound {
	return &config.ProxyOutbound{
		Name:     name,
		Type:     config.ProtocolShadowsocks,
		Server:   server,
		Port:     443,
		Enabled:  true,
		Method:   "aes-256-gcm",
		Password: "test",
	}
}

func reloadTestManager(t *testing.T, factory singboxcore.Factory) (*outboundManagerImpl, OutboundManager) {
	t.Helper()
	mgr := NewOutboundManagerWithSingboxFactory(nil, factory)
	impl, ok := mgr.(*outboundManagerImpl)
	if !ok {
		t.Fatalf("expected *outboundManagerImpl, got %T", mgr)
	}
	return impl, mgr
}

// Reload must not eagerly create outbounds for nodes that were never used;
// they stay lazy and are built on first use through the singleflight path.
func TestReloadKeepsUncachedNodesLazy(t *testing.T) {
	factory := &countingFactory{}
	impl, mgr := reloadTestManager(t, factory)
	defer mgr.Stop()

	for i := 0; i < 200; i++ {
		if err := mgr.AddOutbound(reloadTestOutbound(fmt.Sprintf("node-%03d", i), "n.example.com")); err != nil {
			t.Fatal(err)
		}
	}
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	if factory.udpCreateCount != 0 {
		t.Fatalf("Reload created %d outbounds for never-used nodes, want 0", factory.udpCreateCount)
	}
}

// A node that had a cached outbound and whose config changed is recreated
// exactly once by Reload; the old outbound is closed and only one live
// outbound remains for the node.
func TestReloadRecreatesChangedCachedNodeOnce(t *testing.T) {
	factory := &countingFactory{}
	impl, mgr := reloadTestManager(t, factory)
	defer mgr.Stop()

	if err := mgr.AddOutbound(reloadTestOutbound("n1", "a.example.com")); err != nil {
		t.Fatal(err)
	}
	cfg, _ := mgr.GetOutbound("n1")
	active, err := impl.getOrCreateSingboxOutbound(cfg)
	if err != nil {
		t.Fatal(err)
	}
	impl.releaseSingboxOutbound(active)
	old := factory.lastUDP
	if old == nil || factory.udpCreateCount != 1 {
		t.Fatalf("setup: expected 1 created outbound, got %d", factory.udpCreateCount)
	}

	if err := mgr.UpdateOutbound("n1", reloadTestOutbound("n1", "b.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	if factory.udpCreateCount != 2 {
		t.Fatalf("changed node should be recreated exactly once, total creates=%d", factory.udpCreateCount)
	}
	if old.closeCalls != 1 {
		t.Fatalf("old outbound closeCalls=%d, want 1", old.closeCalls)
	}

	impl.mu.RLock()
	live := impl.singboxOutbounds["n1"]
	impl.mu.RUnlock()
	if live == nil || live == singboxcore.UDPOutbound(old) {
		t.Fatalf("expected a fresh live outbound for n1, got %v", live)
	}

	// Pending mark cleared: a second Reload must not recreate again.
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	if factory.udpCreateCount != 2 {
		t.Fatalf("second Reload recreated the node again, total=%d", factory.udpCreateCount)
	}
}

// A config change on a node that never had a cached outbound must not make
// Reload create it eagerly.
func TestReloadConfigChangeOnUncachedNodeStaysLazy(t *testing.T) {
	factory := &countingFactory{}
	impl, mgr := reloadTestManager(t, factory)
	defer mgr.Stop()

	if err := mgr.AddOutbound(reloadTestOutbound("n2", "a.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.UpdateOutbound("n2", reloadTestOutbound("n2", "b.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	if factory.udpCreateCount != 0 {
		t.Fatalf("uncached node was eagerly created, total=%d", factory.udpCreateCount)
	}
}

// Concurrent first-use dials and Reload share the same singleflight creation,
// so a pending node is never built twice.
func TestReloadConcurrentFirstUseSharesCreation(t *testing.T) {
	factory := &countingFactory{}
	impl, mgr := reloadTestManager(t, factory)
	defer mgr.Stop()

	if err := mgr.AddOutbound(reloadTestOutbound("n3", "a.example.com")); err != nil {
		t.Fatal(err)
	}
	cfg, _ := mgr.GetOutbound("n3")
	active, err := impl.getOrCreateSingboxOutbound(cfg)
	if err != nil {
		t.Fatal(err)
	}
	impl.releaseSingboxOutbound(active)
	if err := mgr.UpdateOutbound("n3", reloadTestOutbound("n3", "b.example.com")); err != nil {
		t.Fatal(err)
	}

	const callers = 8
	var wg sync.WaitGroup
	errs := make(chan error, callers+1)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := mgr.GetOutbound("n3")
			a, err := impl.getOrCreateSingboxOutbound(c)
			if err == nil {
				impl.releaseSingboxOutbound(a)
			}
			errs <- err
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs <- impl.Reload()
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent create/reload error: %v", err)
		}
	}
	if factory.udpCreateCount != 2 {
		t.Fatalf("node built more than once: total creates=%d, want 2", factory.udpCreateCount)
	}
}

// A creation error for one pending node must not abort the others, and the
// failed node keeps its pending mark so the next Reload retries it.
func TestReloadCreationErrorDoesNotAbortOthers(t *testing.T) {
	var failBad atomic.Bool
	var mu sync.Mutex
	var created []string
	factory := singboxcore.FactoryFuncs{
		CreateUDPOutboundFunc: func(_ context.Context, cfg *config.ProxyOutbound) (singboxcore.UDPOutbound, error) {
			mu.Lock()
			created = append(created, cfg.Name)
			mu.Unlock()
			if cfg.Name == "bad" && failBad.Load() {
				return nil, errors.New("boom")
			}
			return &countingUDPOutbound{}, nil
		},
	}
	impl, mgr := reloadTestManager(t, factory)
	defer mgr.Stop()

	for _, name := range []string{"good", "bad"} {
		if err := mgr.AddOutbound(reloadTestOutbound(name, "a.example.com")); err != nil {
			t.Fatal(err)
		}
		cfg, _ := mgr.GetOutbound(name)
		active, err := impl.getOrCreateSingboxOutbound(cfg)
		if err != nil {
			t.Fatal(err)
		}
		impl.releaseSingboxOutbound(active)
		if err := mgr.UpdateOutbound(name, reloadTestOutbound(name, "b.example.com")); err != nil {
			t.Fatal(err)
		}
	}

	failBad.Store(true)
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := append([]string(nil), created...)
	mu.Unlock()
	// 2 initial creates + good recreate + bad failed attempt = 4 calls; the
	// bad node's failure must not have stopped the good node's recreation.
	if len(got) != 4 {
		t.Fatalf("expected 4 create calls, got %v", got)
	}
	var goodRecreated bool
	for i, n := range got {
		if n == "good" && i >= 2 {
			goodRecreated = true
		}
	}
	if !goodRecreated {
		t.Fatalf("good node was not recreated alongside bad's failure: %v", got)
	}
	if hs := mgr.GetHealthStatus("bad"); hs == nil || hs.Healthy {
		t.Fatalf("bad node should be marked unhealthy: %+v", hs)
	}
	if hs := mgr.GetHealthStatus("good"); hs == nil || !hs.Healthy {
		t.Fatalf("good node should be healthy: %+v", hs)
	}

	// Retry on the next Reload once the factory recovers.
	failBad.Store(false)
	if err := impl.Reload(); err != nil {
		t.Fatal(err)
	}
	if hs := mgr.GetHealthStatus("bad"); hs == nil || !hs.Healthy {
		t.Fatalf("bad node should recover on retry: %+v", hs)
	}
	impl.mu.RLock()
	_, badCached := impl.singboxOutbounds["bad"]
	impl.mu.RUnlock()
	if !badCached {
		t.Fatal("bad node was not recreated on retry")
	}
}
