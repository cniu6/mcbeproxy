package proxy

import (
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"mcpeserverproxy/internal/config"
)

// startSinkTCP accepts and holds connections without reading or writing, so
// the measured heap is the proxy's own idle cost only (a real target would
// add its own per-connection buffers on top).
func startSinkTCP(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sink listen: %v", err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	}
}

// TestProxyPortIdleConnectionCost measures the steady-state memory and
// goroutine cost of N idle SOCKS5 connections held open through a plain
// proxy-port listener (loopback target, no traffic). It guards the relay
// buffer design: idle connections must not each pin two 32 KiB copy buffers.
func TestProxyPortIdleConnectionCost(t *testing.T) {
	sink, stopSink := startSinkTCP(t)
	defer stopSink()
	cfg := newTestProxyPortConfig("idle-cost", "")
	cfg.Type = config.ProxyPortTypeSocks5
	l, proxyAddr := startUserPort(t, cfg)
	_ = l

	const N = 2000
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	gBefore := runtime.NumGoroutine()

	conns := make([]net.Conn, 0, N)
	for i := 0; i < N; i++ {
		code, c := socks5Connect(t, proxyAddr, "", "", sink)
		if code != 0 || c == nil {
			t.Fatalf("socks5 connect %d failed: code=%d", i, code)
		}
		conns = append(conns, c)
	}
	// Let every relay goroutine run until it parks on its idle read before
	// measuring; a single Gosched leaves most of them unscheduled.
	time.Sleep(500 * time.Millisecond)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	gAfter := runtime.NumGoroutine()

	heapPer := float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / N
	gPer := float64(gAfter-gBefore) / N
	t.Logf("idle proxy-port conns: n=%d heap/conn=%.0fB goroutines/conn=%.2f (goroutines %d->%d)",
		N, heapPer, gPer, gBefore, gAfter)
	if heapPer > 40*1024 {
		t.Errorf("idle proxy-port connection costs %.0f B of heap, want <= 40960: relay copy buffers must not stay pinned while a connection is idle", heapPer)
	}
	for _, c := range conns {
		c.Close()
	}
}
