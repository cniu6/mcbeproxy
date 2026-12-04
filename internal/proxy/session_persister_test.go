package proxy

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"mcpeserverproxy/internal/session"
)

func TestSessionPersisterIsAsyncOrderedAndFlushes(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var order []string
	sp := newSessionPersister(func(s *session.Session) {
		<-release // a slow database write
		mu.Lock()
		order = append(order, s.ClientAddr)
		mu.Unlock()
	})

	start := time.Now()
	for _, addr := range []string{"a", "b", "c"} {
		sp.Enqueue(&session.Session{ClientAddr: addr})
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("Enqueue blocked on the database write")
	}
	close(release)
	if !sp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 3 || order[0] != "a" || order[1] != "b" || order[2] != "c" {
		t.Fatalf("persisted order = %v", order)
	}
}

func TestSessionPersisterStats(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	sp := newSessionPersisterWithQueue(func(s *session.Session) {
		if s.ClientAddr == "boom" {
			panic("db exploded")
		}
		<-release
	}, 2)

	// "a" occupies the writer (wait until it has been taken off the queue), "b"
	// and "c" fill the queue, "d" and "boom" spill to the overflow slice —
	// Enqueue never writes inline anymore. The writer is released shortly
	// after so the queued writes can return.
	sp.Enqueue(&session.Session{ClientAddr: "a"})
	deadline := time.Now().Add(2 * time.Second)
	for sp.Stats().QueueDepth != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	sp.Enqueue(&session.Session{ClientAddr: "b"})
	sp.Enqueue(&session.Session{ClientAddr: "c"})
	deadline = time.Now().Add(2 * time.Second)
	for sp.Stats().QueueDepth < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	go func() { time.Sleep(50 * time.Millisecond); once.Do(func() { close(release) }) }()
	sp.Enqueue(&session.Session{ClientAddr: "d"}) // queue full → overflow
	sp.Enqueue(&session.Session{ClientAddr: "boom"})
	if !sp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}

	st := sp.Stats()
	if st.Enqueued != 5 || st.Written != 4 || st.Panics != 1 || st.InlineWrites != 0 || st.Dropped != 0 || st.QueueDepth != 0 || st.QueueCapacity != 2 || st.Overflow != 0 {
		t.Fatalf("stats = %+v", st)
	}
	// The persister goroutine survived the panic and still writes.
	sp.Enqueue(&session.Session{ClientAddr: "after"})
	if !sp.Flush(2*time.Second) || sp.Stats().Written != 5 {
		t.Fatalf("persister stopped after a panic: %+v", sp.Stats())
	}
}

// TestSessionPersisterEnqueueNeverBlocksBeyondCapacity: with the writer
// stalled and both the channel and the (test-sized) overflow full, Enqueue
// still returns promptly — it drops the oldest overflow entry instead of
// blocking or writing inline.
func TestSessionPersisterEnqueueNeverBlocksBeyondCapacity(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var written []string
	sp := newSessionPersisterWithQueue(func(s *session.Session) {
		<-release
		mu.Lock()
		written = append(written, s.ClientAddr)
		mu.Unlock()
	}, 2)
	sp.overflowCap = 4

	// s00 is taken by the writer immediately and blocks inside persist on
	// release, leaving a deterministic empty channel for the rest.
	sp.Enqueue(&session.Session{ClientAddr: "s00"})
	deadline := time.Now().Add(2 * time.Second)
	for sp.Stats().QueueDepth != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	start := time.Now()
	const total = 12 // s00(writer) + s01,s02(channel) + s03..s06(overflow) + s07..s11(dropped-oldest)
	for i := 1; i < total; i++ {
		sp.Enqueue(&session.Session{ClientAddr: fmt.Sprintf("s%02d", i)})
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Enqueue blocked for %v with a stalled writer", elapsed)
	}

	// Writer holds s00; channel holds s01,s02; overflow cap 4 holds
	// s03..s06; s07..s11 each drop the oldest overflow entry.
	st := sp.Stats()
	if st.Enqueued != total {
		t.Fatalf("enqueued = %d, want %d", st.Enqueued, total)
	}
	if st.Overflow != 4 {
		t.Fatalf("overflow depth = %d, want 4", st.Overflow)
	}
	if st.Dropped != total-1-2-4 {
		t.Fatalf("dropped = %d, want %d", st.Dropped, total-1-2-4)
	}

	close(release)
	if !sp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	mu.Lock()
	defer mu.Unlock()
	// s00 (writer) + s01,s02 (channel) + surviving overflow s08..s11 = 7 writes;
	// s03..s07 were dropped oldest-first as s08..s11 arrived.
	want := []string{"s00", "s01", "s02", "s08", "s09", "s10", "s11"}
	if len(written) != len(want) {
		t.Fatalf("written = %v, want %v", written, want)
	}
	for i := range want {
		if written[i] != want[i] {
			t.Fatalf("written order = %v, want %v", written, want)
		}
	}
}

// TestSessionPersisterSingleProducerOrderPreserved: enqueues during a stall
// come out in enqueue order once the writer is released.
func TestSessionPersisterSingleProducerOrderPreserved(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var order []string
	sp := newSessionPersisterWithQueue(func(s *session.Session) {
		<-release
		mu.Lock()
		order = append(order, s.ClientAddr)
		mu.Unlock()
	}, 2)
	sp.overflowCap = 16

	const n = 10
	for i := 0; i < n; i++ {
		sp.Enqueue(&session.Session{ClientAddr: fmt.Sprintf("p%02d", i)})
	}
	close(release)
	if !sp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != n {
		t.Fatalf("persisted %d sessions, want %d", len(order), n)
	}
	for i := 0; i < n; i++ {
		if want := fmt.Sprintf("p%02d", i); order[i] != want {
			t.Fatalf("order[%d] = %q, want %q (full order %v)", i, order[i], want, order)
		}
	}
}

// TestSessionPersisterFlushConcurrentEnqueue: Flush racing with Enqueue must
// not deadlock — it either covers the in-flight enqueue or returns cleanly.
func TestSessionPersisterFlushConcurrentEnqueue(t *testing.T) {
	sp := newSessionPersister(func(s *session.Session) {})
	done := make(chan bool, 1)
	go func() { done <- sp.Flush(2 * time.Second) }()
	for i := 0; i < 50; i++ {
		sp.Enqueue(&session.Session{ClientAddr: fmt.Sprintf("c%02d", i)})
	}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("Flush returned false while writer was healthy")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Flush deadlocked with concurrent Enqueue")
	}
}
