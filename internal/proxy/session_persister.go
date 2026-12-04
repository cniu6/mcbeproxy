package proxy

import (
	"sync"
	"sync/atomic"
	"time"

	"mcpeserverproxy/internal/logger"
	"mcpeserverproxy/internal/session"
)

// sessionPersisterQueue bounds sessions waiting in the fast-path channel.
const sessionPersisterQueue = 4096

// sessionPersisterOverflowCap bounds sessions spilled to the overflow slice
// while the channel is full; beyond it the OLDEST overflow entries are
// dropped (counted) rather than blocking or writing inline on the caller.
const sessionPersisterOverflowCap = 262144

// sessionPersisterFullLogEvery rate-limits the overflow-full warning.
const sessionPersisterFullLogEvery = 5 * time.Second

// sessionPersister writes ended sessions to the database on one background
// goroutine. A session ends from inside packet loops (a client's RakNet
// disconnect is handled on the raw_udp receive loop), and persisting there —
// several SQLite writes with retry sleeps — froze every other player on that
// server. One writer keeps writes serialized and avoids concurrent writers.
//
// Enqueue never blocks and never writes inline: the buffered channel is the
// fast path; when it is full the job appends to a mutex-protected overflow
// slice (bounded, oldest dropped past the cap). The single writer drains the
// channel first, then the overflow.
type sessionPersister struct {
	jobs    chan sessionPersistJob
	persist func(*session.Session)
	wake    chan struct{}

	enqueued     atomic.Int64 // sequence number of the last enqueued job
	written      atomic.Int64
	completed    atomic.Int64 // sequence number of the last written-or-dropped job
	inlineWrites atomic.Int64 // always 0 now: kept for SessionPersisterStats compatibility
	panics       atomic.Int64
	dropped      atomic.Int64
	lastFullLog  atomic.Int64

	mu           sync.Mutex
	overflow     []sessionPersistJob
	overflowHead int
	overflowCap  int
}

// SessionPersisterStats reports the session persistence pipeline, so a
// saturated database (deep queues, drops) is visible before it turns into
// packet-loop stalls.
type SessionPersisterStats struct {
	Enqueued      int64 `json:"enqueued"`
	Written       int64 `json:"written"`
	InlineWrites  int64 `json:"inline_writes"`
	Panics        int64 `json:"panics"`
	Dropped       int64 `json:"dropped"`
	QueueDepth    int   `json:"queue_depth"`
	QueueCapacity int   `json:"queue_capacity"`
	Overflow      int   `json:"overflow"`
}

type sessionPersistJob struct {
	sess *session.Session
}

func newSessionPersister(persist func(*session.Session)) *sessionPersister {
	return newSessionPersisterWithQueue(persist, sessionPersisterQueue)
}

func newSessionPersisterWithQueue(persist func(*session.Session), queue int) *sessionPersister {
	sp := &sessionPersister{
		jobs:        make(chan sessionPersistJob, queue),
		persist:     persist,
		wake:        make(chan struct{}, 1),
		overflowCap: sessionPersisterOverflowCap,
	}
	go sp.run()
	return sp
}

// run is the single writer: it drains the channel first, then the overflow,
// and blocks only when both are empty.
func (sp *sessionPersister) run() {
	for {
		select {
		case job, ok := <-sp.jobs:
			if !ok {
				sp.drainOverflowAndExit()
				return
			}
			sp.handle(job)
			continue
		default:
		}
		if job, ok := sp.popOverflow(); ok {
			sp.handle(job)
			continue
		}
		select {
		case job, ok := <-sp.jobs:
			if !ok {
				sp.drainOverflowAndExit()
				return
			}
			sp.handle(job)
		case <-sp.wake:
		}
	}
}

// drainOverflowAndExit finishes whatever spilled to the overflow after the
// jobs channel was closed, then lets the writer exit.
func (sp *sessionPersister) drainOverflowAndExit() {
	for {
		job, ok := sp.popOverflow()
		if !ok {
			return
		}
		sp.handle(job)
	}
}

func (sp *sessionPersister) handle(job sessionPersistJob) {
	sp.write(job.sess)
	sp.completed.Add(1)
}

// write persists one session; a panic in the database layer is counted and
// logged instead of killing the persister goroutine (and every later write).
func (sp *sessionPersister) write(sess *session.Session) {
	defer func() {
		if r := recover(); r != nil {
			sp.panics.Add(1)
			logger.Error("Session persist panicked (session %s dropped): %v", sess.ClientAddr, r)
		}
	}()
	sp.persist(sess)
	sp.written.Add(1)
}

// Enqueue schedules sess for persistence without ever blocking the caller
// and without writing inline. If the channel is full the job moves to the
// bounded overflow slice; past its cap the oldest overflow entries are
// dropped (counted, rate-limited logged).
func (sp *sessionPersister) Enqueue(sess *session.Session) {
	sp.enqueued.Add(1)
	job := sessionPersistJob{sess: sess}
	select {
	case sp.jobs <- job:
		return
	default:
	}
	sp.pushOverflow(job)
}

func (sp *sessionPersister) pushOverflow(job sessionPersistJob) {
	sp.mu.Lock()
	if sp.overflowHead > 0 && sp.overflowHead == len(sp.overflow) {
		sp.overflow = sp.overflow[:0]
		sp.overflowHead = 0
	}
	if len(sp.overflow)-sp.overflowHead >= sp.overflowCap {
		sp.overflow[sp.overflowHead] = sessionPersistJob{}
		sp.overflowHead++
		sp.dropped.Add(1)
		// Dropped counts as completed for Flush: it will never be written.
		sp.completed.Add(1)
		now := time.Now().UnixNano()
		if last := sp.lastFullLog.Load(); now-last >= int64(sessionPersisterFullLogEvery) && sp.lastFullLog.CompareAndSwap(last, now) {
			logger.Warn("Session persist overflow full (%d); dropping oldest queued session — database too slow?", sp.overflowCap)
		}
	}
	sp.overflow = append(sp.overflow, job)
	sp.mu.Unlock()
	select {
	case sp.wake <- struct{}{}:
	default:
	}
}

func (sp *sessionPersister) popOverflow() (sessionPersistJob, bool) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.overflowHead >= len(sp.overflow) {
		return sessionPersistJob{}, false
	}
	job := sp.overflow[sp.overflowHead]
	sp.overflow[sp.overflowHead] = sessionPersistJob{}
	sp.overflowHead++
	// Compact occasionally so the backing array cannot grow unboundedly.
	if sp.overflowHead >= 4096 && sp.overflowHead*2 >= len(sp.overflow) {
		sp.overflow = append([]sessionPersistJob(nil), sp.overflow[sp.overflowHead:]...)
		sp.overflowHead = 0
	}
	return job, true
}

func (sp *sessionPersister) overflowDepth() int {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return len(sp.overflow) - sp.overflowHead
}

// Stats returns a snapshot of the persister counters.
func (sp *sessionPersister) Stats() SessionPersisterStats {
	if sp == nil {
		return SessionPersisterStats{}
	}
	return SessionPersisterStats{
		Enqueued:      sp.enqueued.Load(),
		Written:       sp.written.Load(),
		InlineWrites:  sp.inlineWrites.Load(),
		Panics:        sp.panics.Load(),
		Dropped:       sp.dropped.Load(),
		QueueDepth:    len(sp.jobs),
		QueueCapacity: cap(sp.jobs),
		Overflow:      sp.overflowDepth(),
	}
}

// Flush waits until every session enqueued before the call has been written
// (or dropped past the overflow cap), or until timeout. It compares the
// enqueue sequence against the written-or-dropped sequence, so it also covers
// jobs sitting in the overflow and never blocks on the writer's progress.
func (sp *sessionPersister) Flush(timeout time.Duration) bool {
	target := sp.enqueued.Load()
	deadline := time.Now().Add(timeout)
	for sp.completed.Load() < target {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// SessionPersisterStats reports the session persistence pipeline counters.
func (p *ProxyServer) SessionPersisterStats() SessionPersisterStats {
	if p == nil {
		return SessionPersisterStats{}
	}
	return p.sessionPersister.Stats()
}
