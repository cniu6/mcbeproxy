package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"mcpeserverproxy/internal/db"
	"mcpeserverproxy/internal/logger"
)

// apiKeySnapshotTTL bounds how long a key snapshot may be served without a
// reload when the repository version has not changed. It is a safety net for
// out-of-process database changes.
const apiKeySnapshotTTL = 30 * time.Second

// configAPIKeyEqual compares the config.json api_key in constant time over
// SHA-256 digests so neither the match result nor the key length leaks.
func configAPIKeyEqual(a, b string) bool {
	da := sha256.Sum256([]byte(a))
	db := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(da[:], db[:]) == 1
}

type apiKeySnapshot struct {
	byDigest map[[32]byte]*db.APIKey
	hasAny   bool
}

func (s *apiKeySnapshot) lookup(key string) (*db.APIKey, bool) {
	if s == nil {
		return nil, false
	}
	k, ok := s.byDigest[sha256.Sum256([]byte(key))]
	return k, ok
}

// apiKeyCache keeps an in-memory snapshot of the api_keys table so request
// authentication does not hit the database on every call. The snapshot reloads
// when the repository version changes (Create/Delete) or after the TTL.
type apiKeyCache struct {
	repo *db.APIKeyRepository

	mu       sync.Mutex
	snap     *apiKeySnapshot
	version  uint64
	loadedAt time.Time
}

func newAPIKeyCache(repo *db.APIKeyRepository) *apiKeyCache {
	return &apiKeyCache{repo: repo}
}

func (c *apiKeyCache) snapshot() (*apiKeySnapshot, error) {
	if c == nil || c.repo == nil {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	version := c.repo.Version()
	if c.snap != nil && c.version == version && now.Sub(c.loadedAt) < apiKeySnapshotTTL {
		return c.snap, nil
	}

	keys, err := c.repo.List()
	if err != nil {
		// Avoid hammering a failing database: mark the attempt and serve the
		// previous snapshot if we have one.
		c.version = version
		c.loadedAt = now
		if c.snap != nil {
			logger.Warn("API key snapshot reload failed, serving stale data: %v", err)
			return c.snap, nil
		}
		return nil, err
	}

	snap := &apiKeySnapshot{byDigest: make(map[[32]byte]*db.APIKey, len(keys))}
	for _, k := range keys {
		if k == nil || k.Key == "" {
			continue
		}
		snap.byDigest[sha256.Sum256([]byte(k.Key))] = k
	}
	snap.hasAny = len(snap.byDigest) > 0
	c.snap = snap
	c.version = version
	c.loadedAt = now
	return snap, nil
}

// --- Async batched access logging ---

const (
	apiAccessLogQueueSize   = 4096
	apiAccessLogFlushPeriod = time.Second
	apiAccessLogLastUsedGap = 5 * time.Second
	apiAccessLogDroppedWarn = 30 * time.Second
)

type apiAccessLogEntry struct {
	key      string
	endpoint string
	at       time.Time
}

type apiAccessLogWriter struct {
	repo *db.APIKeyRepository
	ch   chan apiAccessLogEntry

	done     chan struct{}
	exited   chan struct{}
	stopOnce sync.Once

	flushReq chan chan struct{}

	dropped    atomic.Uint64
	lastWarnAt atomic.Int64 // unix nanos of last drop warning

	// lastUsedAt tracks the last time each key's last_used was written;
	// only touched by run(), so no lock needed.
	lastUsedAt map[string]time.Time
}

func newAPIAccessLogWriter(repo *db.APIKeyRepository) *apiAccessLogWriter {
	w := &apiAccessLogWriter{
		repo:       repo,
		ch:         make(chan apiAccessLogEntry, apiAccessLogQueueSize),
		done:       make(chan struct{}),
		exited:     make(chan struct{}),
		flushReq:   make(chan chan struct{}),
		lastUsedAt: make(map[string]time.Time),
	}
	go w.run()
	return w
}

// enqueue records an access event without ever blocking on the database. When
// the queue is full the entry is dropped and counted.
func (w *apiAccessLogWriter) enqueue(key, endpoint string) {
	if w == nil {
		return
	}
	e := apiAccessLogEntry{key: key, endpoint: endpoint, at: time.Now()}
	select {
	case w.ch <- e:
	default:
		n := w.dropped.Add(1)
		now := time.Now()
		last := w.lastWarnAt.Load()
		if now.Sub(time.Unix(0, last)) >= apiAccessLogDroppedWarn &&
			w.lastWarnAt.CompareAndSwap(last, now.UnixNano()) {
			logger.Warn("API access log queue full, dropped %d entries so far", n)
		}
	}
}

// Flush waits until all queued entries are written, or the timeout expires.
func (w *apiAccessLogWriter) Flush(timeout time.Duration) error {
	if w == nil {
		return nil
	}
	ack := make(chan struct{})
	select {
	case w.flushReq <- ack:
	case <-w.done:
		return fmt.Errorf("access log writer stopped")
	case <-time.After(timeout):
		return fmt.Errorf("access log flush timed out")
	}
	select {
	case <-ack:
		return nil
	case <-w.done:
		return fmt.Errorf("access log writer stopped")
	case <-time.After(timeout):
		return fmt.Errorf("access log flush timed out")
	}
}

// Stop drains remaining entries and waits for the writer to exit.
func (w *apiAccessLogWriter) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() { close(w.done) })
	select {
	case <-w.exited:
	case <-time.After(5 * time.Second):
	}
}

func (w *apiAccessLogWriter) run() {
	defer close(w.exited)

	ticker := time.NewTicker(apiAccessLogFlushPeriod)
	defer ticker.Stop()

	var pending []apiAccessLogEntry
	for {
		select {
		case e := <-w.ch:
			pending = append(pending, e)
		case <-ticker.C:
			w.flushBatch(pending)
			pending = pending[:0]
		case ack := <-w.flushReq:
			// Pull everything still queued so Flush covers entries enqueued
			// before the request, not just what run() already received.
			pending = w.drainChannel(pending)
			w.flushBatch(pending)
			pending = pending[:0]
			close(ack)
		case <-w.done:
			// Drain whatever is queued, then flush and exit.
			pending = w.drainChannel(pending)
			w.flushBatch(pending)
			return
		}
	}
}

// drainChannel moves all currently queued entries into pending without
// blocking. Only called from run().
func (w *apiAccessLogWriter) drainChannel(pending []apiAccessLogEntry) []apiAccessLogEntry {
	for {
		select {
		case e := <-w.ch:
			pending = append(pending, e)
		default:
			return pending
		}
	}
}

// flushBatch writes pending access rows and coalesced last_used updates in a
// single transaction, then trims the log table.
func (w *apiAccessLogWriter) flushBatch(entries []apiAccessLogEntry) {
	if len(entries) == 0 || w.repo == nil {
		return
	}

	tx, err := w.repo.DB().Begin()
	if err != nil {
		logger.Error("API access log batch begin failed: %v", err)
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.Prepare(`INSERT INTO api_access_log (api_key, endpoint, timestamp) VALUES (?, ?, ?)`)
	if err != nil {
		logger.Error("API access log batch prepare failed: %v", err)
		return
	}
	defer stmt.Close()

	now := time.Now()
	latest := make(map[string]time.Time)
	for _, e := range entries {
		if _, err := stmt.Exec(e.key, e.endpoint, e.at); err != nil {
			logger.Error("API access log batch insert failed: %v", err)
			return
		}
		if prev, ok := latest[e.key]; !ok || e.at.After(prev) {
			latest[e.key] = e.at
		}
	}

	// Coalesce last_used writes: at most one UPDATE per key per gap window.
	written := make([]string, 0, len(latest))
	for key, ts := range latest {
		if last, ok := w.lastUsedAt[key]; ok && now.Sub(last) < apiAccessLogLastUsedGap {
			continue
		}
		if _, err := tx.Exec(`UPDATE api_keys SET last_used = ? WHERE key = ?`, ts, key); err != nil {
			logger.Error("API access log last_used update failed: %v", err)
			return
		}
		written = append(written, key)
	}

	if err := tx.Commit(); err != nil {
		logger.Error("API access log batch commit failed: %v", err)
		return
	}
	committed = true
	for _, key := range written {
		w.lastUsedAt[key] = now
	}

	if err := w.repo.CleanupAccessLogs(); err != nil {
		logger.Error("API access log cleanup failed: %v", err)
	}
}
