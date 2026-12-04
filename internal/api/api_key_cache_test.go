package api

import (
	"testing"
	"time"

	"mcpeserverproxy/internal/db"
)

func TestConfigAPIKeyEqual(t *testing.T) {
	if !configAPIKeyEqual("secret", "secret") {
		t.Fatal("equal keys should match")
	}
	if configAPIKeyEqual("secret", "Secret") {
		t.Fatal("case-different keys should not match")
	}
	if configAPIKeyEqual("secret", "secret2") {
		t.Fatal("different keys should not match")
	}
	if configAPIKeyEqual("", "x") || configAPIKeyEqual("x", "") {
		t.Fatal("empty vs non-empty should not match")
	}
	if !configAPIKeyEqual("", "") {
		t.Fatal("empty vs empty should match")
	}
}

func TestAPIKeyCacheInvalidationOnCreateDelete(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()
	repo := api.keyRepo

	if err := repo.Create(&db.APIKey{Key: "k1", Name: "one", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	cache := newAPIKeyCache(repo)
	snap, err := cache.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !snap.hasAny {
		t.Fatal("snapshot should report keys exist")
	}
	if _, ok := snap.lookup("k1"); !ok {
		t.Fatal("k1 should be in snapshot")
	}
	if _, ok := snap.lookup("k2"); ok {
		t.Fatal("k2 should not be in snapshot")
	}

	// Create bumps the repo version -> next snapshot sees the new key.
	if err := repo.Create(&db.APIKey{Key: "k2", Name: "two", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	snap, err = cache.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.lookup("k2"); !ok {
		t.Fatal("k2 missing after create")
	}

	// Delete bumps the version -> key disappears.
	if err := repo.Delete("k1"); err != nil {
		t.Fatal(err)
	}
	snap, err = cache.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.lookup("k1"); ok {
		t.Fatal("k1 still present after delete")
	}
	if _, ok := snap.lookup("k2"); !ok {
		t.Fatal("k2 missing after unrelated delete")
	}

	// Deleting the last key clears hasAny.
	if err := repo.Delete("k2"); err != nil {
		t.Fatal(err)
	}
	snap, err = cache.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.hasAny {
		t.Fatal("hasAny should be false after all keys deleted")
	}
}

func TestAPIKeyCacheServesWithoutDBHit(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()
	repo := api.keyRepo

	if err := repo.Create(&db.APIKey{Key: "cached", Name: "c", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cache := newAPIKeyCache(repo)
	if _, err := cache.snapshot(); err != nil {
		t.Fatal(err)
	}

	// Close the DB: a fresh snapshot within TTL and unchanged version must be
	// served from memory without touching the database.
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	snap, err := cache.snapshot()
	if err != nil {
		t.Fatalf("cached snapshot should not hit DB: %v", err)
	}
	if _, ok := snap.lookup("cached"); !ok {
		t.Fatal("cached key missing")
	}
}

func TestAPIAccessLogWriterNonBlockingWhenStalled(t *testing.T) {
	// Writer with a tiny queue and no run() goroutine = permanently stalled.
	w := &apiAccessLogWriter{
		ch:         make(chan apiAccessLogEntry, 2),
		done:       make(chan struct{}),
		exited:     make(chan struct{}),
		flushReq:   make(chan chan struct{}),
		lastUsedAt: make(map[string]time.Time),
	}
	start := time.Now()
	for i := 0; i < 10000; i++ {
		w.enqueue("key", "/api/x")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("enqueue blocked for %v with stalled writer", elapsed)
	}
	if w.dropped.Load() == 0 {
		t.Fatal("expected drops once queue filled")
	}
}

func TestAPIAccessLogWriterFlushDrains(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()
	repo := api.keyRepo

	if err := repo.Create(&db.APIKey{Key: "logkey", Name: "l", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	w := newAPIAccessLogWriter(repo)
	defer w.Stop()
	for i := 0; i < 5; i++ {
		w.enqueue("logkey", "/api/endpoint")
	}
	if err := w.Flush(2 * time.Second); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	var count int
	if err := repo.DB().QueryRow(`SELECT COUNT(*) FROM api_access_log WHERE api_key = 'logkey'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("access log rows = %d, want 5", count)
	}

	// last_used was written for the key.
	key, err := repo.GetByKey("logkey")
	if err != nil {
		t.Fatal(err)
	}
	if key.LastUsed.IsZero() {
		t.Fatal("last_used was not updated")
	}
}
