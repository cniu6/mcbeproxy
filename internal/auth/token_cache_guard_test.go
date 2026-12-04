package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func tokenCachePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "xbox_token.json")
}

func validCachedToken() *CachedToken {
	return &CachedToken{
		AccessToken:  "access-1",
		RefreshToken: "refresh-1",
		ExpiresAt:    time.Now().Add(time.Hour),
		UserHash:     "hash-1",
	}
}

func TestTokenCacheSaveRefusesGarbageFile(t *testing.T) {
	path := tokenCachePath(t)
	garbage := []byte("this is not a token cache")
	if err := os.WriteFile(path, garbage, 0600); err != nil {
		t.Fatal(err)
	}

	cache := NewTokenCache(path)
	if err := cache.Save(validCachedToken()); err == nil ||
		!strings.Contains(err.Error(), "not a token cache file") {
		t.Fatalf("Save() error = %v, want a not-a-token-cache refusal", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(garbage) {
		t.Fatalf("garbage file was modified: %q", after)
	}
}

func TestTokenCacheClearRefusesGarbageFile(t *testing.T) {
	path := tokenCachePath(t)
	if err := os.WriteFile(path, []byte("{\"unrelated\":true}"), 0600); err != nil {
		t.Fatal(err)
	}

	cache := NewTokenCache(path)
	if err := cache.Clear(); err == nil ||
		!strings.Contains(err.Error(), "not a token cache file") {
		t.Fatalf("Clear() error = %v, want a not-a-token-cache refusal", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("garbage file was removed: %v", err)
	}
}

func TestTokenCacheSaveAndClearOnValidFile(t *testing.T) {
	path := tokenCachePath(t)
	cache := NewTokenCache(path)

	first := validCachedToken()
	first.AccessToken = "access-old"
	if err := cache.Save(first); err != nil {
		t.Fatalf("initial Save: %v", err)
	}
	second := validCachedToken()
	second.AccessToken = "access-new"
	if err := cache.Save(second); err != nil {
		t.Fatalf("overwrite Save: %v", err)
	}
	loaded, err := cache.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.AccessToken != "access-new" {
		t.Fatalf("AccessToken = %q, want access-new", loaded.AccessToken)
	}
	if err := cache.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("token file still exists after Clear: %v", err)
	}
}

func TestTokenCacheSaveCreatesMissingFile(t *testing.T) {
	path := tokenCachePath(t)
	cache := NewTokenCache(path)

	if err := cache.Save(validCachedToken()); err != nil {
		t.Fatalf("Save on missing file: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("token file mode = %o, want 600", perm)
		}
	}
	if err := cache.Clear(); err != nil {
		t.Fatalf("Clear on existing file: %v", err)
	}

	missing := NewTokenCache(filepath.Join(t.TempDir(), "never_existed.json"))
	if err := missing.Clear(); err != nil {
		t.Fatalf("Clear on missing file = %v, want nil", err)
	}
}

func TestTokenCacheSaveAllowsEmptyFile(t *testing.T) {
	for _, content := range []string{"", "   \n\t  "} {
		path := tokenCachePath(t)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		cache := NewTokenCache(path)
		if err := cache.Save(validCachedToken()); err != nil {
			t.Fatalf("Save over %q file: %v", content, err)
		}
		loaded, err := cache.Load()
		if err != nil {
			t.Fatalf("Load after Save over %q: %v", content, err)
		}
		if loaded.AccessToken != "access-1" {
			t.Fatalf("AccessToken = %q after empty-file Save", loaded.AccessToken)
		}
	}
}

func TestTokenCacheGuardAcceptsRefreshTokenOnly(t *testing.T) {
	path := tokenCachePath(t)
	only := &CachedToken{RefreshToken: "refresh-only"}
	data, err := json.Marshal(only)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cache := NewTokenCache(path)
	if err := cache.Clear(); err != nil {
		t.Fatalf("Clear on refresh-token-only cache = %v, want nil", err)
	}
}
