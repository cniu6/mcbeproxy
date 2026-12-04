package api

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

func TestAdminPasswordConfigRoundTrip(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	tmp, err := os.CreateTemp("", "admin_password_config_*.json")
	if err != nil {
		t.Fatal(err)
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	api.configPath = tmp.Name()

	// GET exposes only whether a password is set, never the password itself.
	w := doJSONRequestForAuthTest(api, http.MethodGet, "/api/config", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Data["api_key_configured"] != false {
		t.Fatalf("api_key_configured = %#v, want false", resp.Data["api_key_configured"])
	}
	if _, ok := resp.Data["api_key"]; ok {
		t.Fatal("GET /api/config must not return the password itself")
	}

	// PUT api_key sets the password immediately, from the same request format
	// the Settings page sends.
	if code := doJSONRequestForAuthTest(api, http.MethodPut, "/api/config", "", map[string]any{"api_key": "new-secret"}).Code; code != http.StatusOK {
		t.Fatalf("PUT api_key status = %d", code)
	}
	if api.globalConfig.APIKey != "new-secret" {
		t.Fatalf("in-memory api_key = %q", api.globalConfig.APIKey)
	}
	saved, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	var savedMap map[string]any
	if err := json.Unmarshal(saved, &savedMap); err != nil {
		t.Fatal(err)
	}
	if savedMap["api_key"] != "new-secret" {
		t.Fatalf("saved api_key = %#v", savedMap["api_key"])
	}

	// Unauthenticated API calls are now rejected, and the configured key works.
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/config", "", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("GET /api/config without key status = %d, want 401", code)
	}
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/config", "new-secret", nil).Code; code != http.StatusOK {
		t.Fatalf("GET /api/config with key status = %d", code)
	}

	// Passing a whitespace-only password clears it.
	if code := doJSONRequestForAuthTest(api, http.MethodPut, "/api/config", "new-secret", map[string]any{"api_key": "  "}).Code; code != http.StatusOK {
		t.Fatalf("clear api_key status = %d", code)
	}
	if api.globalConfig.APIKey != "" {
		t.Fatalf("api_key after clear = %q", api.globalConfig.APIKey)
	}
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/config", "", nil).Code; code != http.StatusOK {
		t.Fatalf("GET /api/config after clear status = %d", code)
	}
}

func TestAuthCheckStrictMode(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()
	api.globalConfig.APIKey = "admin-password"

	// Normal check: 401 when a password is required and no key is supplied.
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/auth/check", "", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("auth/check without key status = %d, want 401", code)
	}
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/auth/check", "wrong", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("auth/check with wrong key status = %d, want 401", code)
	}
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/auth/check", "admin-password", nil).Code; code != http.StatusOK {
		t.Fatalf("auth/check with valid key status = %d", code)
	}

	// Strict mode additionally rejects an empty header.
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/auth/check?strict=1", "", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("auth/check?strict=1 without key status = %d, want 401", code)
	}
	if code := doJSONRequestForAuthTest(api, http.MethodGet, "/api/auth/check?strict=1", "admin-password", nil).Code; code != http.StatusOK {
		t.Fatalf("auth/check?strict=1 with key status = %d", code)
	}
}
