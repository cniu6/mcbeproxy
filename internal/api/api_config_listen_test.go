package api

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"mcpeserverproxy/internal/config"
)

func getConfigAPIPort(t *testing.T, api *APIServer) any {
	t.Helper()
	w := doJSONRequestForAuthTest(api, http.MethodGet, "/api/config", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal GET response: %v", err)
	}
	return resp.Data["api_port"]
}

func putConfigAPIPort(t *testing.T, api *APIServer, body any) int {
	t.Helper()
	return doJSONRequestForAuthTest(api, http.MethodPut, "/api/config", "", map[string]any{"api_port": body}).Code
}

func TestConfigAPIPortGetPutRoundTrip(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	// Persist config updates to a temp file, not the repo's config.json.
	tmp, err := os.CreateTemp("", "global_config_*.json")
	if err != nil {
		t.Fatal(err)
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	api.configPath = tmp.Name()

	// Default config: api_port is a JSON number.
	if got := getConfigAPIPort(t, api); got != float64(8080) {
		t.Fatalf("default api_port = %#v, want 8080", got)
	}

	// PUT a specific listen address as a string.
	if code := putConfigAPIPort(t, api, "127.0.0.1:18080"); code != http.StatusOK {
		t.Fatalf("PUT string api_port status = %d", code)
	}
	if got := getConfigAPIPort(t, api); got != "127.0.0.1:18080" {
		t.Fatalf("api_port after PUT string = %#v", got)
	}
	data, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatalf("saved config is not valid JSON: %v", err)
	}
	if saved["api_port"] != "127.0.0.1:18080" {
		t.Fatalf("saved api_port = %#v", saved["api_port"])
	}

	// PUT a plain port number keeps the all-interfaces form.
	if code := putConfigAPIPort(t, api, 19090); code != http.StatusOK {
		t.Fatalf("PUT number api_port status = %d", code)
	}
	if got := getConfigAPIPort(t, api); got != float64(19090) {
		t.Fatalf("api_port after PUT number = %#v", got)
	}
	if !api.globalConfig.APIPort.IsAllInterfaces() || api.globalConfig.APIPort.Addr() != ":19090" {
		t.Fatalf("in-memory api_port = %q", api.globalConfig.APIPort.Addr())
	}

	// Rejected forms return 400.
	for _, bad := range []any{"example.com:8080", "127.0.0.1", 0, 70000, "notaport"} {
		if code := putConfigAPIPort(t, api, bad); code != http.StatusBadRequest {
			t.Fatalf("PUT api_port=%v status = %d, want 400", bad, code)
		}
	}
}

func TestConfigSaveLoadAPIListen(t *testing.T) {
	tmp, err := os.CreateTemp("", "global_config_*.json")
	if err != nil {
		t.Fatal(err)
	}
	tmp.Close()
	defer os.Remove(tmp.Name())

	gc := config.DefaultGlobalConfig()
	if err := gc.Save(tmp.Name()); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadGlobalConfig(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.APIPort.Addr() != ":8080" {
		t.Fatalf("loaded api_port = %q", loaded.APIPort.Addr())
	}
}
