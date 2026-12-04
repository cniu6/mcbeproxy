package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"

	"mcpeserverproxy/internal/acl"
	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/db"
	"mcpeserverproxy/internal/monitor"
	"mcpeserverproxy/internal/session"
)

func TestMetricsEndpointUpdatesActiveSessionsGauge(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	sess, _ := api.sessionMgr.GetOrCreate("127.0.0.1:50000", "srv1")
	sess.SetPlayerInfoWithXUID("uuid-1", "MetricPlayer", "xuid-1")

	req := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "mcpe_proxy_active_sessions 1") {
		t.Fatalf("active sessions metric not updated from session manager; body=%s", w.Body.String())
	}
}

func TestAPIServerStartReturnsListenError(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer listener.Close()

	err = api.Start(listener.Addr().String())
	if err == nil {
		t.Fatal("Start() succeeded on occupied address, want listen error")
	}
}

// mockProxyController implements ProxyController for testing.
type mockProxyController struct {
	lastKickPlayer string
	lastKickReason string
	kickCalls      int
	kickReturn     int
	statuses       []config.ServerConfigDTO
}

func (m *mockProxyController) StartServer(serverID string) error              { return nil }
func (m *mockProxyController) StopServer(serverID string) error               { return nil }
func (m *mockProxyController) ReloadServer(serverID string) error             { return nil }
func (m *mockProxyController) IsServerRunning(serverID string) bool           { return false }
func (m *mockProxyController) GetServerStatus(serverID string) string         { return "stopped" }
func (m *mockProxyController) GetActiveSessionsForServer(serverID string) int { return 0 }
func (m *mockProxyController) GetAllServerStatuses() []config.ServerConfigDTO { return m.statuses }
func (m *mockProxyController) KickPlayer(playerName string, reason string) int {
	m.lastKickPlayer = playerName
	m.lastKickReason = reason
	m.kickCalls++
	return m.kickReturn
}
func (m *mockProxyController) GetServerLatency(serverID string) (int64, bool) { return 0, false }
func (m *mockProxyController) ReloadProxyPorts() error                        { return nil }

// setupTestAPI creates a test API server with a temporary database.
func setupTestAPI(t *testing.T) (*APIServer, *db.Database, func()) {
	t.Helper()

	// Create temporary database
	tmpFile, err := os.CreateTemp("", "api_test_*.db")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	tmpFile.Close()

	database, err := db.NewDatabase(tmpFile.Name())
	if err != nil {
		os.Remove(tmpFile.Name())
		t.Fatalf("Failed to create database: %v", err)
	}

	if err := database.Initialize(); err != nil {
		database.Close()
		os.Remove(tmpFile.Name())
		t.Fatalf("Failed to initialize database: %v", err)
	}

	// Create config manager with temp file
	configFile, err := os.CreateTemp("", "server_list_*.json")
	if err != nil {
		database.Close()
		os.Remove(tmpFile.Name())
		t.Fatalf("Failed to create config file: %v", err)
	}
	configFile.WriteString("[]")
	configFile.Close()

	configMgr, err := config.NewConfigManager(configFile.Name())
	if err != nil {
		database.Close()
		os.Remove(tmpFile.Name())
		os.Remove(configFile.Name())
		t.Fatalf("Failed to create config manager: %v", err)
	}
	configMgr.Load()

	// Create repositories
	keyRepo := db.NewAPIKeyRepository(database, 100)
	playerRepo := db.NewPlayerRepository(database)
	sessionMgr := session.NewSessionManager(5 * time.Minute)

	// Set Gin to test mode
	gin.SetMode(gin.TestMode)

	// Create monitor
	mon := monitor.NewMonitor()

	// Create ACL manager
	aclManager := acl.NewACLManager(database)

	// Create session repository
	sessionRepo := db.NewSessionRepository(database, 100)

	// Create API server
	api := NewAPIServer(
		config.DefaultGlobalConfig(),
		"config.json",
		configMgr,
		sessionMgr,
		database,
		keyRepo,
		playerRepo,
		sessionRepo,
		mon,
		&mockProxyController{},
		aclManager,
		nil, // proxyOutboundHandler - not needed for these tests
		nil,
	)

	cleanup := func() {
		api.Stop()
		database.Close()
		os.Remove(tmpFile.Name())
		os.Remove(configFile.Name())
	}

	return api, database, cleanup
}

func TestDebugRoutes_OpenWhenNoAPIKeysConfigured(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/api/debug/goroutines", nil)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestDebugRoutes_RequireValidKeyWhenConfigured(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	keyRepo := db.NewAPIKeyRepository(database, 100)
	apiKey := &db.APIKey{Key: "debug-valid-key", Name: "debug", CreatedAt: time.Now(), IsAdmin: false}
	if err := keyRepo.Create(apiKey); err != nil {
		t.Fatalf("Create API key failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/debug/goroutines", nil)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing key status code = %d, body = %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/debug/goroutines", nil)
	req.Header.Set("X-API-Key", apiKey.Key)
	w = httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin valid key status code = %d, want 403, body = %s", w.Code, w.Body.String())
	}

	adminKey := &db.APIKey{Key: "debug-admin-key", Name: "debug-admin", CreatedAt: time.Now(), IsAdmin: true}
	if err := keyRepo.Create(adminKey); err != nil {
		t.Fatalf("Create admin API key failed: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/debug/goroutines", nil)
	req.Header.Set("X-API-Key", adminKey.Key)
	w = httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("admin key status code = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestAPIRoutes_RequireConfigAPIKeyWhenConfigured(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	api.globalConfig.APIKey = "config-only-key"

	req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing config key status code = %d, body = %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	req.Header.Set("X-API-Key", "config-only-key")
	w = httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("valid config key status code = %d, body = %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	req.Header.Set("X-API-Key", "wrong-key")
	w = httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid config key status code = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestValidateAPIKey_UsesConfigKeyWhenConfigured(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	api.globalConfig.APIKey = "config-only-key"

	if !api.ValidateAPIKey("config-only-key") {
		t.Fatal("expected config API key to validate successfully")
	}
	if api.ValidateAPIKey("wrong-key") {
		t.Fatal("expected wrong config API key to be rejected")
	}
	if api.ValidateAPIKey("") {
		t.Fatal("expected empty API key to be rejected when config key is configured")
	}
}

func TestNonAdminAPIKeyCannotUseAdminRoutes(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	keyRepo := db.NewAPIKeyRepository(database, 100)
	primary := &db.APIKey{Key: "primary-key", Name: "primary", CreatedAt: time.Now(), IsAdmin: false}
	secondary := &db.APIKey{Key: "secondary-key", Name: "secondary", CreatedAt: time.Now(), IsAdmin: true}
	if err := keyRepo.Create(primary); err != nil {
		t.Fatalf("Create primary API key failed: %v", err)
	}
	if err := keyRepo.Create(secondary); err != nil {
		t.Fatalf("Create secondary API key failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/keys/secondary-key", nil)
	req.Header.Set("X-API-Key", primary.Key)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status code = %d, want 403, body = %s", w.Code, w.Body.String())
	}
	keys, err := keyRepo.List()
	if err != nil {
		t.Fatalf("List API keys failed: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("non-admin key should not delete keys, remaining keys: %+v", keys)
	}
}

func TestAdminAPIKeyCanDeleteKeys(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	keyRepo := db.NewAPIKeyRepository(database, 100)
	primary := &db.APIKey{Key: "primary-admin-key", Name: "primary", CreatedAt: time.Now(), IsAdmin: true}
	secondary := &db.APIKey{Key: "secondary-user-key", Name: "secondary", CreatedAt: time.Now(), IsAdmin: false}
	if err := keyRepo.Create(primary); err != nil {
		t.Fatalf("Create primary API key failed: %v", err)
	}
	if err := keyRepo.Create(secondary); err != nil {
		t.Fatalf("Create secondary API key failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/keys/secondary-user-key", nil)
	req.Header.Set("X-API-Key", primary.Key)
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
	keys, err := keyRepo.List()
	if err != nil {
		t.Fatalf("List API keys failed: %v", err)
	}
	if len(keys) != 1 || keys[0].Key != primary.Key {
		t.Fatalf("unexpected remaining keys: %+v", keys)
	}
}

func TestCreateAPIKeyRespectsRequestedAdminFlag(t *testing.T) {
	api, database, cleanup := setupTestAPI(t)
	defer cleanup()

	body, err := json.Marshal(map[string]any{"name": "created", "is_admin": false})
	if err != nil {
		t.Fatalf("Marshal request failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/keys", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}

	var resp APIResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Unmarshal response failed: %v", err)
	}
	data, ok := resp.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response data type: %T", resp.Data)
	}
	if isAdmin, ok := data["is_admin"].(bool); !ok || isAdmin {
		t.Fatalf("expected response is_admin=false, got %+v", data["is_admin"])
	}

	keys, err := db.NewAPIKeyRepository(database, 100).List()
	if err != nil {
		t.Fatalf("List API keys failed: %v", err)
	}
	if len(keys) != 1 || keys[0].IsAdmin {
		t.Fatalf("expected stored API key to be non-admin, got %+v", keys)
	}
}

func TestAddToBlacklist_UsesDetailedKickReason(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	controller, ok := api.proxyController.(*mockProxyController)
	if !ok {
		t.Fatalf("proxyController type = %T, want *mockProxyController", api.proxyController)
	}
	controller.kickReturn = 1

	if err := api.aclManager.UpdateSettings(&db.ACLSettings{
		ServerID:         "srv1",
		BlacklistEnabled: true,
		WhitelistEnabled: false,
		DefaultMessage:   "你已被封禁12",
		WhitelistMessage: "你不在白名单中",
	}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	body, err := json.Marshal(map[string]any{
		"player_name": "cniu666",
		"reason":      "1222",
		"server_id":   "srv1",
	})
	if err != nil {
		t.Fatalf("Marshal request failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/acl/blacklist", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
	if controller.kickCalls != 1 {
		t.Fatalf("kickCalls = %d, want 1", controller.kickCalls)
	}
	if controller.lastKickPlayer != "cniu666" {
		t.Fatalf("lastKickPlayer = %q, want %q", controller.lastKickPlayer, "cniu666")
	}
	wantReason := "黑名单用户\n§7玩家名字：cniu666\n§7原因：你已被封禁12"
	if controller.lastKickReason != wantReason {
		t.Fatalf("lastKickReason = %q, want %q", controller.lastKickReason, wantReason)
	}
}

func TestUpdateBlacklistEnabled_PersistsAndKicks(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	controller, ok := api.proxyController.(*mockProxyController)
	if !ok {
		t.Fatalf("proxyController type = %T, want *mockProxyController", api.proxyController)
	}
	controller.kickReturn = 1

	entry := &db.BlacklistEntry{
		DisplayName: "toggle-blacklist-user",
		Enabled:     false,
		Reason:      "test",
		ServerID:    "srv1",
		AddedAt:     time.Now(),
	}
	if err := api.aclManager.AddToBlacklist(entry); err != nil {
		t.Fatalf("AddToBlacklist failed: %v", err)
	}

	body, err := json.Marshal(map[string]any{"enabled": true})
	if err != nil {
		t.Fatalf("Marshal request failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPut, "/api/acl/blacklist/toggle-blacklist-user/enabled?server_id=srv1", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
	updated, err := api.aclManager.GetBlacklist("srv1")
	if err != nil {
		t.Fatalf("GetBlacklist failed: %v", err)
	}
	if len(updated) != 1 || !updated[0].Enabled {
		t.Fatalf("expected blacklist entry enabled=true, got %+v", updated)
	}
	if controller.kickCalls != 1 {
		t.Fatalf("kickCalls = %d, want 1", controller.kickCalls)
	}
	if controller.lastKickPlayer != "toggle-blacklist-user" {
		t.Fatalf("lastKickPlayer = %q, want %q", controller.lastKickPlayer, "toggle-blacklist-user")
	}
}

func TestUpdateWhitelistEnabled_Persists(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	entry := &db.WhitelistEntry{
		DisplayName: "toggle-whitelist-user",
		Enabled:     true,
		ServerID:    "srv1",
		AddedAt:     time.Now(),
	}
	if err := api.aclManager.AddToWhitelist(entry); err != nil {
		t.Fatalf("AddToWhitelist failed: %v", err)
	}

	body, err := json.Marshal(map[string]any{"enabled": false})
	if err != nil {
		t.Fatalf("Marshal request failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPut, "/api/acl/whitelist/toggle-whitelist-user/enabled?server_id=srv1", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	api.GetRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", w.Code, w.Body.String())
	}
	updated, err := api.aclManager.GetWhitelist("srv1")
	if err != nil {
		t.Fatalf("GetWhitelist failed: %v", err)
	}
	if len(updated) != 1 || updated[0].Enabled {
		t.Fatalf("expected whitelist entry enabled=false, got %+v", updated)
	}
}

// **Feature: mcpe-server-proxy, Property 10: API Key Authentication**
// **Validates: Requirements 5.2**
//
// *For any* API request with X-API-Key header, the request SHALL be allowed
// if and only if the key exists in the api_keys table.
func TestProperty10_APIKeyAuthentication(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100
	properties := gopter.NewProperties(parameters)

	// Generator for random API key strings (fixed length to avoid filtering)
	apiKeyGen := gen.SliceOfN(16, gen.AlphaChar()).Map(func(chars []rune) string {
		return string(chars)
	})

	// Generator for random key names (fixed length to avoid filtering)
	keyNameGen := gen.SliceOfN(8, gen.AlphaChar()).Map(func(chars []rune) string {
		return string(chars)
	})

	// Property: Valid API key should be allowed when keys are configured
	properties.Property("valid API key allows request", prop.ForAll(
		func(keyValue, keyName string) bool {
			api, database, cleanup := setupTestAPI(t)
			defer cleanup()

			keyRepo := db.NewAPIKeyRepository(database, 100)

			// Create an API key in the database
			apiKey := &db.APIKey{
				Key:       keyValue,
				Name:      keyName,
				CreatedAt: time.Now(),
				IsAdmin:   false,
			}
			if err := keyRepo.Create(apiKey); err != nil {
				t.Logf("Failed to create API key: %v", err)
				return false
			}

			// Make a request with the valid API key
			req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
			req.Header.Set("X-API-Key", keyValue)
			w := httptest.NewRecorder()

			api.GetRouter().ServeHTTP(w, req)

			// Should return 200 OK (not 401 Unauthorized)
			return w.Code == http.StatusOK
		},
		apiKeyGen,
		keyNameGen,
	))

	// Property: Invalid API key should be rejected when keys are configured
	properties.Property("invalid API key rejects request", prop.ForAll(
		func(validKey, invalidKey, keyName string) bool {
			// Ensure valid and invalid keys are different
			if validKey == invalidKey {
				return true // Skip this case
			}

			api, database, cleanup := setupTestAPI(t)
			defer cleanup()

			keyRepo := db.NewAPIKeyRepository(database, 100)

			// Create a valid API key in the database
			apiKey := &db.APIKey{
				Key:       validKey,
				Name:      keyName,
				CreatedAt: time.Now(),
				IsAdmin:   false,
			}
			if err := keyRepo.Create(apiKey); err != nil {
				t.Logf("Failed to create API key: %v", err)
				return false
			}

			// Make a request with an invalid API key
			req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
			req.Header.Set("X-API-Key", invalidKey)
			w := httptest.NewRecorder()

			api.GetRouter().ServeHTTP(w, req)

			// Should return 401 Unauthorized
			return w.Code == http.StatusUnauthorized
		},
		apiKeyGen,
		apiKeyGen,
		keyNameGen,
	))

	// Property: Missing API key should be rejected when keys are configured
	properties.Property("missing API key rejects request when keys exist", prop.ForAll(
		func(keyValue, keyName string) bool {
			api, database, cleanup := setupTestAPI(t)
			defer cleanup()

			keyRepo := db.NewAPIKeyRepository(database, 100)

			// Create an API key in the database
			apiKey := &db.APIKey{
				Key:       keyValue,
				Name:      keyName,
				CreatedAt: time.Now(),
				IsAdmin:   false,
			}
			if err := keyRepo.Create(apiKey); err != nil {
				t.Logf("Failed to create API key: %v", err)
				return false
			}

			// Make a request without API key header
			req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
			w := httptest.NewRecorder()

			api.GetRouter().ServeHTTP(w, req)

			// Should return 401 Unauthorized
			return w.Code == http.StatusUnauthorized
		},
		apiKeyGen,
		keyNameGen,
	))

	// Property: Any request should be allowed when no API keys are configured
	properties.Property("no API keys configured allows all requests", prop.ForAll(
		func(randomKey string) bool {
			api, _, cleanup := setupTestAPI(t)
			defer cleanup()

			// Don't create any API keys - database is empty

			// Make a request with any key (or no key)
			req := httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
			if randomKey != "" {
				req.Header.Set("X-API-Key", randomKey)
			}
			w := httptest.NewRecorder()

			api.GetRouter().ServeHTTP(w, req)

			// Should return 200 OK (authentication skipped)
			return w.Code == http.StatusOK
		},
		gen.AnyString(),
	))

	properties.TestingRun(t)
}

// TestBuildWebIndexResponse_ExcludesHiddenServers verifies that servers marked
// Hidden are omitted from the public status page (/api/web/index): both the
// server list and the total/online counts must exclude them.
func TestBuildWebIndexResponse_ExcludesHiddenServers(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	api.proxyController = &mockProxyController{statuses: []config.ServerConfigDTO{
		{ID: "visible-1", Name: "visible-1", Status: "running"},
		{ID: "hidden-1", Name: "hidden-1", Status: "running", Hidden: true},
		{ID: "visible-2", Name: "visible-2", Status: "stopped"},
	}}

	data := api.buildWebIndexResponse(context.Background())

	var resp struct {
		Servers []struct {
			ID string `json:"id"`
		} `json:"servers"`
		TotalServers  int `json:"total_servers"`
		OnlineServers int `json:"online_servers"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("failed to unmarshal web index response: %v", err)
	}

	if resp.TotalServers != 2 {
		t.Errorf("total_servers = %d, want 2 (hidden server must not be counted)", resp.TotalServers)
	}
	ids := make(map[string]bool, len(resp.Servers))
	for _, s := range resp.Servers {
		ids[s.ID] = true
	}
	if ids["hidden-1"] {
		t.Errorf("hidden server 'hidden-1' must not appear in public server list, got %v", resp.Servers)
	}
	if !ids["visible-1"] || !ids["visible-2"] {
		t.Errorf("visible servers missing from public list, got %v", resp.Servers)
	}
}

// TestHideShowServerEndpoints verifies the hide/show endpoints (and their
// disable/enable aliases) toggle the Hidden flag without affecting the server.
func TestHideShowServerEndpoints(t *testing.T) {
	api, _, cleanup := setupTestAPI(t)
	defer cleanup()

	srv := &config.ServerConfig{
		ID:         "srv-hide",
		Name:       "srv-hide",
		Target:     "127.0.0.1",
		Port:       19132,
		ListenAddr: "0.0.0.0:19132",
		Protocol:   "raknet",
		Enabled:    true,
	}
	if err := api.configMgr.AddServer(srv); err != nil {
		t.Fatalf("failed to add server: %v", err)
	}

	post := func(path string) {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		w := httptest.NewRecorder()
		api.GetRouter().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("POST %s returned %d, body=%s", path, w.Code, w.Body.String())
		}
	}
	hiddenNow := func() bool {
		cfg, ok := api.configMgr.GetServer("srv-hide")
		if !ok {
			t.Fatal("server disappeared")
		}
		return cfg.Hidden
	}

	post("/api/servers/srv-hide/hide")
	if !hiddenNow() {
		t.Error("after /hide, server should be Hidden=true")
	}
	post("/api/servers/srv-hide/show")
	if hiddenNow() {
		t.Error("after /show, server should be Hidden=false")
	}
	// Backward-compatible aliases.
	post("/api/servers/srv-hide/disable")
	if !hiddenNow() {
		t.Error("after /disable (alias), server should be Hidden=true")
	}
	post("/api/servers/srv-hide/enable")
	if hiddenNow() {
		t.Error("after /enable (alias), server should be Hidden=false")
	}

	// Visibility must never change the enabled/running intent.
	post("/api/servers/srv-hide/hide")
	if cfg, _ := api.configMgr.GetServer("srv-hide"); !cfg.Enabled {
		t.Error("hiding a server must not change Enabled")
	}
}
