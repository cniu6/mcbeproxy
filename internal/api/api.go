// Package api provides REST API functionality using Gin framework.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"runtime"
	runtimePprof "runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/pprof/profile"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sandertv/go-raknet"

	"mcpeserverproxy/internal/acl"
	"mcpeserverproxy/internal/config"
	"mcpeserverproxy/internal/db"
	"mcpeserverproxy/internal/logger"
	"mcpeserverproxy/internal/monitor"
	"mcpeserverproxy/internal/netroute"
	"mcpeserverproxy/internal/session"
)

// APIServer provides REST API endpoints for proxy management.
type APIServer struct {
	router          *gin.Engine
	server          *http.Server
	lifecycleMu     sync.RWMutex
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
	globalConfig    *config.GlobalConfig
	configPath      string
	configMgr       *config.ConfigManager
	sessionMgr      *session.SessionManager
	db              *db.Database
	keyRepo         *db.APIKeyRepository
	playerRepo      *db.PlayerRepository
	sessionRepo     *db.SessionRepository
	monitor         *monitor.Monitor
	promMetrics     *monitor.PrometheusMetrics
	// ProxyController interface for start/stop operations
	proxyController ProxyController
	// ACL manager for access control
	aclManager *acl.ACLManager
	// Proxy outbound handler for managing proxy outbound nodes
	proxyOutboundHandler *ProxyOutboundHandler
	// Proxy port config manager
	proxyPortConfigMgr   *config.ProxyPortConfigManager
	serverLatencyHistory *serverLatencyHistoryStore
	// In-memory API key snapshot + async access-log writer
	keyServicesOnce sync.Once
	keyCache        *apiKeyCache
	accessLog       *apiAccessLogWriter
	// Global network settings (interface pinning + destination rules)
	networkStore *netroute.Store
}

// ensureKeyServices lazily creates the key snapshot cache and async access
// log writer so APIServer values built without NewAPIServer still work.
func (a *APIServer) ensureKeyServices() {
	a.keyServicesOnce.Do(func() {
		if a.keyRepo != nil {
			a.keyCache = newAPIKeyCache(a.keyRepo)
			a.accessLog = newAPIAccessLogWriter(a.keyRepo)
		}
	})
}

func (a *APIServer) globalConfigPath() string {
	path := strings.TrimSpace(a.configPath)
	if path == "" {
		path = "config.json"
	}
	return path
}

func (a *APIServer) saveGlobalConfig() error {
	return a.globalConfig.Save(a.globalConfigPath())
}

// ProxyController defines the interface for controlling proxy servers.
type ProxyController interface {
	StartServer(serverID string) error
	StopServer(serverID string) error
	ReloadServer(serverID string) error
	IsServerRunning(serverID string) bool
	GetServerStatus(serverID string) string
	GetActiveSessionsForServer(serverID string) int
	GetAllServerStatuses() []config.ServerConfigDTO
	KickPlayer(playerName string, reason string) int // Kick player by name with reason, returns count of kicked sessions
	GetServerLatency(serverID string) (int64, bool)  // Get cached latency for a server, returns (latency_ms, ok)
	ReloadProxyPorts() error
}

// LatencyInfoProvider is an optional interface for getting detailed latency info with MOTD
type LatencyInfoProvider interface {
	GetServerLatencyInfoRaw(serverID string) (latency int64, online bool, motd string, ok bool)
}

func (a *APIServer) getResolvedACLSettings(serverID string) *db.ACLSettings {
	if a.aclManager == nil {
		defaults := db.DefaultACLSettings()
		defaults.ServerID = serverID
		return defaults
	}
	settings, err := a.aclManager.GetSettings(serverID)
	if err == nil && settings != nil {
		return settings
	}
	if serverID != "" {
		settings, err = a.aclManager.GetSettings("")
		if err == nil && settings != nil {
			return settings
		}
	}
	defaults := db.DefaultACLSettings()
	defaults.ServerID = serverID
	return defaults
}

func (a *APIServer) buildBlacklistKickMessage(playerName, serverID, reason string) string {
	settings := a.getResolvedACLSettings(serverID)
	resolvedReason := strings.TrimSpace(reason)
	if settings != nil && settings.BlacklistEnabled && strings.TrimSpace(settings.DefaultMessage) != "" {
		resolvedReason = strings.TrimSpace(settings.DefaultMessage)
	}
	if resolvedReason == "" {
		resolvedReason = "你已被封禁"
	}
	if playerName == "" {
		playerName = "未知玩家"
	}
	return fmt.Sprintf("黑名单用户\n§7玩家名字：%s\n§7原因：%s", playerName, resolvedReason)
}

// reloadServersUsingOutbound reloads running servers and proxy ports that reference
// the edited proxy outbound node, so a single-node edit takes effect without a manual restart.
func (a *APIServer) reloadServersUsingOutbound(name string) {
	name = strings.TrimSpace(name)
	if name == "" || a.proxyController == nil || a.proxyOutboundHandler == nil {
		return
	}

	if a.configMgr != nil {
		for _, serverCfg := range a.configMgr.GetAllServers() {
			if serverCfg == nil {
				continue
			}
			if !a.proxyController.IsServerRunning(serverCfg.ID) {
				continue
			}
			if !containsString(a.proxyOutboundHandler.listServerCandidateNodes(serverCfg), name) {
				continue
			}
			_ = a.proxyController.ReloadServer(serverCfg.ID)
		}
	}

	if a.proxyPortConfigMgr != nil {
		for _, portCfg := range a.proxyPortConfigMgr.GetAllPorts() {
			if portCfg == nil || !portCfg.Enabled {
				continue
			}
			if containsString(a.proxyOutboundHandler.listPortCandidateNodes(portCfg), name) {
				_ = a.proxyController.ReloadProxyPorts()
				break
			}
		}
	}
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// NewAPIServer creates a new API server instance.
func NewAPIServer(
	globalConfig *config.GlobalConfig,
	configPath string,
	configMgr *config.ConfigManager,
	sessionMgr *session.SessionManager,
	database *db.Database,
	keyRepo *db.APIKeyRepository,
	playerRepo *db.PlayerRepository,
	sessionRepo *db.SessionRepository,
	mon *monitor.Monitor,
	proxyController ProxyController,
	aclManager *acl.ACLManager,
	proxyOutboundHandler *ProxyOutboundHandler,
	proxyPortConfigMgr *config.ProxyPortConfigManager,
) *APIServer {
	// Set Gin to release mode for production
	gin.SetMode(gin.ReleaseMode)

	// Create Prometheus metrics if monitor is available
	var promMetrics *monitor.PrometheusMetrics
	if mon != nil {
		promMetrics = monitor.NewPrometheusMetrics(mon)
	}

	apiCtx, apiCancel := context.WithCancel(context.Background())
	api := &APIServer{
		router:               gin.New(),
		lifecycleCtx:         apiCtx,
		lifecycleCancel:      apiCancel,
		globalConfig:         globalConfig,
		configPath:           strings.TrimSpace(configPath),
		configMgr:            configMgr,
		sessionMgr:           sessionMgr,
		db:                   database,
		keyRepo:              keyRepo,
		playerRepo:           playerRepo,
		sessionRepo:          sessionRepo,
		monitor:              mon,
		promMetrics:          promMetrics,
		proxyController:      proxyController,
		aclManager:           aclManager,
		proxyOutboundHandler: proxyOutboundHandler,
		proxyPortConfigMgr:   proxyPortConfigMgr,
		serverLatencyHistory: newServerLatencyHistoryStore(globalConfig),
	}
	api.ensureKeyServices()

	if api.proxyOutboundHandler != nil {
		api.proxyOutboundHandler.SetLifecycleContext(api.serverContext())
		api.proxyOutboundHandler.SetOutboundReloadHook(api.reloadServersUsingOutbound)
		api.proxyOutboundHandler.portConfigMgr = proxyPortConfigMgr
		api.proxyOutboundHandler.prepareRename = api.prepareOutboundRename
	}

	api.registerSessionPersisterMetrics()
	api.setupRoutes()
	return api
}

// setupRoutes configures all API routes.
func (a *APIServer) setupRoutes() {
	// Add recovery middleware that logs panic reason to file + crash report
	a.router.Use(gin.CustomRecoveryWithWriter(gin.DefaultErrorWriter, func(c *gin.Context, err any) {
		route := c.FullPath()
		if route == "" {
			route = c.Request.Method + " " + c.Request.URL.Path
		}
		logger.ReportAPIPanic(route, err)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "internal server error",
		})
	}))

	// Dynamic dashboard routing - checks config on each request
	a.router.NoRoute(a.dynamicDashboardHandler())

	// Public (no-auth) endpoints for status display
	public := a.router.Group("/api/public")
	{
		public.GET("/status", a.getPublicStatus)
		public.GET("/version", a.getVersion)
	}

	// Public web status page (no auth)
	web := a.router.Group("/api/web")
	{
		web.GET("/index", a.getWebIndex)
		web.GET("/index-api", a.getWebIndexAPI)
		web.GET("/servers/:id/latency-history", a.getWebServerLatencyHistory)
	}

	// API routes group
	api := a.router.Group("/api")
	{
		// Apply authentication middleware
		api.Use(a.authMiddleware())

		// 供前端判断登录状态。登录弹窗用 ?strict=1 校验用户输入的密码：
		// 空密码一律拒绝；非空则复用 authMiddleware 的判定（服务端未设密码时
		// 任何非空值都能通过，但此时根本不会弹登录框）。
		api.GET("/auth/check", func(c *gin.Context) {
			if c.Query("strict") == "1" && strings.TrimSpace(c.GetHeader("X-API-Key")) == "" {
				respondError(c, http.StatusUnauthorized, "需要 API Key", "")
				return
			}
			respondSuccess(c, gin.H{"authenticated": true})
		})

		// Prometheus metrics endpoint (moved to /api/metrics)
		api.GET("/metrics", a.getMetrics)

		// Server management endpoints
		api.GET("/servers", a.getServers)
		api.GET("/servers/latency-overview", a.getServerLatencyOverview)
		serverAdminGroup := api.Group("/servers")
		serverAdminGroup.Use(a.requireAdminMiddleware())
		serverAdminGroup.GET("/disconnect-reports", a.getDisconnectReports)
		serverAdminGroup.GET("/:id/last-disconnect", a.getLastDisconnectReport)
		serverAdminGroup.POST("", a.createServer)
		serverAdminGroup.PUT("/:id", a.updateServer)
		serverAdminGroup.DELETE("/:id", a.deleteServer)
		serverAdminGroup.POST("/:id/start", a.startServer)
		serverAdminGroup.POST("/:id/stop", a.stopServer)
		serverAdminGroup.POST("/:id/reload", a.reloadServer)
		serverAdminGroup.POST("/:id/sessions/:sessionID/close", a.closeSession)
		serverAdminGroup.POST("/:id/hide", a.hideServer)
		serverAdminGroup.POST("/:id/show", a.showServer)
		// Backward-compatible aliases: the old disable/enable toggle now only
		// controls visibility on the public status page (display-only).
		serverAdminGroup.POST("/:id/disable", a.hideServer)
		serverAdminGroup.POST("/:id/enable", a.showServer)
		api.GET("/servers/:id/latency", a.getServerLatency)
		api.GET("/servers/:id/latency-history", a.getWebServerLatencyHistory)
		if a.proxyOutboundHandler != nil {
			api.GET("/servers/:id/node-latency", a.proxyOutboundHandler.GetServerNodeLatency)
			api.GET("/servers/:id/node-latency-history", a.proxyOutboundHandler.GetServerNodeLatencyHistory)
			api.GET("/servers/:id/current-node", a.proxyOutboundHandler.GetServerCurrentNode)
			serverAdminGroup.POST("/:id/switch-node", a.proxyOutboundHandler.SwitchServerNode)
			api.GET("/servers/:id/blocked-nodes", a.proxyOutboundHandler.GetServerBlockedNodes)
			serverAdminGroup.POST("/:id/block-node", a.proxyOutboundHandler.BlockServerNode)
			serverAdminGroup.POST("/:id/unblock-node", a.proxyOutboundHandler.UnblockServerNode)
		}

		// Session endpoints
		api.GET("/sessions", a.getSessions)
		api.GET("/sessions/history", a.getSessionHistory)
		sessionAdminGroup := api.Group("/sessions")
		sessionAdminGroup.Use(a.requireAdminMiddleware())
		sessionAdminGroup.DELETE("/history", a.clearSessionHistory)
		sessionAdminGroup.DELETE("/history/:id", a.deleteSessionHistory)
		sessionAdminGroup.DELETE("/:id", a.kickSession)

		// Log endpoints
		api.GET("/logs", a.getLogFiles)
		api.GET("/logs/:filename", a.getLogContent)
		logAdminGroup := api.Group("/logs")
		logAdminGroup.Use(a.requireAdminMiddleware())
		logAdminGroup.DELETE("", a.clearAllLogs)
		logAdminGroup.DELETE("/:filename", a.deleteLogFile)

		// Player endpoints
		api.GET("/players", a.getPlayers)
		api.GET("/players/:name", a.getPlayer)
		playerAdminGroup := api.Group("/players")
		playerAdminGroup.Use(a.requireAdminMiddleware())
		playerAdminGroup.POST("/:name/kick", a.kickPlayer)
		playerAdminGroup.DELETE("/:name", a.deletePlayer)

		// API key management endpoints
		keyAdminGroup := api.Group("/keys")
		keyAdminGroup.Use(a.requireAdminMiddleware())
		keyAdminGroup.POST("", a.createAPIKey)
		keyAdminGroup.DELETE("/:key", a.deleteAPIKey)

		// System stats endpoints
		api.GET("/stats/system", a.getSystemStats)
		api.GET("/config", a.getConfig)
		configAdminGroup := api.Group("/config")
		configAdminGroup.Use(a.requireAdminMiddleware())
		configAdminGroup.PUT("", a.updateConfig)
		configAdminGroup.PUT("/entry-path", a.updateEntryPath)
		configAdminGroup.PUT("/max-session-records", a.updateMaxSessionRecords)

		// Goroutine management endpoints (for debugging)
		debugGroup := api.Group("/debug")
		{
			debugGroup.Use(a.requireAdminMiddleware())
			debugGroup.GET("/goroutines", a.getGoroutines)
			debugGroup.GET("/goroutines/stats", a.getGoroutineStats)
			debugGroup.GET("/session-persister", a.getSessionPersisterStats)
			debugGroup.GET("/goroutines/pprof", a.getGoroutinePprof)
			debugGroup.Any("/pprof/*action", a.handlePprof)
			debugGroup.POST("/goroutines/cancel/:id", a.cancelGoroutine)
			debugGroup.POST("/goroutines/cancel-all", a.cancelAllGoroutines)
			debugGroup.POST("/goroutines/cancel-component/:component", a.cancelGoroutinesByComponent)
			debugGroup.POST("/gc", a.forceGC)
		}

		// Ping endpoint for checking remote server status
		api.GET("/ping/:address", a.pingServer)
		api.POST("/ping", a.pingServerPost)

		// ACL (Access Control List) endpoints
		// Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8
		aclGroup := api.Group("/acl")
		{
			aclAdminGroup := aclGroup.Group("")
			aclAdminGroup.Use(a.requireAdminMiddleware())
			// Blacklist endpoints
			aclGroup.GET("/blacklist", a.getBlacklist)
			aclAdminGroup.POST("/blacklist", a.addToBlacklist)
			aclAdminGroup.PUT("/blacklist/:name/enabled", a.updateBlacklistEnabled)
			aclAdminGroup.DELETE("/blacklist/:name", a.removeFromBlacklist)

			// Whitelist endpoints
			aclGroup.GET("/whitelist", a.getWhitelist)
			aclAdminGroup.POST("/whitelist", a.addToWhitelist)
			aclAdminGroup.PUT("/whitelist/:name/enabled", a.updateWhitelistEnabled)
			aclAdminGroup.DELETE("/whitelist/:name", a.removeFromWhitelist)

			// Settings endpoints
			aclGroup.GET("/settings", a.getACLSettings)
			aclAdminGroup.PUT("/settings", a.updateACLSettings)
		}

		// Proxy outbound endpoints
		// Requirements: 4.3, 5.3
		if a.proxyOutboundHandler != nil {
			proxyOutboundGroup := api.Group("/proxy-outbounds")
			proxyOutboundAdminGroup := proxyOutboundGroup.Group("")
			proxyOutboundAdminGroup.Use(a.requireAdminMiddleware())
			{
				proxyOutboundGroup.GET("", a.proxyOutboundHandler.ListProxyOutbounds)
				proxyOutboundAdminGroup.POST("", a.proxyOutboundHandler.CreateProxyOutbound)
				proxyOutboundAdminGroup.POST("/parse-import", a.proxyOutboundHandler.ParseImportContent)
				proxyOutboundAdminGroup.POST("/export", a.proxyOutboundHandler.ExportProxyOutbounds)
				// New endpoints with name in body (recommended for special characters)
				proxyOutboundGroup.POST("/test", a.proxyOutboundHandler.TestProxyOutboundByBody)
				proxyOutboundGroup.POST("/batch-test", a.proxyOutboundHandler.BatchTestProxyOutbounds)
				proxyOutboundGroup.POST("/detailed-test", a.proxyOutboundHandler.DetailedTestProxyOutbound)
				proxyOutboundGroup.POST("/test-mcbe", a.proxyOutboundHandler.TestMCBEUDP)
				proxyOutboundGroup.POST("/health", a.proxyOutboundHandler.GetProxyOutboundHealthByBody)
				proxyOutboundGroup.POST("/fetch-subscription", a.proxyOutboundHandler.FetchSubscription)
				proxyOutboundGroup.POST("/get", a.proxyOutboundHandler.GetProxyOutboundByBody)
				proxyOutboundAdminGroup.POST("/update", a.proxyOutboundHandler.UpdateProxyOutboundByBody)
				proxyOutboundAdminGroup.POST("/delete", a.proxyOutboundHandler.DeleteProxyOutboundByBody)
				proxyOutboundAdminGroup.POST("/block-auto-select", a.proxyOutboundHandler.BlockProxyOutboundAutoSelectByBody)
				proxyOutboundAdminGroup.POST("/block-auto-select/batch", a.proxyOutboundHandler.BatchBlockProxyOutboundAutoSelectByBody)
				proxyOutboundAdminGroup.POST("/unblock-auto-select", a.proxyOutboundHandler.UnblockProxyOutboundAutoSelectByBody)
				proxyOutboundAdminGroup.POST("/unblock-auto-select/batch", a.proxyOutboundHandler.BatchUnblockProxyOutboundAutoSelectByBody)
				proxyOutboundGroup.GET("/latency-overview", a.proxyOutboundHandler.GetProxyOutboundLatencyOverview)
				// Group statistics endpoints (must be before /:name to avoid conflicts)
				// Requirements: 8.1, 8.2, 8.3, 8.4
				proxyOutboundGroup.GET("/groups", a.proxyOutboundHandler.ListGroups)
				proxyOutboundGroup.GET("/groups/:name", a.proxyOutboundHandler.GetGroup)
				// Legacy endpoints with name in URL (kept for compatibility)
				proxyOutboundGroup.GET("/:name/latency-history", a.proxyOutboundHandler.GetProxyOutboundLatencyHistory)
				proxyOutboundGroup.GET("/:name", a.proxyOutboundHandler.GetProxyOutbound)
				proxyOutboundAdminGroup.PUT("/:name", a.proxyOutboundHandler.UpdateProxyOutbound)
				proxyOutboundAdminGroup.DELETE("/:name", a.proxyOutboundHandler.DeleteProxyOutbound)
				proxyOutboundGroup.POST("/:name/test", a.proxyOutboundHandler.TestProxyOutbound)
				proxyOutboundGroup.GET("/:name/health", a.proxyOutboundHandler.GetProxyOutboundHealth)
			}

			proxySubscriptionGroup := api.Group("/proxy-subscriptions")
			proxySubscriptionAdminGroup := proxySubscriptionGroup.Group("")
			proxySubscriptionAdminGroup.Use(a.requireAdminMiddleware())
			{
				proxySubscriptionGroup.GET("", a.proxyOutboundHandler.ListProxySubscriptions)
				proxySubscriptionAdminGroup.POST("", a.proxyOutboundHandler.CreateProxySubscription)
				proxySubscriptionAdminGroup.POST("/update-all", a.proxyOutboundHandler.UpdateAllProxySubscriptions)
				proxySubscriptionAdminGroup.PUT("/:id", a.proxyOutboundHandler.UpdateProxySubscription)
				proxySubscriptionAdminGroup.DELETE("/:id", a.proxyOutboundHandler.DeleteProxySubscription)
				proxySubscriptionAdminGroup.POST("/:id/update", a.proxyOutboundHandler.UpdateProxySubscriptionNow)
			}
		}

		// Proxy port endpoints
		if a.proxyPortConfigMgr != nil {
			proxyPortGroup := api.Group("/proxy-ports")
			proxyPortAdminGroup := proxyPortGroup.Group("")
			proxyPortAdminGroup.Use(a.requireAdminMiddleware())
			{
				proxyPortGroup.GET("", a.getProxyPorts)
				proxyPortGroup.GET("/:id/runtime", a.getProxyPortRuntime)
				proxyPortAdminGroup.POST("", a.createProxyPort)
				proxyPortAdminGroup.POST("/bulk", a.createProxyPortsBulk)
				proxyPortAdminGroup.POST("/identities", a.createSecureIdentity)
				proxyPortAdminGroup.POST("/profile/validate", a.validateSecureProfile)
				proxyPortAdminGroup.POST("/:id/export", a.exportSecurePort)
				proxyPortAdminGroup.POST("/:id/share", a.shareProxyPort)
				proxyPortAdminGroup.POST("/bulk-share", a.shareProxyPortsBulk)
				proxyPortAdminGroup.PUT("/:id", a.updateProxyPort)
				proxyPortAdminGroup.DELETE("/:id", a.deleteProxyPort)
				proxyPortGroup.POST("/:id/test", a.testProxyPort)
			}
		}

		// Network settings: outgoing interface + destination rules
		networkGroup := api.Group("/network")
		networkAdminGroup := networkGroup.Group("")
		networkAdminGroup.Use(a.requireAdminMiddleware())
		{
			networkGroup.GET("", a.getNetworkConfig)
			networkGroup.GET("/interfaces", a.getNetworkInterfaces)
			networkGroup.POST("/test", a.testNetworkRoute)
			networkAdminGroup.PUT("", a.updateNetworkConfig)
		}
	}
}

func mergeRequestContext(base context.Context, shutdown context.Context) (context.Context, context.CancelFunc) {
	if base == nil {
		base = context.Background()
	}
	if shutdown == nil {
		return context.WithCancel(base)
	}
	ctx, cancel := context.WithCancel(base)
	go func() {
		select {
		case <-ctx.Done():
		case <-shutdown.Done():
			cancel()
		}
	}()
	return ctx, cancel
}

func (a *APIServer) serverContext() context.Context {
	if a == nil {
		return context.Background()
	}
	a.lifecycleMu.RLock()
	ctx := a.lifecycleCtx
	a.lifecycleMu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (a *APIServer) requestContext(c *gin.Context) (context.Context, context.CancelFunc) {
	if c == nil || c.Request == nil {
		return mergeRequestContext(context.Background(), a.serverContext())
	}
	return mergeRequestContext(c.Request.Context(), a.serverContext())
}

// Start starts the API server on the specified address.
func (a *APIServer) Start(addr string) error {
	a.lifecycleMu.Lock()
	if a.lifecycleCancel != nil {
		a.lifecycleCancel()
	}
	a.lifecycleCtx, a.lifecycleCancel = context.WithCancel(context.Background())
	apiCtx := a.lifecycleCtx
	a.lifecycleMu.Unlock()
	if a.proxyOutboundHandler != nil {
		a.proxyOutboundHandler.SetLifecycleContext(apiCtx)
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	a.server = &http.Server{
		Addr:    addr,
		Handler: a.router,
		BaseContext: func(net.Listener) context.Context {
			return apiCtx
		},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		if err := a.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Error("API server error: %v", err)
		}
	}()

	return nil
}

// Stop gracefully stops the API server.
func (a *APIServer) Stop() error {
	a.ensureKeyServices()
	if a.accessLog != nil {
		if err := a.accessLog.Flush(2 * time.Second); err != nil {
			logger.Warn("API access log flush on stop: %v", err)
		}
		a.accessLog.Stop()
	}
	a.lifecycleMu.RLock()
	cancelLifecycle := a.lifecycleCancel
	a.lifecycleMu.RUnlock()
	if cancelLifecycle != nil {
		cancelLifecycle()
	}
	if a.server == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return a.server.Shutdown(ctx)
}

// APIResponse represents a unified API response format.
type APIResponse struct {
	Success bool        `json:"success"`
	Msg     string      `json:"msg"`
	Data    interface{} `json:"data,omitempty"`
}

// respondError sends an error response with unified format.
func respondError(c *gin.Context, code int, message string, details string) {
	msg := message
	if details != "" {
		msg = message + ": " + details
	}
	c.JSON(code, APIResponse{
		Success: false,
		Msg:     msg,
		Data:    nil,
	})
}

// respondSuccess sends a success response with unified format.
func respondSuccess(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, APIResponse{
		Success: true,
		Msg:     "操作成功",
		Data:    data,
	})
}

// respondSuccessWithMsg sends a success response with custom message.
func respondSuccessWithMsg(c *gin.Context, msg string, data interface{}) {
	c.JSON(http.StatusOK, APIResponse{
		Success: true,
		Msg:     msg,
		Data:    data,
	})
}

// authMiddleware validates API key authentication.
// If no API keys are configured, authentication is skipped.
func (a *APIServer) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		a.ensureKeyServices()

		// Get API key from header
		apiKey := c.GetHeader("X-API-Key")
		isLocal := isLocalRequest(c)
		c.Set(ctxAuthIsLocal, isLocal)

		// Check config.json api_key first
		configKeySet := a.globalConfig != nil && a.globalConfig.APIKey != ""
		if configKeySet {
			if configAPIKeyEqual(apiKey, a.globalConfig.APIKey) {
				c.Set(ctxAuthAnyKeyConfigured, true)
				c.Set(ctxAuthIsAdmin, true)
				c.Next()
				return
			}
		}

		// Check the in-memory snapshot of database API keys
		var keySnap *apiKeySnapshot
		if a.keyCache != nil {
			snap, err := a.keyCache.snapshot()
			if err != nil {
				respondError(c, http.StatusInternalServerError, "检查 API Key 失败", err.Error())
				c.Abort()
				return
			}
			keySnap = snap
		}
		dbHasKeys := keySnap != nil && keySnap.hasAny

		// If no API keys configured (neither in config nor database), skip authentication
		anyKeyConfigured := configKeySet || dbHasKeys
		c.Set(ctxAuthAnyKeyConfigured, anyKeyConfigured)
		if !anyKeyConfigured {
			c.Next()
			return
		}

		// API key is required at this point
		if apiKey == "" {
			respondError(c, http.StatusUnauthorized, "需要 API Key", "缺少 X-API-Key 请求头")
			c.Abort()
			return
		}

		// Validate API key against the snapshot
		if a.keyRepo == nil {
			respondError(c, http.StatusInternalServerError, "API Key 存储未初始化", "")
			c.Abort()
			return
		}
		key, ok := keySnap.lookup(apiKey)
		if !ok {
			respondError(c, http.StatusUnauthorized, "API Key 无效", "提供的 API Key 不正确")
			c.Abort()
			return
		}

		// Log access asynchronously (Requirements 10.4)
		a.accessLog.enqueue(apiKey, c.Request.URL.Path)

		// Store key info in context for later use
		c.Set("api_key", key)
		c.Set(ctxAuthIsAdmin, key.IsAdmin)
		c.Next()
	}
}

func (a *APIServer) requireAdminMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if isAdminRequest(c) {
			c.Next()
			return
		}
		respondError(c, http.StatusForbidden, "需要管理员权限", "")
		c.Abort()
	}
}

// ValidateAPIKey checks if an API key is valid.
// Returns true if valid, false otherwise.
func (a *APIServer) ValidateAPIKey(apiKey string) bool {
	a.ensureKeyServices()

	configKeySet := a.globalConfig != nil && a.globalConfig.APIKey != ""
	if configKeySet && configAPIKeyEqual(apiKey, a.globalConfig.APIKey) {
		return true
	}

	anyKeyConfigured := configKeySet
	if a.keyCache != nil {
		snap, err := a.keyCache.snapshot()
		if err != nil {
			return false
		}
		if snap != nil {
			anyKeyConfigured = anyKeyConfigured || snap.hasAny
			if apiKey != "" {
				if _, ok := snap.lookup(apiKey); ok {
					return true
				}
			}
		}
	}

	if !anyKeyConfigured {
		return true
	}

	return false
}

// Server Management Handlers

// getServers returns the list of all server configurations.
// GET /api/servers
func (a *APIServer) getServers(c *gin.Context) {
	servers := a.proxyController.GetAllServerStatuses()
	respondSuccess(c, servers)
}

// createServer creates a new server configuration.
// POST /api/servers
func (a *APIServer) createServer(c *gin.Context) {
	var serverCfg config.ServerConfig
	if err := c.ShouldBindJSON(&serverCfg); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if err := a.configMgr.AddServer(&serverCfg); err != nil {
		respondError(c, http.StatusBadRequest, "Failed to create server", err.Error())
		return
	}

	// 显式启动 listener，不再依赖 fsnotify -> Reload 触发链。
	// 同进程改写自己的 config.json 时，fsnotify 偶发延迟 / 丢事件
	// （Windows 下尤甚），导致"新建成功但 listener 未起来"。
	if serverCfg.Enabled && a.proxyController != nil {
		if !a.proxyController.IsServerRunning(serverCfg.ID) {
			if err := a.proxyController.StartServer(serverCfg.ID); err != nil {
				// 不阻断创建流程，记到响应里供前端展示
				logger.Error("Failed to start listener for new server %s: %v", serverCfg.ID, err)
			}
		}
	}

	// Return the created server with status
	status := a.proxyController.GetServerStatus(serverCfg.ID)
	activeSessions := a.proxyController.GetActiveSessionsForServer(serverCfg.ID)
	respondSuccess(c, serverCfg.ToDTO(status, activeSessions))
}

// updateServer updates an existing server configuration.
// PUT /api/servers/:id
func (a *APIServer) updateServer(c *gin.Context) {
	serverID := c.Param("id")

	var serverCfg config.ServerConfig
	if err := c.ShouldBindJSON(&serverCfg); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	// 路由参数是唯一可信目标；请求体 id 仅用于兼容输入，并在此覆盖为路径 id。
	serverCfg.ID = serverID

	if validator, ok := a.proxyController.(interface {
		ValidateServerTransportChange(*config.ServerConfig) error
	}); ok {
		if err := validator.ValidateServerTransportChange(&serverCfg); err != nil {
			respondError(c, http.StatusConflict, "存在活动连接，请等待空闲后切换传输模式", err.Error())
			return
		}
	}
	if err := a.configMgr.UpdateServer(serverID, &serverCfg); err != nil {
		respondError(c, http.StatusNotFound, "Failed to update server", err.Error())
		return
	}

	// 让 listener 状态与最新配置严格一致：
	// - 如果在跑：ReloadServer 会按新配置 stop+start
	// - 如果没在跑且新配置 enabled：直接 StartServer，避免依赖 fsnotify
	// - 如果在跑但新配置 disabled：StopServer
	if a.proxyController != nil {
		running := a.proxyController.IsServerRunning(serverID)
		switch {
		case running && serverCfg.Enabled:
			if err := a.proxyController.ReloadServer(serverID); err != nil {
				logger.Error("Failed to reload server %s after config update: %v", serverID, err)
				respondError(c, http.StatusConflict, "配置已保存但未应用，原连接保留；请等待空闲后重试", err.Error())
				return
			}
		case running && !serverCfg.Enabled:
			if err := a.proxyController.StopServer(serverID); err != nil {
				logger.Error("Failed to stop server %s after disable: %v", serverID, err)
			}
		case !running && serverCfg.Enabled:
			if err := a.proxyController.StartServer(serverID); err != nil {
				logger.Error("Failed to start server %s after enable: %v", serverID, err)
			}
		}
	}

	// Return the updated server with status
	status := a.proxyController.GetServerStatus(serverID)
	activeSessions := a.proxyController.GetActiveSessionsForServer(serverID)
	respondSuccess(c, serverCfg.ToDTO(status, activeSessions))
}

// deleteServer removes a server configuration.
// DELETE /api/servers/:id
func (a *APIServer) deleteServer(c *gin.Context) {
	serverID := c.Param("id")

	// Stop the server if running
	if a.proxyController.IsServerRunning(serverID) {
		if err := a.proxyController.StopServer(serverID); err != nil {
			respondError(c, http.StatusInternalServerError, "Failed to stop server before deletion", err.Error())
			return
		}
	}

	if err := a.configMgr.DeleteServer(serverID); err != nil {
		respondError(c, http.StatusNotFound, "Failed to delete server", err.Error())
		return
	}
	if a.serverLatencyHistory != nil {
		a.serverLatencyHistory.Delete(serverID)
	}

	respondSuccessWithMsg(c, "服务器删除成功", nil)
}

// startServer starts the proxy for a specific server.
// POST /api/servers/:id/start
func (a *APIServer) startServer(c *gin.Context) {
	serverID := c.Param("id")

	if err := a.proxyController.StartServer(serverID); err != nil {
		respondError(c, http.StatusBadRequest, "Failed to start server", err.Error())
		return
	}

	respondSuccess(c, map[string]string{"status": "running"})
}

// stopServer stops the proxy for a specific server.
// POST /api/servers/:id/stop
func (a *APIServer) stopServer(c *gin.Context) {
	serverID := c.Param("id")

	if err := a.proxyController.StopServer(serverID); err != nil {
		respondError(c, http.StatusBadRequest, "Failed to stop server", err.Error())
		return
	}

	respondSuccess(c, map[string]string{"status": "stopped"})
}

// reloadServer reloads a specific server configuration without affecting others.
// POST /api/servers/:id/reload
func (a *APIServer) reloadServer(c *gin.Context) {
	serverID := c.Param("id")

	if err := a.proxyController.ReloadServer(serverID); err != nil {
		respondError(c, http.StatusBadRequest, "Failed to reload server", err.Error())
		return
	}

	// Get updated status
	status := a.proxyController.GetServerStatus(serverID)
	respondSuccess(c, map[string]string{"status": status})
}

// hideServer hides a server from the public status page (/api/web/index).
// This is display-only: it does NOT affect the listener, running state, or
// client connections. Use start/stop/reload (or the "enabled" flag) to
// actually control the server.
// POST /api/servers/:id/hide   (alias: POST /api/servers/:id/disable)
func (a *APIServer) hideServer(c *gin.Context) {
	a.setServerHidden(c, true)
}

// showServer shows a server on the public status page (/api/web/index).
// POST /api/servers/:id/show   (alias: POST /api/servers/:id/enable)
func (a *APIServer) showServer(c *gin.Context) {
	a.setServerHidden(c, false)
}

// setServerHidden toggles whether a server appears on the public status page.
func (a *APIServer) setServerHidden(c *gin.Context, hidden bool) {
	serverID := c.Param("id")

	serverCfg, exists := a.configMgr.GetServer(serverID)
	if !exists {
		respondError(c, http.StatusNotFound, "Server not found", "No server found with the specified ID")
		return
	}

	serverCfg.Hidden = hidden
	if err := a.configMgr.UpdateServer(serverID, serverCfg); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to update server visibility", err.Error())
		return
	}

	respondSuccess(c, map[string]bool{"hidden": hidden})
}

// buildServerLatencyInfo builds latency/MOTD info for a server without writing a response.
func (a *APIServer) buildServerLatencyInfo(serverID string) map[string]interface{} {
	// Try to get detailed latency info with MOTD if available
	if provider, ok := a.proxyController.(LatencyInfoProvider); ok {
		latency, online, motd, found := provider.GetServerLatencyInfoRaw(serverID)
		if found {
			response := map[string]interface{}{
				"server_id": serverID,
				"latency":   latency,
				"online":    online,
				"motd":      motd,
				"source":    "proxy",
			}
			// Parse MOTD if available
			if motd != "" {
				response["parsed_motd"] = parseMOTD(motd)
			}
			return a.recordServerLatencyInfo(a.applyLastKnownLatency(response))
		}
	}

	// Fallback to simple latency
	latency, ok := a.proxyController.GetServerLatency(serverID)
	if ok {
		online := latency >= 0
		return a.recordServerLatencyInfo(a.applyLastKnownLatency(map[string]interface{}{
			"server_id": serverID,
			"latency":   latency,
			"online":    online,
			"source":    "proxy",
		}))
	}

	if a.configMgr != nil {
		if serverCfg, exists := a.configMgr.GetServer(serverID); exists {
			host := strings.TrimSpace(serverCfg.TargetIP)
			if host == "" {
				host = serverCfg.GetResolvedIP()
			}
			if host == "" {
				host = serverCfg.Target
			}
			port := serverCfg.Port
			if port <= 0 {
				port = 19132
			}
			if strings.TrimSpace(host) != "" {
				address := net.JoinHostPort(host, strconv.Itoa(port))
				ping := a.doPing(address)
				response := map[string]interface{}{
					"server_id": serverID,
					"latency":   ping.Latency,
					"online":    ping.Online,
					"motd":      ping.MOTD,
					"source":    "direct",
				}
				if ping.ParsedMOTD != nil {
					response["parsed_motd"] = ping.ParsedMOTD
				}
				if ping.Error != "" {
					response["error"] = ping.Error
				}
				return a.recordServerLatencyInfo(response)
			}
		}
	}

	// Return not_found flag to avoid browser console errors
	return a.recordServerLatencyInfo(map[string]interface{}{
		"server_id": serverID,
		"latency":   -1,
		"online":    false,
		"not_found": true,
	})
}

// getServerLatency returns the cached latency for a server.
// GET /api/servers/:id/latency
func (a *APIServer) getServerLatency(c *gin.Context) {
	serverID := c.Param("id")
	respondSuccess(c, a.buildServerLatencyInfo(serverID))
}

// Session and Player Handlers

func rawUDPClientIdentityKey(raw config.RawUDPClientStatsDTO) string {
	if v := strings.TrimSpace(raw.SessionKey); v != "" {
		return v
	}
	if v := strings.TrimSpace(raw.Client); v != "" {
		return v
	}
	return strings.TrimSpace(raw.ClientAddr)
}

func rawUDPClientLastSeen(raw config.RawUDPClientStatsDTO, now time.Time) time.Time {
	var idleMs int64
	for _, value := range []int64{raw.SinceClientMs, raw.SinceTargetMs} {
		if value <= 0 {
			continue
		}
		if idleMs == 0 || value < idleMs {
			idleMs = value
		}
	}
	if idleMs > 0 {
		return now.Add(-time.Duration(idleMs) * time.Millisecond)
	}
	return now
}

func rawUDPClientDurationSeconds(raw config.RawUDPClientStatsDTO, now time.Time) int64 {
	if !raw.ConnectedAt.IsZero() {
		duration := int64(now.Sub(raw.ConnectedAt).Seconds())
		if duration > 0 {
			return duration
		}
		return 0
	}
	if raw.DurationSeconds > 0 {
		return raw.DurationSeconds
	}
	return 0
}

func rawUDPClientStartTime(raw config.RawUDPClientStatsDTO, now time.Time) time.Time {
	if !raw.ConnectedAt.IsZero() {
		return raw.ConnectedAt
	}
	if raw.DurationSeconds > 0 {
		return now.Add(-time.Duration(raw.DurationSeconds) * time.Second)
	}
	return now
}

func applyRawUDPClientStatsToSessionDTO(dto session.SessionDTO, raw config.RawUDPClientStatsDTO, now time.Time) session.SessionDTO {
	dto.Transport = "raknet"
	if raw.LoginParsed {
		dto.IdentitySource = "login"
		dto.LoginObserved = true
		dto.ConnectionPhase = "login_observed"
	}
	if clientAddr := strings.TrimSpace(raw.ClientAddr); clientAddr != "" {
		dto.ClientAddr = session.NormalizeClientAddress(clientAddr)
	}
	if playerName := strings.TrimSpace(raw.PlayerName); playerName != "" {
		dto.DisplayName = playerName
	}
	if playerUUID := strings.TrimSpace(raw.PlayerUUID); playerUUID != "" {
		dto.UUID = playerUUID
	}
	if playerXUID := strings.TrimSpace(raw.PlayerXUID); playerXUID != "" {
		dto.XUID = playerXUID
	}
	if !raw.ConnectedAt.IsZero() || raw.DurationSeconds > 0 {
		dto.StartTime = rawUDPClientStartTime(raw, now)
		dto.Duration = rawUDPClientDurationSeconds(raw, now)
	}
	lastSeen := rawUDPClientLastSeen(raw, now)
	if dto.LastSeen.IsZero() || lastSeen.After(dto.LastSeen) {
		dto.LastSeen = lastSeen
	}
	if raw.UpBytes > dto.BytesUp {
		dto.BytesUp = raw.UpBytes
	}
	if raw.DownBytes > dto.BytesDown {
		dto.BytesDown = raw.DownBytes
	}
	idleSeconds := int64(now.Sub(dto.LastSeen).Seconds())
	if idleSeconds < 0 {
		idleSeconds = 0
	}
	dto.IdleSeconds = idleSeconds
	return dto
}

func rawUDPClientStatsToSessionDTO(serverID string, raw config.RawUDPClientStatsDTO, now time.Time) session.SessionDTO {
	key := rawUDPClientIdentityKey(raw)
	if key == "" {
		key = fmt.Sprintf("raw_udp:%s:%s", serverID, raw.ClientAddr)
	}
	startTime := rawUDPClientStartTime(raw, now)
	lastSeen := rawUDPClientLastSeen(raw, now)
	idleSeconds := int64(now.Sub(lastSeen).Seconds())
	if idleSeconds < 0 {
		idleSeconds = 0
	}
	return session.SessionDTO{
		ConnectionInfo: session.ConnectionInfo{Transport: "raknet", IdentitySource: "login", LoginObserved: raw.LoginParsed, ConnectionPhase: "login_observed"},
		ID:             key,
		ClientAddr:     session.NormalizeClientAddress(strings.TrimSpace(raw.ClientAddr)),
		ServerID:       serverID,
		UUID:           strings.TrimSpace(raw.PlayerUUID),
		DisplayName:    strings.TrimSpace(raw.PlayerName),
		XUID:           strings.TrimSpace(raw.PlayerXUID),
		BytesUp:        raw.UpBytes,
		BytesDown:      raw.DownBytes,
		StartTime:      startTime,
		LastSeen:       lastSeen,
		Duration:       rawUDPClientDurationSeconds(raw, now),
		IdleSeconds:    idleSeconds,
	}
}

func (a *APIServer) indexRawUDPClients(servers []config.ServerConfigDTO) (map[string]config.RawUDPClientStatsDTO, map[string][]config.RawUDPClientStatsDTO) {
	byKey := make(map[string]config.RawUDPClientStatsDTO)
	byServer := make(map[string][]config.RawUDPClientStatsDTO)
	if len(servers) == 0 && a != nil && a.proxyController != nil {
		servers = a.proxyController.GetAllServerStatuses()
	}
	for _, server := range servers {
		for _, raw := range server.RawUDPClients {
			// 媒体会话由自身owner注册；它共用链路视图，但不能按地址合并进
			// RakNet会话，否则同端口重用时会把信令身份误标为游戏Login。
			if raw.Transport == "nethernet" {
				continue
			}
			key := rawUDPClientIdentityKey(raw)
			if key != "" {
				byKey[key] = raw
			}
			byServer[server.ID] = append(byServer[server.ID], raw)
		}
	}
	return byKey, byServer
}

func (a *APIServer) buildActiveSessionDTOs(servers []config.ServerConfigDTO) []session.SessionDTO {
	if a == nil || a.sessionMgr == nil {
		return []session.SessionDTO{}
	}
	now := time.Now()
	rawByKey, rawByServer := a.indexRawUDPClients(servers)
	sessions := a.sessionMgr.GetAllSessions()
	dtos := make([]session.SessionDTO, 0, len(sessions))
	seenRaw := make(map[string]bool)
	for _, sess := range sessions {
		dto := sess.ToDTO()
		if raw, ok := rawByKey[strings.TrimSpace(dto.ClientAddr)]; ok && dto.Transport != "nethernet" {
			dto = applyRawUDPClientStatsToSessionDTO(dto, raw, now)
			if key := rawUDPClientIdentityKey(raw); key != "" {
				seenRaw[key] = true
			}
		}
		dtos = append(dtos, dto)
	}
	for serverID, raws := range rawByServer {
		for _, raw := range raws {
			// Raw UDP may expose a short-lived pre-login diagnostic client. It is
			// not a player and must not appear in the online sessions list.
			if !raw.LoginParsed || strings.TrimSpace(raw.PlayerName) == "" {
				continue
			}
			key := rawUDPClientIdentityKey(raw)
			if key != "" && seenRaw[key] {
				continue
			}
			dtos = append(dtos, rawUDPClientStatsToSessionDTO(serverID, raw, now))
			if key != "" {
				seenRaw[key] = true
			}
		}
	}
	return dtos
}

// getSessions returns the list of all active sessions.
// GET /api/sessions
func (a *APIServer) getSessions(c *gin.Context) {
	respondSuccess(c, a.buildActiveSessionDTOs(nil))
}

// getSessionHistory returns historical session records from database.
// GET /api/sessions/history
// Query params: player (optional) - filter by player display name
func (a *APIServer) getSessionHistory(c *gin.Context) {
	if a.sessionRepo == nil {
		respondError(c, http.StatusInternalServerError, "Session repository not initialized", "")
		return
	}

	playerName := c.Query("player")

	var records []*session.SessionRecord
	var err error

	if playerName != "" {
		records, err = a.sessionRepo.GetByPlayerName(playerName)
	} else {
		records, err = a.sessionRepo.List(100, 0)
	}

	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to get session history", err.Error())
		return
	}

	respondSuccess(c, records)
}

// kickSession terminates a session (kicks the player).
// DELETE /api/sessions/:id
func (a *APIServer) kickSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		respondError(c, http.StatusBadRequest, "Session ID required", "")
		return
	}

	// 中继会话必须由传输 owner 关闭，不能只删展示记录留下媒体转发。
	for _, active := range a.sessionMgr.GetAllSessions() {
		snap := active.Snapshot()
		if snap.ID == sessionID && snap.Transport == "nethernet" {
			closer, ok := a.proxyController.(interface {
				CloseSession(string, string, string) bool
			})
			if !ok || !closer.CloseSession(snap.ServerID, sessionID, "管理员关闭中继连接") {
				respondError(c, http.StatusConflict, "中继连接状态已变化，请刷新后重试", "")
				return
			}
			respondSuccess(c, map[string]string{"message": "Relay terminated"})
			return
		}
	}
	// Find and remove the session
	removed := a.sessionMgr.RemoveByID(sessionID)
	if !removed {
		respondError(c, http.StatusNotFound, "Session not found", "")
		return
	}

	respondSuccess(c, map[string]string{"message": "Session terminated"})
}

// getPlayers returns the list of all known players.
// GET /api/players
func (a *APIServer) getPlayers(c *gin.Context) {
	// Default pagination
	limit := 100
	offset := 0

	keyword := strings.TrimSpace(c.Query("q"))
	players, err := a.playerRepo.Search(keyword, limit, offset)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to get players", err.Error())
		return
	}

	// 可信信令身份可供查看与搜索，但不写成游戏Login或累计玩家游戏时长。
	type playerView struct {
		db.PlayerDTO
		session.ConnectionInfo
	}
	dtos := make([]playerView, 0, len(players))
	byName := make(map[string]int)
	for _, player := range players {
		byName[player.DisplayName] = len(dtos)
		dtos = append(dtos, playerView{PlayerDTO: player.ToDTO()})
	}
	if a.sessionMgr != nil {
		for _, active := range a.sessionMgr.GetAllSessions() {
			snap := active.Snapshot()
			if snap.DisplayName == "" || (snap.Transport == "nethernet" && snap.IdentityVerification != "verified_signaling") {
				continue
			}
			q := strings.ToLower(keyword)
			if q != "" && !strings.Contains(strings.ToLower(snap.DisplayName), q) && !strings.Contains(strings.ToLower(snap.UUID), q) && !strings.Contains(strings.ToLower(snap.XUID), q) {
				continue
			}
			index, exists := byName[snap.DisplayName]
			if !exists {
				index = len(dtos)
				byName[snap.DisplayName] = index
				dtos = append(dtos, playerView{PlayerDTO: db.PlayerDTO{DisplayName: snap.DisplayName, FirstSeen: snap.StartTime, LastSeen: snap.LastSeen}})
			}
			dto := &dtos[index]
			// 多连接只合并身份，不重复累计已有持久化统计。
			if snap.LastSeen.After(dto.LastSeen) {
				dto.LastSeen = snap.LastSeen
			}
			if snap.UUID != "" {
				dto.UUID = snap.UUID
			}
			if snap.XUID != "" {
				dto.XUID = snap.XUID
			}
			dto.ConnectionInfo = snap.ConnectionInfo
		}
	}
	respondSuccess(c, dtos)
}

// getPlayer returns detailed statistics for a specific player.
// GET /api/players/:name
func (a *APIServer) getPlayer(c *gin.Context) {
	name := c.Param("name")

	player, err := a.playerRepo.GetByDisplayName(name)
	if err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "Player not found", "No player found with the specified name")
			return
		}
		respondError(c, http.StatusInternalServerError, "Failed to get player", err.Error())
		return
	}

	respondSuccess(c, player.ToDTO())
}

// KickPlayerRequest represents the request body for kicking a player.
type KickPlayerRequest struct {
	Reason string `json:"reason"`
}

// kickPlayer kicks a player by name with an optional reason.
// POST /api/players/:name/kick
func (a *APIServer) kickPlayer(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	var req KickPlayerRequest
	// Bind JSON but don't require it (reason is optional)
	_ = c.ShouldBindJSON(&req)

	kickedCount := 0
	if a.proxyController != nil {
		kickedCount = a.proxyController.KickPlayer(name, req.Reason)
	}

	if kickedCount == 0 {
		respondError(c, http.StatusNotFound, "玩家不在线", "Player is not online")
		return
	}

	respondSuccessWithMsg(c, "玩家已被踢出", map[string]interface{}{
		"player_name":  name,
		"kicked_count": kickedCount,
	})
}

// deletePlayer deletes a player record from the database.
// DELETE /api/players/:name
func (a *APIServer) deletePlayer(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	if err := a.playerRepo.DeleteByDisplayName(name); err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "玩家不存在", "Player not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "删除失败", err.Error())
		return
	}

	respondSuccessWithMsg(c, "玩家记录已删除", nil)
}

// API Key Management Handlers

// CreateAPIKeyRequest represents the request body for creating an API key.
type CreateAPIKeyRequest struct {
	Name    string `json:"name"`
	IsAdmin bool   `json:"is_admin"`
}

// createAPIKey creates a new API key.
// POST /api/keys
func (a *APIServer) createAPIKey(c *gin.Context) {
	if !isAdminRequest(c) {
		respondError(c, http.StatusForbidden, "需要管理员权限", "")
		return
	}

	var req CreateAPIKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	// Generate a random API key
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to generate API key", err.Error())
		return
	}
	keyStr := hex.EncodeToString(keyBytes)

	apiKey := &db.APIKey{
		Key:       keyStr,
		Name:      req.Name,
		CreatedAt: time.Now(),
		IsAdmin:   req.IsAdmin,
	}

	if err := a.keyRepo.Create(apiKey); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to create API key", err.Error())
		return
	}

	respondSuccess(c, apiKey)
}

// deleteAPIKey deletes an API key.
// DELETE /api/keys/:key
func (a *APIServer) deleteAPIKey(c *gin.Context) {
	if !isAdminRequest(c) {
		respondError(c, http.StatusForbidden, "需要管理员权限", "")
		return
	}
	key := c.Param("key")

	if err := a.keyRepo.Delete(key); err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "API key not found", "No API key found with the specified value")
			return
		}
		respondError(c, http.StatusInternalServerError, "Failed to delete API key", err.Error())
		return
	}

	respondSuccessWithMsg(c, "API key 已删除", nil)
}

// GetRouter returns the Gin router for testing purposes.
func (a *APIServer) GetRouter() *gin.Engine {
	return a.router
}

// System Stats Handlers

// getSystemStats returns system statistics including CPU, memory, disk, network, process, and Go runtime info.
// GET /api/stats/system
// Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6
func (a *APIServer) getSystemStats(c *gin.Context) {
	if a.monitor == nil {
		respondError(c, http.StatusInternalServerError, "Monitor not initialized", "System monitoring is not available")
		return
	}

	stats, err := a.monitor.GetSystemStats()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to get system stats", err.Error())
		return
	}

	respondSuccess(c, stats)
}

// getVersion returns the build version information (version, build time, git
// commit). No authentication required so the dashboard can show it anywhere.
// GET /api/public/version
func (a *APIServer) getVersion(c *gin.Context) {
	respondSuccess(c, map[string]interface{}{
		"version":    logger.Version,
		"build_time": logger.BuildTime,
		"git_commit": logger.GitCommit,
	})
}

// getPublicStatus returns a consolidated status snapshot without authentication.
// GET /api/public/status
func (a *APIServer) getPublicStatus(c *gin.Context) {
	var (
		stats    interface{}
		statsErr error
	)

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if a.monitor == nil {
			return
		}
		stats, statsErr = a.monitor.GetSystemStats()
	}()

	servers := a.proxyController.GetAllServerStatuses()

	// 新增信令身份不扩大公开接口的身份敏感字段。
	sessionDTOs := a.buildActiveSessionDTOs(servers)
	for i := range sessionDTOs {
		if sessionDTOs[i].Transport == "nethernet" {
			sessionDTOs[i].XUID = ""
			sessionDTOs[i].UUID = ""
		}
	}
	activeSessions := make(map[string][]session.SessionDTO)
	for _, dto := range sessionDTOs {
		activeSessions[dto.ServerID] = append(activeSessions[dto.ServerID], dto)
	}

	pings := a.collectCachedServerPings(servers, serverLatencyOverviewRunning)
	serverIDs := make([]string, 0, len(servers))
	for _, server := range servers {
		serverIDs = append(serverIDs, server.ID)
	}

	wg.Wait()

	response := map[string]interface{}{
		"stats":           stats,
		"servers":         servers,
		"sessions":        sessionDTOs,
		"active_sessions": activeSessions,
		"pings":           pings,
		"latency_history": a.buildServerLatencyHistorySnapshot(serverIDs, a.defaultLatencyHistoryRenderLimit()),
		"generated_at":    time.Now(),
	}
	if statsErr != nil {
		response["stats_error"] = statsErr.Error()
	}

	respondSuccess(c, response)
}

// buildServerPingFromConfig builds ping info based on the provided server config.
// It avoids config lookup races and keeps the result tied to the server entry.
func (a *APIServer) buildServerPingFromConfig(ctx context.Context, server config.ServerConfigDTO) map[string]interface{} {
	serverID := server.ID
	publicPingTimeout := 5 * time.Second
	if a.globalConfig != nil {
		if a.globalConfig.PublicPingTimeoutSeconds == 0 {
			publicPingTimeout = 0
		} else if a.globalConfig.PublicPingTimeoutSeconds > 0 {
			publicPingTimeout = time.Duration(a.globalConfig.PublicPingTimeoutSeconds) * time.Second
		}
	}

	// If server isn't running, avoid direct ping.
	if server.Status != "running" {
		info := map[string]interface{}{
			"server_id": serverID,
			"online":    false,
			"stopped":   true,
			"source":    "stopped",
		}
		if server.CustomMOTD != "" {
			info["motd"] = server.CustomMOTD
			info["parsed_motd"] = parseMOTD(server.CustomMOTD)
		}
		return a.recordServerLatencyInfo(info)
	}

	// Prefer proxy cached latency/MOTD if available.
	if provider, ok := a.proxyController.(LatencyInfoProvider); ok {
		latency, online, motd, found := provider.GetServerLatencyInfoRaw(serverID)
		if found && latency > 0 {
			info := map[string]interface{}{
				"server_id": serverID,
				"latency":   latency,
				"online":    online,
				"motd":      motd,
				"source":    "proxy",
			}
			if motd != "" {
				info["parsed_motd"] = parseMOTD(motd)
			}
			return a.recordServerLatencyInfo(info)
		}
		// Online via MOTD but no fresh latency reading: surface the last known
		// latency instead of leaving the UI stuck on "检测中" forever.
		if found && motd != "" {
			info := map[string]interface{}{
				"server_id": serverID,
				"latency":   latency,
				"online":    true,
				"motd":      motd,
				"source":    "proxy",
			}
			info["parsed_motd"] = parseMOTD(motd)
			return a.recordServerLatencyInfo(a.applyLastKnownLatency(info))
		}
	}

	// Fallback: direct ping using the provided config.
	host := strings.TrimSpace(server.TargetIP)
	if host == "" {
		host = strings.TrimSpace(server.Target)
	}
	if host != "" {
		address := host
		if !strings.Contains(host, ":") {
			port := server.Port
			if port <= 0 {
				port = 19132
			}
			address = net.JoinHostPort(host, strconv.Itoa(port))
		}

		// For non-raknet protocols (tcp/tcp_udp/udp), the target is typically
		// a plain TCP/UDP service (SSH, SOCKS5, etc.), not a MCBE server.
		// RakNet ping will always fail for those, so use a TCP connect probe
		// to measure real latency and online status instead.
		protocol := strings.TrimSpace(strings.ToLower(server.Protocol))
		if protocol == "tcp" || protocol == "tcp_udp" || protocol == "udp" {
			tcpLatency, tcpOnline := tcpConnectProbe(ctx, address, publicPingTimeout)
			info := map[string]interface{}{
				"server_id": serverID,
				"latency":   tcpLatency,
				"online":    tcpOnline,
				"source":    "tcp_connect",
			}
			if !tcpOnline {
				info["error"] = "tcp connect failed"
			}
			return a.recordServerLatencyInfo(a.applyLastKnownLatency(info))
		}

		ping := a.doPingWithTimeout(ctx, address, publicPingTimeout)
		info := map[string]interface{}{
			"server_id": serverID,
			"latency":   ping.Latency,
			"online":    ping.Online,
			"motd":      ping.MOTD,
			"source":    "direct",
		}
		if ping.ParsedMOTD != nil {
			info["parsed_motd"] = ping.ParsedMOTD
		}
		if ping.Error != "" {
			info["error"] = ping.Error
		}
		return a.recordServerLatencyInfo(a.applyLastKnownLatency(info))
	}

	return a.recordServerLatencyInfo(map[string]interface{}{
		"server_id": serverID,
		"latency":   -1,
		"online":    false,
		"not_found": true,
	})
}

// applyLastKnownLatency fills in the most recent positive latency sample when a
// ping is online but produced no fresh latency reading, so the dashboard shows
// the last value instead of being stuck on "检测中". The filled value is tagged
// with latency_source="history" so it is not re-recorded as a new measurement.
func (a *APIServer) applyLastKnownLatency(info map[string]interface{}) map[string]interface{} {
	if info == nil {
		return info
	}
	if !boolValue(info["online"]) {
		return info
	}
	latency, _ := int64Value(info["latency"])
	if latency > 0 {
		return info
	}
	if last, ok := a.lastKnownServerLatency(stringValue(info["server_id"])); ok {
		info["latency"] = last
		info["latency_source"] = "history"
	}
	return info
}

// getConfig returns the global configuration (read-only).
// GET /api/config
func (a *APIServer) getConfig(c *gin.Context) {
	if a.globalConfig == nil {
		respondError(c, http.StatusInternalServerError, "Config not available", "")
		return
	}

	// Return a safe subset of config (no sensitive data)
	configDTO := map[string]interface{}{
		"api_port":                                              a.globalConfig.APIPort,
		"api_entry_path":                                        a.globalConfig.APIEntryPath,
		// 只暴露是否已设置管理密码；绝不把密钥本身发给前端。
		"api_key_configured":                                    a.globalConfig.APIKey != "",
		"database_path":                                         a.globalConfig.DatabasePath,
		"log_dir":                                               a.globalConfig.LogDir,
		"log_retention_days":                                    a.globalConfig.LogRetentionDays,
		"log_max_size_mb":                                       a.globalConfig.LogMaxSizeMB,
		"debug_mode":                                            a.globalConfig.DebugMode,
		"max_session_records":                                   a.globalConfig.MaxSessionRecords,
		"max_access_log_records":                                a.globalConfig.MaxAccessLogRecords,
		"auth_verify_enabled":                                   a.globalConfig.AuthVerifyEnabled,
		"auth_verify_url":                                       a.globalConfig.AuthVerifyURL,
		"auth_cache_minutes":                                    a.globalConfig.AuthCacheMinutes,
		"proxy_ports_enabled":                                   a.globalConfig.ProxyPortsEnabled,
		"passthrough_idle_timeout":                              a.globalConfig.PassthroughIdleTimeout,
		"public_ping_timeout_seconds":                           a.globalConfig.PublicPingTimeoutSeconds,
		"server_auto_ping_interval_minutes_default":             a.globalConfig.GetServerAutoPingIntervalMinutesDefault(),
		"server_auto_ping_top_candidates_default":               a.globalConfig.GetServerAutoPingTopCandidatesDefault(),
		"server_auto_ping_full_scan_mode_default":               a.globalConfig.GetServerAutoPingFullScanModeDefault(),
		"server_auto_ping_full_scan_time_default":               a.globalConfig.GetServerAutoPingFullScanTimeDefault(),
		"server_auto_ping_full_scan_interval_hours_default":     a.globalConfig.GetServerAutoPingFullScanIntervalHoursDefault(),
		"proxy_port_auto_ping_interval_minutes_default":         a.globalConfig.GetProxyPortAutoPingIntervalMinutesDefault(),
		"proxy_port_auto_ping_top_candidates_default":           a.globalConfig.GetProxyPortAutoPingTopCandidatesDefault(),
		"proxy_port_auto_ping_full_scan_mode_default":           a.globalConfig.GetProxyPortAutoPingFullScanModeDefault(),
		"proxy_port_auto_ping_full_scan_time_default":           a.globalConfig.GetProxyPortAutoPingFullScanTimeDefault(),
		"proxy_port_auto_ping_full_scan_interval_hours_default": a.globalConfig.GetProxyPortAutoPingFullScanIntervalHoursDefault(),
		"latency_history_min_interval_minutes":                  a.globalConfig.GetLatencyHistoryMinIntervalMinutes(),
		"latency_history_render_limit":                          a.globalConfig.GetLatencyHistoryRenderLimit(),
		"latency_history_storage_limit":                         a.globalConfig.GetLatencyHistoryStorageLimit(),
		"latency_history_retention_days":                        a.globalConfig.GetLatencyHistoryRetentionDays(),
	}
	respondSuccess(c, configDTO)
}

// updateConfig updates the global configuration.
// PUT /api/config
func (a *APIServer) updateConfig(c *gin.Context) {
	if a.globalConfig == nil {
		respondError(c, http.StatusInternalServerError, "Config not available", "")
		return
	}

	var req struct {
		APIPort                                       config.APIListen `json:"api_port"`
		APIEntryPath                                  string           `json:"api_entry_path"`
		// 管理面板密码（config.json 的 api_key）。特意用指针：
		// 不传 = 不改；传空字符串 = 清除密码；传非空 = 设置新密码。
		APIKey                                        *string          `json:"api_key"`
		LogDir                                        string           `json:"log_dir"`
		LogRetentionDays                              int              `json:"log_retention_days"`
		LogMaxSizeMB                                  int              `json:"log_max_size_mb"`
		DebugMode                                     bool             `json:"debug_mode"`
		MaxSessionRecords                             int              `json:"max_session_records"`
		MaxAccessLogRecords                           int              `json:"max_access_log_records"`
		AuthVerifyEnabled                             bool             `json:"auth_verify_enabled"`
		AuthVerifyURL                                 string           `json:"auth_verify_url"`
		AuthCacheMinutes                              int              `json:"auth_cache_minutes"`
		ProxyPortsEnabled                             *bool            `json:"proxy_ports_enabled"`
		PassthroughIdleTimeout                        *int             `json:"passthrough_idle_timeout"`
		PublicPingTimeoutSeconds                      *int             `json:"public_ping_timeout_seconds"`
		ServerAutoPingIntervalMinutesDefault          *int             `json:"server_auto_ping_interval_minutes_default"`
		ServerAutoPingTopCandidatesDefault            *int             `json:"server_auto_ping_top_candidates_default"`
		ServerAutoPingFullScanModeDefault             *string          `json:"server_auto_ping_full_scan_mode_default"`
		ServerAutoPingFullScanTimeDefault             *string          `json:"server_auto_ping_full_scan_time_default"`
		ServerAutoPingFullScanIntervalHoursDefault    *int             `json:"server_auto_ping_full_scan_interval_hours_default"`
		ProxyPortAutoPingIntervalMinutesDefault       *int             `json:"proxy_port_auto_ping_interval_minutes_default"`
		ProxyPortAutoPingTopCandidatesDefault         *int             `json:"proxy_port_auto_ping_top_candidates_default"`
		ProxyPortAutoPingFullScanModeDefault          *string          `json:"proxy_port_auto_ping_full_scan_mode_default"`
		ProxyPortAutoPingFullScanTimeDefault          *string          `json:"proxy_port_auto_ping_full_scan_time_default"`
		ProxyPortAutoPingFullScanIntervalHoursDefault *int             `json:"proxy_port_auto_ping_full_scan_interval_hours_default"`
		LatencyHistoryMinIntervalMinutes              *int             `json:"latency_history_min_interval_minutes"`
		LatencyHistoryRenderLimit                     *int             `json:"latency_history_render_limit"`
		LatencyHistoryStorageLimit                    *int             `json:"latency_history_storage_limit"`
		LatencyHistoryRetentionDays                   *int             `json:"latency_history_retention_days"`
		Restart                                       bool             `json:"restart"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	nextConfig := *a.globalConfig
	if req.APIPort.Port() > 0 {
		nextConfig.APIPort = req.APIPort
	}
	if req.APIEntryPath != "" {
		nextConfig.APIEntryPath = req.APIEntryPath
	}
	if req.APIKey != nil {
		nextConfig.APIKey = strings.TrimSpace(*req.APIKey)
	}
	if req.LogDir != "" {
		nextConfig.LogDir = req.LogDir
	}
	if req.LogRetentionDays > 0 {
		nextConfig.LogRetentionDays = req.LogRetentionDays
	}
	if req.LogMaxSizeMB > 0 {
		nextConfig.LogMaxSizeMB = req.LogMaxSizeMB
	}
	nextConfig.DebugMode = req.DebugMode
	if req.MaxSessionRecords > 0 {
		nextConfig.MaxSessionRecords = req.MaxSessionRecords
	}
	if req.MaxAccessLogRecords > 0 {
		nextConfig.MaxAccessLogRecords = req.MaxAccessLogRecords
	}
	nextConfig.AuthVerifyEnabled = req.AuthVerifyEnabled
	if req.AuthVerifyURL != "" {
		nextConfig.AuthVerifyURL = req.AuthVerifyURL
	}
	if req.AuthCacheMinutes > 0 {
		nextConfig.AuthCacheMinutes = req.AuthCacheMinutes
	}
	if req.ProxyPortsEnabled != nil {
		nextConfig.ProxyPortsEnabled = *req.ProxyPortsEnabled
	}
	if req.PassthroughIdleTimeout != nil {
		if *req.PassthroughIdleTimeout < 0 {
			respondError(c, http.StatusBadRequest, "Invalid passthrough_idle_timeout", "passthrough_idle_timeout cannot be negative")
			return
		}
		nextConfig.PassthroughIdleTimeout = *req.PassthroughIdleTimeout
	}
	if req.PublicPingTimeoutSeconds != nil {
		if *req.PublicPingTimeoutSeconds < 0 {
			respondError(c, http.StatusBadRequest, "Invalid public_ping_timeout_seconds", "public_ping_timeout_seconds cannot be negative")
			return
		}
		nextConfig.PublicPingTimeoutSeconds = *req.PublicPingTimeoutSeconds
	}
	if req.ServerAutoPingIntervalMinutesDefault != nil {
		nextConfig.ServerAutoPingIntervalMinutesDefault = *req.ServerAutoPingIntervalMinutesDefault
	}
	if req.ServerAutoPingTopCandidatesDefault != nil {
		nextConfig.ServerAutoPingTopCandidatesDefault = *req.ServerAutoPingTopCandidatesDefault
	}
	if req.ServerAutoPingFullScanModeDefault != nil {
		nextConfig.ServerAutoPingFullScanModeDefault = *req.ServerAutoPingFullScanModeDefault
	}
	if req.ServerAutoPingFullScanTimeDefault != nil {
		nextConfig.ServerAutoPingFullScanTimeDefault = *req.ServerAutoPingFullScanTimeDefault
	}
	if req.ServerAutoPingFullScanIntervalHoursDefault != nil {
		nextConfig.ServerAutoPingFullScanIntervalHoursDefault = *req.ServerAutoPingFullScanIntervalHoursDefault
	}
	if req.ProxyPortAutoPingIntervalMinutesDefault != nil {
		nextConfig.ProxyPortAutoPingIntervalMinutesDefault = *req.ProxyPortAutoPingIntervalMinutesDefault
	}
	if req.ProxyPortAutoPingTopCandidatesDefault != nil {
		nextConfig.ProxyPortAutoPingTopCandidatesDefault = *req.ProxyPortAutoPingTopCandidatesDefault
	}
	if req.ProxyPortAutoPingFullScanModeDefault != nil {
		nextConfig.ProxyPortAutoPingFullScanModeDefault = *req.ProxyPortAutoPingFullScanModeDefault
	}
	if req.ProxyPortAutoPingFullScanTimeDefault != nil {
		nextConfig.ProxyPortAutoPingFullScanTimeDefault = *req.ProxyPortAutoPingFullScanTimeDefault
	}
	if req.ProxyPortAutoPingFullScanIntervalHoursDefault != nil {
		nextConfig.ProxyPortAutoPingFullScanIntervalHoursDefault = *req.ProxyPortAutoPingFullScanIntervalHoursDefault
	}
	if req.LatencyHistoryMinIntervalMinutes != nil {
		nextConfig.LatencyHistoryMinIntervalMinutes = *req.LatencyHistoryMinIntervalMinutes
	}
	if req.LatencyHistoryRenderLimit != nil {
		nextConfig.LatencyHistoryRenderLimit = *req.LatencyHistoryRenderLimit
	}
	if req.LatencyHistoryStorageLimit != nil {
		nextConfig.LatencyHistoryStorageLimit = *req.LatencyHistoryStorageLimit
	}
	if req.LatencyHistoryRetentionDays != nil {
		nextConfig.LatencyHistoryRetentionDays = *req.LatencyHistoryRetentionDays
	}
	if err := nextConfig.Validate(); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid config", err.Error())
		return
	}
	if err := nextConfig.Save(a.globalConfigPath()); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to save config", err.Error())
		return
	}
	*a.globalConfig = nextConfig
	if req.MaxSessionRecords > 0 && a.sessionRepo != nil {
		if err := a.sessionRepo.SetMaxRecords(req.MaxSessionRecords); err != nil {
			logger.Error("Failed to update session repository max records: %v", err)
		}
	}
	if req.ProxyPortsEnabled != nil && a.proxyController != nil {
		if err := a.proxyController.ReloadProxyPorts(); err != nil {
			logger.Error("Failed to reload proxy ports after config update: %v", err)
		}
	}

	respondSuccessWithMsg(c, "配置已更新", nil)
}

// updateEntryPath updates the API entry path dynamically.
// PUT /api/config/entry-path
func (a *APIServer) updateEntryPath(c *gin.Context) {
	if a.globalConfig == nil {
		respondError(c, http.StatusInternalServerError, "Config not available", "")
		return
	}

	var req struct {
		EntryPath string `json:"entry_path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	// Validate entry path
	if req.EntryPath == "" {
		respondError(c, http.StatusBadRequest, "Entry path cannot be empty", "")
		return
	}
	if !strings.HasPrefix(req.EntryPath, "/") {
		req.EntryPath = "/" + req.EntryPath
	}

	// Update in memory
	a.globalConfig.APIEntryPath = req.EntryPath

	// Persist to file so the change survives restarts
	if err := a.saveGlobalConfig(); err != nil {
		logger.Error("Failed to persist entry path change: %v", err)
	}

	respondSuccessWithMsg(c, "入口路径已更新为: "+req.EntryPath, map[string]string{
		"entry_path": req.EntryPath,
	})
}

// updateMaxSessionRecords updates the maximum number of session records.
// PUT /api/config/max-session-records
func (a *APIServer) updateMaxSessionRecords(c *gin.Context) {
	if a.globalConfig == nil {
		respondError(c, http.StatusInternalServerError, "Config not available", "")
		return
	}

	var req struct {
		MaxSessionRecords int `json:"max_session_records"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.MaxSessionRecords <= 0 {
		respondError(c, http.StatusBadRequest, "Invalid max_session_records", "max_session_records must be greater than 0")
		return
	}

	// Update config in memory
	a.globalConfig.MaxSessionRecords = req.MaxSessionRecords

	// Save config to file (using default path "config.json")
	if err := a.saveGlobalConfig(); err != nil {
		logger.Error("Failed to save config to file: %v", err)
		// Continue anyway - config is updated in memory
	}

	// Update SessionRepository immediately to apply the new limit
	if a.sessionRepo != nil {
		if err := a.sessionRepo.SetMaxRecords(req.MaxSessionRecords); err != nil {
			logger.Error("Failed to update session repository max records: %v", err)
			respondError(c, http.StatusInternalServerError, "Failed to update session repository", err.Error())
			return
		}
	}

	respondSuccessWithMsg(c, "最大连接记录数已更新", map[string]interface{}{
		"max_session_records": req.MaxSessionRecords,
	})
}

// getMetrics returns Prometheus metrics.
// GET /metrics
// Requirements: 6.7
func (a *APIServer) getMetrics(c *gin.Context) {
	// Update metrics before serving
	if a.promMetrics != nil {
		if a.sessionMgr != nil {
			a.promMetrics.SetActiveSessions(len(a.sessionMgr.GetAllSessions()))
		}
		a.promMetrics.Update()
		// Use the custom registry handler
		promhttp.HandlerFor(a.promMetrics.Registry, promhttp.HandlerOpts{}).ServeHTTP(c.Writer, c.Request)
	} else {
		// Fallback to default handler if no metrics configured
		promhttp.Handler().ServeHTTP(c.Writer, c.Request)
	}
}

// GetPrometheusMetrics returns the Prometheus metrics instance for external updates.
func (a *APIServer) GetPrometheusMetrics() *monitor.PrometheusMetrics {
	return a.promMetrics
}

// ACL (Access Control List) Handlers
// Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8

type updateACLEnabledRequest struct {
	Enabled *bool `json:"enabled"`
}

// getBlacklist returns the list of all blacklisted players.
// GET /api/acl/blacklist
// Query params: server_id (optional) - filter by server ID
// Requirements: 3.1
func (a *APIServer) getBlacklist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))

	var entries []*db.BlacklistEntry
	var err error

	if serverID != "" {
		entries, err = a.aclManager.GetBlacklist(serverID)
	} else {
		entries, err = a.aclManager.GetAllBlacklist()
	}

	if err != nil {
		respondError(c, http.StatusInternalServerError, "获取黑名单失败", err.Error())
		return
	}

	dtos := make([]db.BlacklistEntryDTO, 0, len(entries))
	for _, entry := range entries {
		dtos = append(dtos, entry.ToDTO())
	}
	respondSuccess(c, dtos)
}

// addToBlacklist adds a player to the blacklist.
// POST /api/acl/blacklist
// Requirements: 3.2
func (a *APIServer) addToBlacklist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	var req db.AddBlacklistRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", err.Error())
		return
	}

	playerName := req.GetPlayerName()
	if playerName == "" {
		respondError(c, http.StatusBadRequest, "请求体格式错误", "玩家名不能为空")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	entry := &db.BlacklistEntry{
		DisplayName: playerName,
		Enabled:     enabled,
		Reason:      req.Reason,
		ServerID:    db.NormalizeACLServerID(req.ServerID),
		AddedAt:     time.Now(),
		ExpiresAt:   req.ExpiresAt,
		AddedBy:     "", // Could be set from API key context if needed
	}

	if err := a.aclManager.AddToBlacklist(entry); err != nil {
		respondError(c, http.StatusInternalServerError, "添加到黑名单失败", err.Error())
		return
	}

	// Kick the player if they are currently online
	kickedCount := 0
	if a.proxyController != nil {
		kickedCount = a.proxyController.KickPlayer(playerName, a.buildBlacklistKickMessage(playerName, entry.ServerID, entry.Reason))
	}

	respondSuccess(c, map[string]interface{}{
		"entry":        entry.ToDTO(),
		"kicked_count": kickedCount,
	})
}

func (a *APIServer) updateBlacklistEnabled(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	var req updateACLEnabledRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", err.Error())
		return
	}
	if req.Enabled == nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", "enabled 字段不能为空")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))
	entry, err := a.aclManager.UpdateBlacklistEntryEnabled(name, serverID, *req.Enabled)
	if err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "未找到记录", "未找到指定名称的黑名单记录")
			return
		}
		respondError(c, http.StatusInternalServerError, "更新黑名单开关失败", err.Error())
		return
	}

	kickedCount := 0
	if entry != nil && entry.Enabled && a.proxyController != nil {
		kickedCount = a.proxyController.KickPlayer(entry.DisplayName, a.buildBlacklistKickMessage(entry.DisplayName, serverID, entry.Reason))
	}

	respondSuccess(c, map[string]interface{}{
		"entry":        entry.ToDTO(),
		"kicked_count": kickedCount,
	})
}

// removeFromBlacklist removes a player from the blacklist.
// DELETE /api/acl/blacklist/:name
// Query params: server_id (optional) - specify server ID for server-specific entry
// Requirements: 3.3
func (a *APIServer) removeFromBlacklist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))

	if err := a.aclManager.RemoveFromBlacklist(name, serverID); err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "未找到记录", "未找到指定名称的黑名单记录")
			return
		}
		respondError(c, http.StatusInternalServerError, "从黑名单移除失败", err.Error())
		return
	}

	respondSuccessWithMsg(c, "已从黑名单移除", nil)
}

// getWhitelist returns the list of all whitelisted players.
// GET /api/acl/whitelist
// Query params: server_id (optional) - filter by server ID
// Requirements: 3.4
func (a *APIServer) getWhitelist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))

	var entries []*db.WhitelistEntry
	var err error

	if serverID != "" {
		entries, err = a.aclManager.GetWhitelist(serverID)
	} else {
		entries, err = a.aclManager.GetAllWhitelist()
	}

	if err != nil {
		respondError(c, http.StatusInternalServerError, "获取白名单失败", err.Error())
		return
	}

	dtos := make([]db.WhitelistEntryDTO, 0, len(entries))
	for _, entry := range entries {
		dtos = append(dtos, entry.ToDTO())
	}
	respondSuccess(c, dtos)
}

// addToWhitelist adds a player to the whitelist.
// POST /api/acl/whitelist
// Requirements: 3.5
func (a *APIServer) addToWhitelist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	var req db.AddWhitelistRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", err.Error())
		return
	}

	playerName := req.GetPlayerName()
	if playerName == "" {
		respondError(c, http.StatusBadRequest, "请求体格式错误", "玩家名不能为空")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	entry := &db.WhitelistEntry{
		DisplayName: playerName,
		Enabled:     enabled,
		Reason:      req.Reason,
		ServerID:    db.NormalizeACLServerID(req.ServerID),
		AddedAt:     time.Now(),
		ExpiresAt:   req.ExpiresAt,
		AddedBy:     "", // Could be set from API key context if needed
	}

	if err := a.aclManager.AddToWhitelist(entry); err != nil {
		respondError(c, http.StatusInternalServerError, "添加到白名单失败", err.Error())
		return
	}

	respondSuccess(c, entry.ToDTO())
}

func (a *APIServer) updateWhitelistEnabled(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	var req updateACLEnabledRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", err.Error())
		return
	}
	if req.Enabled == nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", "enabled 字段不能为空")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))
	entry, err := a.aclManager.UpdateWhitelistEntryEnabled(name, serverID, *req.Enabled)
	if err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "未找到记录", "未找到指定名称的白名单记录")
			return
		}
		respondError(c, http.StatusInternalServerError, "更新白名单开关失败", err.Error())
		return
	}

	respondSuccess(c, entry.ToDTO())
}

// removeFromWhitelist removes a player from the whitelist.
// DELETE /api/acl/whitelist/:name
// Query params: server_id (optional) - specify server ID for server-specific entry
// Requirements: 3.6
func (a *APIServer) removeFromWhitelist(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	name := c.Param("name")
	if name == "" {
		respondError(c, http.StatusBadRequest, "请求参数错误", "name 参数不能为空")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))

	if err := a.aclManager.RemoveFromWhitelist(name, serverID); err != nil {
		if err == sql.ErrNoRows {
			respondError(c, http.StatusNotFound, "未找到记录", "未找到指定名称的白名单记录")
			return
		}
		respondError(c, http.StatusInternalServerError, "从白名单移除失败", err.Error())
		return
	}

	respondSuccessWithMsg(c, "已从白名单移除", nil)
}

// getACLSettings returns the current ACL settings.
// GET /api/acl/settings
// Query params: server_id (optional) - get settings for specific server
// Requirements: 3.7
func (a *APIServer) getACLSettings(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	serverID := db.NormalizeACLServerID(c.Query("server_id"))

	settings, err := a.aclManager.GetSettings(serverID)
	if err != nil {
		// Return default settings if not found
		settings = db.DefaultACLSettings()
		settings.ServerID = serverID
	}

	respondSuccess(c, settings.ToDTO())
}

// updateACLSettings updates the ACL settings.
// PUT /api/acl/settings
// Requirements: 3.8
func (a *APIServer) updateACLSettings(c *gin.Context) {
	if a.aclManager == nil {
		respondError(c, http.StatusInternalServerError, "ACL 管理器未初始化", "")
		return
	}

	var settingsDTO db.ACLSettingsDTO
	if err := c.ShouldBindJSON(&settingsDTO); err != nil {
		respondError(c, http.StatusBadRequest, "请求体格式错误", err.Error())
		return
	}

	settings := &db.ACLSettings{
		ServerID:         db.NormalizeACLServerID(settingsDTO.ServerID),
		BlacklistEnabled: settingsDTO.BlacklistEnabled,
		WhitelistEnabled: settingsDTO.WhitelistEnabled,
		DefaultMessage:   settingsDTO.DefaultMessage,
		WhitelistMessage: settingsDTO.WhitelistMessage,
	}

	if err := a.aclManager.UpdateSettings(settings); err != nil {
		respondError(c, http.StatusInternalServerError, "更新 ACL 设置失败", err.Error())
		return
	}

	respondSuccess(c, settings.ToDTO())
}

// GetACLManager returns the ACL manager for external use.
func (a *APIServer) GetACLManager() *acl.ACLManager {
	return a.aclManager
}

// Log Handlers

// getLogFiles returns the list of available log files.
// GET /api/logs
func (a *APIServer) getLogFiles(c *gin.Context) {
	logDir := "logs"
	if a.globalConfig != nil && a.globalConfig.LogDir != "" {
		logDir = a.globalConfig.LogDir
	}

	files, err := os.ReadDir(logDir)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to read log directory", err.Error())
		return
	}

	var logFiles []string
	for _, f := range files {
		if !f.IsDir() && isRuntimeLogFile(f.Name()) {
			logFiles = append(logFiles, f.Name())
		}
	}

	// Sort by name descending (newest first)
	sort.Sort(sort.Reverse(sort.StringSlice(logFiles)))
	respondSuccess(c, logFiles)
}

// isRuntimeLogFile returns true for normal application log files shown in the
// dashboard log viewer. Panic/crash reports contain full goroutine stack dumps
// and are intentionally excluded so they do not flood the live log page.
func isRuntimeLogFile(name string) bool {
	if name == "" || !strings.HasSuffix(name, ".log") {
		return false
	}
	base := strings.TrimSuffix(name, ".log")
	if base == "crash_latest" || strings.HasPrefix(base, "recovered_panic_") || strings.HasPrefix(base, "api_panic_") || strings.HasPrefix(base, "fatal_runtime_") || strings.HasPrefix(base, "signal_") {
		return false
	}
	return true
}

// getLogContent returns the content of a specific log file.
// GET /api/logs/:filename
func (a *APIServer) getLogContent(c *gin.Context) {
	filename := c.Param("filename")
	if filename == "" {
		respondError(c, http.StatusBadRequest, "Filename is required", "")
		return
	}

	// Prevent directory traversal and keep diagnostic stack dumps out of the
	// regular log viewer. Crash reports are written as .txt files and can be
	// inspected from disk when needed, but they should not flood the live log UI.
	if strings.Contains(filename, "..") || strings.Contains(filename, "/") || strings.Contains(filename, "\\") || !isRuntimeLogFile(filename) {
		respondError(c, http.StatusBadRequest, "Invalid filename", "")
		return
	}

	logDir := "logs"
	if a.globalConfig != nil && a.globalConfig.LogDir != "" {
		logDir = a.globalConfig.LogDir
	}

	filepath := logDir + "/" + filename

	// Get lines parameter
	const maxLines = 2000
	lines := 500
	if linesStr := c.Query("lines"); linesStr != "" {
		if l, err := strconv.Atoi(linesStr); err == nil && l > 0 {
			if l > maxLines {
				lines = maxLines
			} else {
				lines = l
			}
		}
	}

	content, err := readLastLines(filepath, lines)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to read log file", err.Error())
		return
	}

	respondSuccess(c, content)
}

// readLastLines reads the last n lines from a file
func readLastLines(filepath string, n int) (string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// Get file size
	stat, err := file.Stat()
	if err != nil {
		return "", err
	}

	// For small files, read everything
	if stat.Size() < 1024*1024 { // Less than 1MB
		content, err := os.ReadFile(filepath)
		if err != nil {
			return "", err
		}
		lines := strings.Split(string(content), "\n")
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		return strings.Join(lines, "\n"), nil
	}

	// For large files, read from end
	bufSize := int64(n * 200) // Estimate 200 bytes per line
	if bufSize > stat.Size() {
		bufSize = stat.Size()
	}

	buf := make([]byte, bufSize)
	_, err = file.ReadAt(buf, stat.Size()-bufSize)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}

	lines := strings.Split(string(buf), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n"), nil
}

// Session History Handlers

// clearSessionHistory clears all session history records.
// DELETE /api/sessions/history
func (a *APIServer) clearSessionHistory(c *gin.Context) {
	if a.sessionRepo == nil {
		respondError(c, http.StatusInternalServerError, "Session repository not initialized", "")
		return
	}

	if err := a.sessionRepo.ClearHistory(); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to clear session history", err.Error())
		return
	}

	respondSuccess(c, gin.H{"message": "Session history cleared"})
}

// deleteSessionHistory deletes a specific session history record.
// DELETE /api/sessions/history/:id
func (a *APIServer) deleteSessionHistory(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		respondError(c, http.StatusBadRequest, "Session ID is required", "")
		return
	}

	if a.sessionRepo == nil {
		respondError(c, http.StatusInternalServerError, "Session repository not initialized", "")
		return
	}

	if err := a.sessionRepo.DeleteHistory(id); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to delete session", err.Error())
		return
	}

	respondSuccess(c, gin.H{"message": "Session deleted"})
}

// deleteLogFile deletes a specific log file.
// DELETE /api/logs/:filename
func (a *APIServer) deleteLogFile(c *gin.Context) {
	filename := c.Param("filename")
	if filename == "" {
		respondError(c, http.StatusBadRequest, "Filename is required", "")
		return
	}

	// Prevent directory traversal and only delete normal runtime logs from the
	// log UI. Crash reports are diagnostic artifacts, not user-facing logs.
	if strings.Contains(filename, "..") || strings.Contains(filename, "/") || strings.Contains(filename, "\\") || !isRuntimeLogFile(filename) {
		respondError(c, http.StatusBadRequest, "Invalid filename", "")
		return
	}

	logDir := "logs"
	if a.globalConfig != nil && a.globalConfig.LogDir != "" {
		logDir = a.globalConfig.LogDir
	}

	filepath := logDir + "/" + filename
	if err := os.Remove(filepath); err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to delete log file", err.Error())
		return
	}

	respondSuccess(c, gin.H{"message": "Log file deleted"})
}

// clearAllLogs deletes all log files.
// DELETE /api/logs
func (a *APIServer) clearAllLogs(c *gin.Context) {
	logDir := "logs"
	if a.globalConfig != nil && a.globalConfig.LogDir != "" {
		logDir = a.globalConfig.LogDir
	}

	files, err := os.ReadDir(logDir)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to read log directory", err.Error())
		return
	}

	deleted := 0
	for _, f := range files {
		if !f.IsDir() && isRuntimeLogFile(f.Name()) {
			if err := os.Remove(logDir + "/" + f.Name()); err == nil {
				deleted++
			}
		}
	}

	respondSuccess(c, gin.H{"message": fmt.Sprintf("Deleted %d log files", deleted)})
}

// PingResponse represents the response from a ping request.
type PingResponse struct {
	Address    string      `json:"address"`
	Latency    int64       `json:"latency"`               // Latency in milliseconds
	Online     bool        `json:"online"`                // Whether the server is online
	MOTD       string      `json:"motd"`                  // Raw MOTD string
	ParsedMOTD *ParsedMOTD `json:"parsed_motd,omitempty"` // Parsed MOTD fields
	Error      string      `json:"error,omitempty"`
}

// ParsedMOTD represents parsed MCPE MOTD fields.
type ParsedMOTD struct {
	Edition         string `json:"edition"`          // MCPE or MCEE
	ServerName      string `json:"server_name"`      // Server name/description
	ProtocolVersion string `json:"protocol_version"` // Protocol version number
	GameVersion     string `json:"game_version"`     // Game version string
	PlayerCount     string `json:"player_count"`     // Current player count
	MaxPlayers      string `json:"max_players"`      // Maximum players
	ServerUID       string `json:"server_uid"`       // Server unique ID
	WorldName       string `json:"world_name"`       // World/level name
	GameMode        string `json:"game_mode"`        // Game mode (Survival, Creative, etc.)
	Port            string `json:"port"`             // IPv4 port
	PortV6          string `json:"port_v6"`          // IPv6 port
}

// parseMOTD parses an MCPE MOTD string into structured fields.
func parseMOTD(motd string) *ParsedMOTD {
	parts := strings.Split(motd, ";")
	if len(parts) < 6 {
		return nil
	}

	parsed := &ParsedMOTD{
		Edition: parts[0],
	}

	if len(parts) > 1 {
		parsed.ServerName = parts[1]
	}
	if len(parts) > 2 {
		parsed.ProtocolVersion = parts[2]
	}
	if len(parts) > 3 {
		parsed.GameVersion = parts[3]
	}
	if len(parts) > 4 {
		parsed.PlayerCount = parts[4]
	}
	if len(parts) > 5 {
		parsed.MaxPlayers = parts[5]
	}
	if len(parts) > 6 {
		parsed.ServerUID = parts[6]
	}
	if len(parts) > 7 {
		parsed.WorldName = parts[7]
	}
	if len(parts) > 8 {
		parsed.GameMode = parts[8]
	}
	if len(parts) > 10 {
		parsed.Port = parts[10]
	}
	if len(parts) > 11 {
		parsed.PortV6 = parts[11]
	}

	return parsed
}

// pingServer pings a Minecraft Bedrock server and returns status info.
// GET /api/ping/:address
// The address should be in format "host:port" or just "host" (default port 19132)
func (a *APIServer) pingServer(c *gin.Context) {
	address := ensurePingAddress(c.Param("address"))
	if address == "" {
		respondError(c, http.StatusBadRequest, "Address is required", "")
		return
	}
	resolvedAddress, err := resolvePingAddressForRequest(address, allowPrivateTargets(c))
	if err != nil {
		respondError(c, http.StatusBadRequest, "目标地址不可用", err.Error())
		return
	}

	response := a.doPing(resolvedAddress)
	respondSuccess(c, response)
}

// PingRequest represents the request body for POST ping.
type PingRequest struct {
	Address string `json:"address" binding:"required"`
}

// pingServerPost pings a Minecraft Bedrock server using POST request.
// POST /api/ping
// Body: {"address": "host:port"}
func (a *APIServer) pingServerPost(c *gin.Context) {
	var req PingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	address := ensurePingAddress(req.Address)
	if address == "" {
		respondError(c, http.StatusBadRequest, "Address is required", "")
		return
	}
	resolvedAddress, err := resolvePingAddressForRequest(address, allowPrivateTargets(c))
	if err != nil {
		respondError(c, http.StatusBadRequest, "目标地址不可用", err.Error())
		return
	}

	response := a.doPing(resolvedAddress)
	respondSuccess(c, response)
}

func ensurePingAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}

	if host, port, err := net.SplitHostPort(address); err == nil {
		if port == "" {
			port = "19132"
		}
		return net.JoinHostPort(host, port)
	}

	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}

	return net.JoinHostPort(address, "19132")
}

// tcpConnectProbe measures latency by establishing a TCP connection to the
// given address. Returns latency in milliseconds and online status. This is
// used for non-raknet protocol servers (tcp/tcp_udp/udp) where the target is
// a plain TCP/UDP service rather than a Minecraft Bedrock server.
func tcpConnectProbe(ctx context.Context, address string, timeout time.Duration) (int64, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	dialer := netroute.Dialer(timeout, address)
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return -1, false
	}
	latency := time.Since(start).Milliseconds()
	_ = conn.Close()
	return latency, true
}

// doPing performs the actual ping operation.
func (a *APIServer) doPing(address string) *PingResponse {
	response := &PingResponse{
		Address: address,
		Online:  false,
	}

	start := time.Now()
	pong, err := raknet.Ping(address)
	latency := time.Since(start).Milliseconds()

	if err != nil {
		response.Error = err.Error()
		response.Latency = -1
		return response
	}

	response.Online = true
	response.Latency = latency
	response.MOTD = string(pong)
	response.ParsedMOTD = parseMOTD(string(pong))

	return response
}

// doPingWithTimeout performs ping with an upper time limit to avoid blocking long.
func (a *APIServer) doPingWithTimeout(ctx context.Context, address string, timeout time.Duration) *PingResponse {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		return a.doPing(address)
	}
	resultCh := make(chan *PingResponse, 1)
	go func() {
		resultCh <- a.doPing(address)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-resultCh:
		return res
	case <-ctx.Done():
		return &PingResponse{
			Address: address,
			Online:  false,
			Latency: -1,
			Error:   ctx.Err().Error(),
		}
	case <-timer.C:
		return &PingResponse{
			Address: address,
			Online:  false,
			Latency: -1,
			Error:   "timeout",
		}
	}
}

// Goroutine Management Handlers

// getGoroutines returns all tracked goroutines.
// GET /api/debug/goroutines
func (a *APIServer) getGoroutines(c *gin.Context) {
	gm := monitor.GetGoroutineManager()
	goroutines := gm.GetTrackedGoroutines()
	respondSuccess(c, map[string]interface{}{
		"total_runtime": runtime.NumGoroutine(),
		"tracked":       len(goroutines),
		"goroutines":    goroutines,
	})
}

// getGoroutineStats returns comprehensive goroutine statistics.
// GET /api/debug/goroutines/stats
// Query params: stacks=true to include runtime stacks
func (a *APIServer) getGoroutineStats(c *gin.Context) {
	includeStacks := c.Query("stacks") == "true"
	gm := monitor.GetGoroutineManager()
	stats := gm.GetStats(includeStacks)

	// Build response with process info
	response := map[string]interface{}{
		"total_count":     stats.TotalCount,
		"tracked_count":   stats.TrackedCount,
		"by_component":    stats.ByComponent,
		"by_state":        stats.ByState,
		"long_running":    stats.LongRunning,
		"potential_leaks": stats.PotentialLeaks,
		"runtime_stacks":  stats.RuntimeStacks,
	}

	// Add process CPU/memory info if monitor is available
	if a.monitor != nil {
		if procInfo, err := a.monitor.GetProcessInfo(); err == nil {
			response["process_cpu_percent"] = procInfo.CPUPercent
			response["process_memory_bytes"] = procInfo.MemoryBytes
		}
	}

	// Add runtime memory stats
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	response["memory"] = map[string]interface{}{
		"alloc":           memStats.Alloc,         // 当前分配的内存
		"total_alloc":     memStats.TotalAlloc,    // 累计分配的内存
		"sys":             memStats.Sys,           // 从系统获取的内存
		"heap_alloc":      memStats.HeapAlloc,     // 堆分配的内存
		"heap_sys":        memStats.HeapSys,       // 堆从系统获取的内存
		"heap_idle":       memStats.HeapIdle,      // 堆空闲内存
		"heap_inuse":      memStats.HeapInuse,     // 堆使用中的内存
		"heap_released":   memStats.HeapReleased,  // 释放给系统的内存
		"heap_objects":    memStats.HeapObjects,   // 堆对象数量
		"stack_inuse":     memStats.StackInuse,    // 栈使用中的内存
		"stack_sys":       memStats.StackSys,      // 栈从系统获取的内存
		"gc_cpu_fraction": memStats.GCCPUFraction, // GC CPU 占用比例
		"num_gc":          memStats.NumGC,         // GC 次数
		"last_gc":         memStats.LastGC,        // 上次 GC 时间 (纳秒)
		"pause_total_ns":  memStats.PauseTotalNs,  // GC 暂停总时间
		"num_forced_gc":   memStats.NumForcedGC,   // 强制 GC 次数
	}

	// Add server stats if proxy controller is available
	if a.proxyController != nil {
		serverStats := a.proxyController.GetAllServerStatuses()
		response["servers"] = serverStats
	}

	// Add session stats if session manager is available
	if a.sessionMgr != nil {
		sessions := a.sessionMgr.GetAllSessions()
		activeSessions := 0
		totalBytesUp := int64(0)
		totalBytesDown := int64(0)
		for _, sess := range sessions {
			activeSessions++
			snap := sess.Snapshot()
			totalBytesUp += snap.BytesUp
			totalBytesDown += snap.BytesDown
		}
		response["sessions"] = map[string]interface{}{
			"active":           activeSessions,
			"total_bytes_up":   totalBytesUp,
			"total_bytes_down": totalBytesDown,
		}
	}

	// Add outbound stats if proxy outbound handler is available
	if a.proxyOutboundHandler != nil && a.proxyOutboundHandler.outboundMgr != nil {
		outbounds := a.proxyOutboundHandler.outboundMgr.ListOutbounds()
		healthyCount := 0
		unhealthyCount := 0
		udpAvailable := 0
		for _, ob := range outbounds {
			if ob.Enabled {
				if ob.GetHealthy() {
					healthyCount++
				} else {
					unhealthyCount++
				}
				if ob.UDPAvailable != nil && *ob.UDPAvailable {
					udpAvailable++
				}
			}
		}
		response["outbounds"] = map[string]interface{}{
			"total":         len(outbounds),
			"healthy":       healthyCount,
			"unhealthy":     unhealthyCount,
			"udp_available": udpAvailable,
		}
	}

	respondSuccess(c, response)
}

// getGoroutinePprof returns pprof goroutine profile data.
// GET /api/debug/goroutines/pprof
func (a *APIServer) getGoroutinePprof(c *gin.Context) {
	gm := monitor.GetGoroutineManager()
	pprofData := gm.GetPprofGoroutines()
	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.String(http.StatusOK, pprofData)
}

// handlePprof exposes net/http/pprof under authenticated routes.
// GET|POST /api/debug/pprof/*action
func (a *APIServer) handlePprof(c *gin.Context) {
	action := strings.TrimPrefix(c.Param("action"), "/")

	// Special handling for profile with debug=1 to return text format
	if action == "profile" && c.Query("debug") == "1" {
		a.handleCPUProfileText(c)
		return
	}

	switch action {
	case "", "/":
		pprof.Index(c.Writer, c.Request)
	case "cmdline":
		pprof.Cmdline(c.Writer, c.Request)
	case "profile":
		pprof.Profile(c.Writer, c.Request)
	case "symbol":
		pprof.Symbol(c.Writer, c.Request)
	case "trace":
		pprof.Trace(c.Writer, c.Request)
	default:
		pprof.Handler(action).ServeHTTP(c.Writer, c.Request)
	}
}

// handleCPUProfileText captures CPU profile and returns a text summary
func (a *APIServer) handleCPUProfileText(c *gin.Context) {
	seconds := 5
	if s := c.Query("seconds"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 && v <= 120 {
			seconds = v
		}
	}

	// Capture CPU profile to buffer
	var buf bytes.Buffer
	if err := runtimePprof.StartCPUProfile(&buf); err != nil {
		c.String(http.StatusInternalServerError, "Failed to start CPU profile: %v", err)
		return
	}

	time.Sleep(time.Duration(seconds) * time.Second)
	runtimePprof.StopCPUProfile()

	// Parse the profile and generate text output
	profile, err := profile.Parse(&buf)
	if err != nil {
		c.String(http.StatusInternalServerError, "Failed to parse CPU profile: %v", err)
		return
	}

	// Generate text report
	var result strings.Builder
	result.WriteString(fmt.Sprintf("CPU Profile (%d seconds)\n", seconds))
	result.WriteString(fmt.Sprintf("Duration: %v\n", profile.DurationNanos/1e9))
	result.WriteString(fmt.Sprintf("Samples: %d\n", len(profile.Sample)))
	result.WriteString("=" + strings.Repeat("=", 79) + "\n\n")

	// Calculate total samples
	var totalSamples int64
	for _, sample := range profile.Sample {
		if len(sample.Value) > 0 {
			totalSamples += sample.Value[0]
		}
	}

	// Aggregate by function
	funcSamples := make(map[string]int64)
	for _, sample := range profile.Sample {
		if len(sample.Location) > 0 && len(sample.Value) > 0 {
			loc := sample.Location[0]
			if len(loc.Line) > 0 && loc.Line[0].Function != nil {
				funcName := loc.Line[0].Function.Name
				funcSamples[funcName] += sample.Value[0]
			}
		}
	}

	// Sort by samples
	type funcStat struct {
		name    string
		samples int64
	}
	var stats []funcStat
	for name, samples := range funcSamples {
		stats = append(stats, funcStat{name, samples})
	}
	sort.Slice(stats, func(i, j int) bool {
		return stats[i].samples > stats[j].samples
	})

	// Output top functions
	result.WriteString("Top Functions by CPU Time:\n")
	result.WriteString(fmt.Sprintf("%-60s %10s %8s\n", "Function", "Samples", "Percent"))
	result.WriteString(strings.Repeat("-", 80) + "\n")

	maxShow := 50
	if len(stats) < maxShow {
		maxShow = len(stats)
	}
	for i := 0; i < maxShow; i++ {
		stat := stats[i]
		percent := float64(stat.samples) / float64(totalSamples) * 100
		funcName := stat.name
		if len(funcName) > 58 {
			funcName = "..." + funcName[len(funcName)-55:]
		}
		result.WriteString(fmt.Sprintf("%-60s %10d %7.2f%%\n", funcName, stat.samples, percent))
	}

	if len(stats) > maxShow {
		result.WriteString(fmt.Sprintf("\n... and %d more functions\n", len(stats)-maxShow))
	}

	result.WriteString(fmt.Sprintf("\nTotal Samples: %d\n", totalSamples))

	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.String(http.StatusOK, result.String())
}

// cancelGoroutine attempts to cancel a specific tracked goroutine.
// POST /api/debug/goroutines/cancel/:id
func (a *APIServer) cancelGoroutine(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		respondError(c, http.StatusBadRequest, "Invalid goroutine ID", err.Error())
		return
	}

	gm := monitor.GetGoroutineManager()
	if gm.Cancel(id) {
		respondSuccessWithMsg(c, "协程已取消", map[string]int64{"id": id})
	} else {
		respondError(c, http.StatusNotFound, "协程未找到或无法取消", "")
	}
}

// cancelAllGoroutines attempts to cancel all tracked goroutines.
// POST /api/debug/goroutines/cancel-all
func (a *APIServer) cancelAllGoroutines(c *gin.Context) {
	gm := monitor.GetGoroutineManager()
	cancelled := gm.CancelAll()
	respondSuccessWithMsg(c, fmt.Sprintf("已取消 %d 个协程", cancelled), map[string]int{"cancelled": cancelled})
}

// cancelGoroutinesByComponent cancels all goroutines of a specific component.
// POST /api/debug/goroutines/cancel-component/:component
func (a *APIServer) cancelGoroutinesByComponent(c *gin.Context) {
	component := c.Param("component")
	if component == "" {
		respondError(c, http.StatusBadRequest, "Component name is required", "")
		return
	}

	gm := monitor.GetGoroutineManager()
	cancelled := gm.CancelByComponent(component)
	respondSuccessWithMsg(c, fmt.Sprintf("已取消 %s 组件的 %d 个协程", component, cancelled), map[string]interface{}{
		"component": component,
		"cancelled": cancelled,
	})
}

// forceGC forces a garbage collection.
// POST /api/debug/gc
func (a *APIServer) forceGC(c *gin.Context) {
	before := runtime.NumGoroutine()
	runtime.GC()
	after := runtime.NumGoroutine()
	respondSuccessWithMsg(c, "GC completed", map[string]interface{}{
		"goroutines_before": before,
		"goroutines_after":  after,
	})
}
