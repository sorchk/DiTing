// Package api 实现谛听的 HTTP 接口层（REST，前缀 /api/v1）。
//
// 本任务覆盖认证基础：初始化、登录登出、读取资料、用户管理。
// 其余业务接口由后续任务补充。
package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/export"
	"github.com/diting/diting/internal/search"
	"github.com/diting/diting/internal/settings"
)

// 会话 Cookie 名称。
const sessionCookieName = "diting_session"

// CSRF 自定义请求头。
const csrfHeaderName = "X-DiTing-Request"

// 初始化令牌请求头。
const setupTokenHeaderName = "X-Setup-Token"

// mcpEndpointPath 是 MCP 端点的路径。
//
// 设计文档 §12：MCP 是独立端点，不在 REST 前缀 /api/v1 之内。
const mcpEndpointPath = "/mcp"

// 错误码。
const (
	codeInvalidRequest     = "invalid_request"
	codeInvalidSetupToken  = "invalid_setup_token"
	codeSetupNotConfigured = "setup_token_not_configured"
	codeSetupDone          = "setup_already_completed"
	codeInvalidCredentials = "invalid_credentials"
	codeAccountLocked      = "account_locked"
	codeIPRateLimited      = "ip_rate_limited"
	codeCSRFFailed         = "csrf_failed"
	codeUnauthorized       = "unauthorized"
	codeForbidden          = "forbidden"
	codePasswordChange     = "password_change_required"
	codeWeakPassword       = "weak_password"
	codeInvalidRole        = "invalid_role"
	codeUserExists         = "user_exists"
	codeUserNotFound       = "user_not_found"
	codeNotImplemented     = "not_implemented"
	// codeInvalidSecondFactor 表示第二因子（验证码/恢复码）校验不通过。
	codeInvalidSecondFactor = "invalid_second_factor"
	// codeChallengeInvalid 表示二次因子验证流程（challenge）无效、已过期或已被消费。
	codeChallengeInvalid = "challenge_invalid"
	codeInternal         = "internal_error"
)

// Deps 是构造路由所需的依赖。
type Deps struct {
	// Pool 是数据库连接池。
	Pool *pgxpool.Pool
	// Cfg 是服务配置。
	Cfg *config.Config
	// Sessions 是会话管理器。
	Sessions *auth.SessionManager
	// Audit 是审计记录器。
	Audit *audit.Recorder
	// BootstrapToken 返回系统设置里保存的初始化令牌。
	//
	// 环境变量 SETUP_TOKEN 未配置时用它在 /setup 校验：serve 首次启动会在还没有
	// 用户的情况下生成一个令牌存进 system_settings 并打印到日志，
	// 之后可用 diting setup-token 再次打印。为 nil 时只认环境变量。
	BootstrapToken func(ctx context.Context) string
	// Search 是漏洞检索服务（可为 nil）。
	//
	// 为 nil 时 handlers 用 Pool 现场构造纯工程检索服务（M1 口径）；
	// serve 装配时传入带向量客户端的实例，语义检索（M2）才会生效。
	Search *search.Service
	// MCPHandler 是 MCP 端点处理器（可为 nil）。
	//
	// MCP 走独立端点 POST /mcp，不在 REST 前缀内；
	// 它用 Bearer Token 认证，不依赖会话，因此不受 CSRF 守卫约束。
	MCPHandler http.Handler
	// Settings 是系统设置服务（可为 nil）。
	//
	// 为 nil 时系统设置接口只读返回环境变量口径，写入操作返回错误。
	Settings *settings.Service
	// SyncTrigger 触发一次数据源同步（可为 nil）。
	//
	// 运维界面 POST /etl/sources/:name/sync 走它。要求实现是**异步**的：
	// 函数返回即表示已受理，同步在后台继续（同步可能跑很久，
	// HTTP 请求不该等它跑完）。互斥由 ETL 侧的 advisory lock 保证。
	//
	// actorID 是触发者（管理员），用于写入审计日志；可为 nil。
	SyncTrigger func(source string, actorID *uuid.UUID) error
	// ExportStore 是合规导出的字段映射模板存储（可为 nil）。
	//
	// 为 nil 时导出仍可用（走默认列），只是不能管理模板。
	ExportStore *export.Store
}

// server 持有全部依赖，并实现各接口的处理函数。
type server struct {
	deps    Deps
	limiter *auth.Limiter
}

// NewRouter 构造 gin 路由。
func NewRouter(deps Deps) *gin.Engine {
	s := &server{deps: deps, limiter: auth.NewLimiter(deps.Pool)}

	r := gin.New()
	r.Use(gin.Recovery())
	// 不信任任何代理头：客户端 IP 只取连接来源地址，避免伪造 X-Forwarded-For 绕过 IP 限流。
	_ = r.SetTrustedProxies(nil)
	r.Use(s.csrfGuard())

	v1 := r.Group("/api/v1")
	v1.POST("/setup", s.handleSetup)
	v1.POST("/auth/login", s.handleLogin)
	v1.POST("/auth/logout", s.handleLogout)
	v1.GET("/auth/me", s.requireAuth(), s.handleMe)

	users := v1.Group("/users", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin())
	users.GET("", s.handleListUsers)
	users.POST("", s.handleCreateUser)
	users.PATCH("/:id", s.handleUpdateUser)
	users.POST("/:id/reset-password", s.handleResetUserPassword)

	// 个人中心：自助改密。must_change_password 的会话只能调用这一个接口。
	// 设计文档 §12 列的是 POST /profile/password，§7 的白名单也写 POST；
	// PATCH 同样放行，避免两种写法都能用。
	v1.POST("/profile/password", s.requireAuth(), s.mustChangePasswordGuard(), s.handleChangePassword)
	v1.PATCH("/profile/password", s.requireAuth(), s.mustChangePasswordGuard(), s.handleChangePassword)

	// 多因子认证（M1.5-01 / M1.5-05）：登录的第二因子入口。
	// 这些接口在密码校验通过之后调用，用 challenge 换会话。
	v1.POST("/auth/login/otp", s.handleLoginOTP)
	v1.POST("/auth/login/recovery", s.handleLoginRecovery)

	// 个人中心的二次因子管理（M1.5-01 / M1.5-06）。
	profile := v1.Group("/profile", s.requireAuth(), s.mustChangePasswordGuard())
	profile.GET("/factors", s.handleProfileFactors)
	profile.PATCH("", s.handleProfileUpdate)
	profile.POST("/otp/setup", s.handleOTPSetup)
	profile.POST("/otp/confirm", s.handleOTPConfirm)
	profile.POST("/otp/disable", s.handleOTPDisable)
	profile.POST("/recovery/regenerate", s.handleRecoveryRegenerate)

	// MCP 端点：独立于 REST 前缀，用 Bearer Token 认证。
	if deps.MCPHandler != nil {
		r.Any(mcpEndpointPath, gin.WrapH(deps.MCPHandler))
	}

	// 漏洞检索接口复用 internal/search 服务（Task 12）。
	v1.POST("/vulnerabilities/search", s.requireAuth(), s.mustChangePasswordGuard(), s.handleSearch)

	// 运维接口（M2-02 / §9）：向量回填进度。只读，仅 admin。
	ops := v1.Group("/etl", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin())
	ops.GET("/backfill", s.handleBackfillProgress)

	// 运维接口（M3-04 / §9）：数据源同步状态与手动触发。仅 admin。
	ops.GET("/sources", s.handleListETLSources)
	ops.POST("/sources/:name/sync", s.handleTriggerETLSync)

	// 审计日志只读查询（D15）。仅 admin。
	v1.GET("/audit-logs", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleListAuditLogs)

	// MCP 令牌管理（M1.5-08）。仅 admin：令牌等价于外部客户端的钥匙。
	tokens := v1.Group("/mcp-tokens", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin())
	tokens.GET("", s.handleListTokens)
	tokens.POST("", s.handleCreateToken)
	tokens.POST("/:id/revoke", s.handleRevokeToken)

	// 系统设置（M1.5-10）。仅 admin。
	v1.GET("/settings", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleListSettings)
	v1.PATCH("/settings", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleUpdateSettings)
	v1.POST("/settings/test", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleTestSettings)

	// 合规导出（M3-03 / §9）。仅 admin：导出内容等同数据资产外流。
	exports := v1.Group("/export", s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin())
	exports.POST("", s.handleExport)
	exports.GET("/templates", s.handleListExportTemplates)
	exports.POST("/templates", s.handleCreateExportTemplate)
	exports.DELETE("/templates/:id", s.handleDeleteExportTemplate)

	// 健康检查：不做鉴权，供负载均衡与容器探针使用。
	r.GET("/healthz", s.handleHealthz)

	return r
}

// contextKey 是 gin 上下文里存放当前用户的键。
const contextKeyCurrentUser = "diting.current_user"

// contextKeyCurrentSession 是 gin 上下文里存放当前会话 ID 的键。
const contextKeyCurrentSession = "diting.current_session"

// currentUser 是当前请求对应的用户信息。
type currentUser struct {
	ID                 uuid.UUID
	Username           string
	Role               string
	MustChangePassword bool
}

// respondError 输出统一错误体：{"error":{"code":"...","message":"..."}}。
func respondError(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{
		"error": gin.H{
			"code":    code,
			"message": message,
		},
	})
}

// csrfGuard 校验状态变更请求的自定义头与来源。
//
// 要求同时满足：请求头 X-DiTing-Request: 1，且 Origin 或 Referer 指向配置的 PublicOrigin。
//
// MCP 端点（/mcp）不在此守卫范围内：它面向 AI Agent 客户端，
// 用 Bearer Token 认证，且按 MCP 规范用 Origin 白名单防 DNS 重绑定。
func (s *server) csrfGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == mcpEndpointPath {
			c.Next()
			return
		}

		switch c.Request.Method {
		case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		default:
			c.Next()
			return
		}

		if c.GetHeader(csrfHeaderName) != "1" {
			respondError(c, http.StatusForbidden, codeCSRFFailed, "缺少 "+csrfHeaderName+" 请求头")
			return
		}

		source := c.GetHeader("Origin")
		if source == "" {
			source = c.GetHeader("Referer")
		}
		if source == "" || !sameOrigin(source, s.deps.Cfg.PublicOrigin) {
			respondError(c, http.StatusForbidden, codeCSRFFailed, "请求来源不被信任")
			return
		}

		c.Next()
	}
}

// sameOrigin 比较两个地址的来源（scheme://host[:port]）是否一致。
func sameOrigin(candidate, publicOrigin string) bool {
	c := originOf(candidate)
	p := originOf(publicOrigin)
	return c != "" && p != "" && strings.EqualFold(c, p)
}

// originOf 提取地址里的来源部分（scheme://host[:port]）。
func originOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// requireAuth 解析会话 Cookie 并加载当前用户。
func (s *server) requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(cookie) == "" {
			respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
			return
		}

		sess, err := s.deps.Sessions.Resolve(c.Request.Context(), cookie)
		if err != nil {
			respondError(c, http.StatusUnauthorized, codeUnauthorized, "会话无效或已过期")
			return
		}

		user, err := s.loadUserCtx(c.Request.Context(), sess.UserID)
		if err != nil {
			respondError(c, http.StatusUnauthorized, codeUnauthorized, "会话无效或已过期")
			return
		}
		if !user.IsActive {
			respondError(c, http.StatusUnauthorized, codeUnauthorized, "账号已被禁用")
			return
		}

		c.Set(contextKeyCurrentUser, &currentUser{
			ID:                 user.ID,
			Username:           user.Username,
			Role:               user.Role,
			MustChangePassword: user.MustChangePassword,
		})
		c.Set(contextKeyCurrentSession, sess.ID)
		c.Next()
	}
}

// mustChangePasswordGuard 拦截「必须改密」用户的越权访问。
//
// 允许的接口：GET /auth/me、POST /auth/logout、PATCH /profile/password。
func (s *server) mustChangePasswordGuard() gin.HandlerFunc {
	allowed := map[string]bool{
		"/api/v1/auth/me":          true,
		"/api/v1/auth/logout":      true,
		"/api/v1/profile/password": true,
	}

	return func(c *gin.Context) {
		user := currentUserOf(c)
		if user == nil || !user.MustChangePassword {
			c.Next()
			return
		}
		if allowed[c.Request.URL.Path] {
			c.Next()
			return
		}
		respondError(c, http.StatusForbidden, codePasswordChange, "需要先修改初始密码")
	}
}

// requireAdmin 只允许 admin 角色访问。
func (s *server) requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		user := currentUserOf(c)
		if user == nil {
			respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
			return
		}
		if user.Role != "admin" {
			respondError(c, http.StatusForbidden, codeForbidden, "需要管理员权限")
			return
		}
		c.Next()
	}
}

// currentUserOf 取出上下文里的当前用户。
func currentUserOf(c *gin.Context) *currentUser {
	value, exists := c.Get(contextKeyCurrentUser)
	if !exists {
		return nil
	}
	user, ok := value.(*currentUser)
	if !ok {
		return nil
	}
	return user
}
