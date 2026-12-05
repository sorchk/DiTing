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
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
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
	codeNotInitialized     = "setup_not_configured"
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
	codeInternal           = "internal_error"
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
	// Settings 是系统设置服务（system_settings 通用 KV 表的读写门面）。
	//
	// 单用户模式下认证状态（密码哈希、MFA 开关、限流计数等）都存在这张表里，
	// 因此这里不再是可选依赖：为 nil 时按未初始化处理，仅用于测试容错。
	Settings *settings.Service
	// BootstrapToken 返回系统设置里保存的初始化令牌。
	//
	// 环境变量 SETUP_TOKEN 未配置时用它在 /setup 校验：serve 首次启动会在还没有
	// 用户的情况下生成一个令牌存进 system_settings 并打印到日志，
	// 之后可用 diting setup-token 再次打印。为 nil 时只认环境变量。
	BootstrapToken func(ctx context.Context) string
	// MCPHandler 是 MCP 端点处理器（可为 nil）。
	//
	// MCP 走独立端点 POST /mcp，不在 REST 前缀内；
	// 它用 Bearer Token 认证，不依赖会话，因此不受 CSRF 守卫约束。
	MCPHandler http.Handler
}

// server 持有全部依赖，并实现各接口的处理函数。
type server struct {
	deps    Deps
	limiter *auth.Limiter
}

// NewRouter 构造 gin 路由。
func NewRouter(deps Deps) *gin.Engine {
	s := &server{deps: deps, limiter: auth.NewLimiter(deps.Pool, deps.Settings)}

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

	// 二次因子登录：路径与设计文档 §8 对齐，具体因子尚未实现，统一返回 501。
	v1.POST("/auth/login/otp", s.handleNotImplemented("OTP 二次认证"))
	v1.POST("/auth/login/passkey/options", s.handleNotImplemented("Passkey 登录"))
	v1.POST("/auth/login/passkey/verify", s.handleNotImplemented("Passkey 登录"))
	v1.POST("/auth/login/recovery", s.handleNotImplemented("恢复码登录"))

	// 系统设置：只读地返回 system_settings 的元数据与当前值，
	// 供设置页按元数据自动渲染。写入接口（PUT /settings、/settings/test）本轮不实现。
	v1.GET("/settings", s.requireAuth(), s.mustChangePasswordGuard(), s.handleListSettings)

	// 单用户模式：用户管理接口整组删除（GET/POST /users、PATCH /users/{id}、
	// POST /users/{id}/reset-password），破窗改由 `diting admin reset-password` 承担。

	// 个人中心：自助改密。must_change_password 的会话只能调用这一个接口。
	// 设计文档 §12 列的是 POST /profile/password，§7 的白名单也写 POST；
	// PATCH 同样放行，避免两种写法都能用。
	v1.POST("/profile/password", s.requireAuth(), s.mustChangePasswordGuard(), s.handleChangePassword)
	v1.PATCH("/profile/password", s.requireAuth(), s.mustChangePasswordGuard(), s.handleChangePassword)

	// MCP 端点：独立于 REST 前缀，用 Bearer Token 认证。
	if deps.MCPHandler != nil {
		r.Any(mcpEndpointPath, gin.WrapH(deps.MCPHandler))
	}

	// 漏洞检索接口复用 internal/search 服务（Task 12）。
	v1.POST("/vulnerabilities/search", s.requireAuth(), s.mustChangePasswordGuard(), s.handleSearch)

	return r
}

// contextKey 是 gin 上下文里存放当前用户的键。
const contextKeyCurrentUser = "diting.current_user"

// contextKeyCurrentSession 是 gin 上下文里存放当前会话 ID 的键。
const contextKeyCurrentSession = "diting.current_session"

// currentUser 是当前请求对应的用户信息。
//
// 单用户模式下系统只有一个用户，因此没有 ID 与角色；认证状态从
// system_settings 的 auth.* 键读出。
type currentUser struct {
	// Username 是系统显示名（默认 DiTing）。
	Username string
	// MustChangePassword 表示会话仍处于「必须改密」状态。
	MustChangePassword bool
	// OTPEnabled 表示是否启用了 TOTP 二次认证。
	OTPEnabled bool
	// PasskeyCount 是已注册的 Passkey 数量。
	PasskeyCount int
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

		user, err := s.loadCurrentUser(c.Request.Context())
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
			return
		}

		c.Set(contextKeyCurrentUser, user)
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

// defaultUsername 是系统唯一用户的默认显示名。
const defaultUsername = "DiTing"

// loadCurrentUser 从 system_settings 的 auth.* 键读出当前用户状态。
//
// 单用户模式下没有用户表可查：显示名、强制改密标记、MFA 开关与 Passkey 数量
// 都是 KV 里的键。未配置（值不存在或为 JSON null）时按「未设置」处理：
// 显示名回落 DiTing，其余为 false / 0。
func (s *server) loadCurrentUser(ctx context.Context) (*currentUser, error) {
	user := &currentUser{Username: defaultUsername}
	if s.deps.Settings == nil {
		return user, nil
	}

	username, ok, err := s.deps.Settings.GetString(ctx, settings.KeyAuthUsername)
	if err != nil {
		return nil, err
	}
	if ok && strings.TrimSpace(username) != "" {
		user.Username = username
	}

	mustChange, _, err := s.deps.Settings.GetBool(ctx, settings.KeyAuthMustChangePassword)
	if err != nil {
		return nil, err
	}
	user.MustChangePassword = mustChange

	otpEnabled, _, err := s.deps.Settings.GetBool(ctx, settings.KeyAuthOTPEnabled)
	if err != nil {
		return nil, err
	}
	user.OTPEnabled = otpEnabled

	var passkeys []any
	if _, err := s.deps.Settings.GetJSON(ctx, settings.KeyAuthPasskeys, &passkeys); err != nil {
		return nil, err
	}
	user.PasskeyCount = len(passkeys)

	return user, nil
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
