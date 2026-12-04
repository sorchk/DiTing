// Package api 实现谛听的 HTTP 接口层（REST，前缀 /api/v1）。
//
// 本任务覆盖认证基础：初始化、登录登出、读取资料、用户管理。
// 其余业务接口由后续任务补充。
package api

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
)

// 会话 Cookie 名称。
const sessionCookieName = "diting_session"

// CSRF 自定义请求头。
const csrfHeaderName = "X-DiTing-Request"

// 初始化令牌请求头。
const setupTokenHeaderName = "X-Setup-Token"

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

	// 漏洞检索接口由 Task 12/15 接线，先占位返回 501。
	v1.POST("/vulnerabilities/search", s.handleSearchNotImplemented)

	return r
}

// contextKey 是 gin 上下文里存放当前用户的键。
const contextKeyCurrentUser = "diting.current_user"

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
func (s *server) csrfGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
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

// handleSearchNotImplemented 是漏洞检索接口的占位实现。
func (s *server) handleSearchNotImplemented(c *gin.Context) {
	respondError(c, http.StatusNotImplemented, codeNotImplemented, "漏洞检索接口尚未实现")
}
