package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// dummyHash 是账号尚未初始化时用于抹平响应时间的哑元哈希。
var dummyHash = func() string {
	hash, err := auth.HashPassword("diting-dummy-password-timing-equalization")
	if err != nil {
		return ""
	}
	return hash
}()

// 密码强度要求：至少 8 位。
const minPasswordLength = 8

// userHandleBytes 是用户句柄的字节数。
const userHandleBytes = 16

// setupRequest 是初始化请求。
//
// 单用户模式：只需要密码与可选的显示名。
type setupRequest struct {
	Password       string `json:"password"`
	DisplayName    string `json:"display_name"`
	BootstrapToken string `json:"bootstrap_token"`
}

// loginRequest 是登录请求。
//
// 单用户模式：没有用户名，只有密码。
type loginRequest struct {
	Password string `json:"password"`
}

// handleSetup 执行首次初始化：设置账号密码与显示名。
//
// 幂等性由 auth.password_hash 是否已设置决定：已设置（值非 JSON null）时返回 409。
func (s *server) handleSetup(c *gin.Context) {
	var req setupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()

	// 初始化令牌校验：请求体没传 bootstrap_token 表示不校验；
	// 传了就必须与服务端的令牌一致。
	// 服务端令牌的来源优先级：环境变量 SETUP_TOKEN > 系统设置 auth.setup_token。
	provided := strings.TrimSpace(req.BootstrapToken)
	if provided == "" {
		provided = strings.TrimSpace(c.GetHeader(setupTokenHeaderName))
	}
	if provided != "" {
		expected := strings.TrimSpace(s.deps.Cfg.SetupToken)
		if expected == "" && s.deps.BootstrapToken != nil {
			expected = strings.TrimSpace(s.deps.BootstrapToken(ctx))
		}
		if expected == "" && s.deps.Settings != nil {
			// 最后回落到系统设置里的 auth.setup_token。
			if stored, _, err := s.deps.Settings.GetString(ctx, settings.KeySetupToken); err == nil {
				expected = strings.TrimSpace(stored)
			}
		}
		if expected == "" {
			respondError(c, http.StatusForbidden, codeSetupNotConfigured, "服务端未配置初始化令牌")
			return
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			respondError(c, http.StatusForbidden, codeInvalidSetupToken, "初始化令牌无效")
			return
		}
	}

	if code, msg, ok := validatePassword(req.Password); !ok {
		respondError(c, http.StatusBadRequest, code, msg)
		return
	}

	// 已经初始化过就不允许重复初始化。
	state, err := s.loadAccountState(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
		return
	}
	if state.PasswordConfigured {
		respondError(c, http.StatusConflict, codeSetupDone, "系统已完成初始化")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = defaultUsername
	}

	handle, err := generateUserHandle()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成用户句柄失败")
		return
	}

	// 账号状态全部落在 system_settings 的 auth.* 键上。
	writes := []struct {
		key    string
		value  any
		secret bool
	}{
		{settings.KeyAuthPasswordHash, hash, false},
		{settings.KeyAuthUsername, displayName, false},
		{settings.KeyAuthUserHandle, handle, false},
		{settings.KeyAuthMustChangePassword, true, false},
		{settings.KeyAuthFailedLoginAttempts, 0, false},
		{settings.KeyAuthLockedUntil, "", false},
		{settings.KeyAuthPasswordUpdatedAt, nowRFC3339(), false},
	}
	for _, w := range writes {
		if err := s.writeSetting(ctx, w.key, w.value, w.secret); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "写入账号状态失败")
			return
		}
	}

	s.writeAudit(c, audit.Event{
		Username: displayName,
		Action:   audit.ActionUserCreate,
		Detail:   map[string]any{"username": displayName, "via": "setup"},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusCreated, gin.H{
		"ok":                   true,
		"must_change_password": true,
	})
}

// handleLogin 处理登录。
//
// 单用户模式：只有密码。密码错误与未初始化返回的文案互不相同，
// 但都不会泄露锁定的具体状态。
func (s *server) handleLogin(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	ip := s.clientIP(c)

	state, err := s.loadAccountState(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
		return
	}

	// 尚未初始化：直接告诉调用方先去初始化。
	if !state.PasswordConfigured {
		respondError(c, http.StatusNotFound, codeSetupNotReady, "系统尚未完成初始化")
		return
	}

	// IP 维度限流：一小时内失败次数超限后冷却 15 分钟。
	blocked, until, err := s.limiter.IPBlock(ctx, ip)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "校验登录限流状态失败")
		return
	}
	if blocked {
		c.Header("Retry-After", retryAfterSeconds(until))
		respondError(c, http.StatusTooManyRequests, codeIPRateLimited, "该来源的登录尝试过于频繁，请稍后再试")
		return
	}

	// 账号维度限流：锁定期间即使密码正确也拒绝。
	locked, until, err := s.limiter.AccountLock(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "校验账号锁定状态失败")
		return
	}
	if locked {
		c.Header("Retry-After", retryAfterSeconds(until))
		respondError(c, http.StatusForbidden, codeAccountLocked, "账号已被临时锁定，请稍后再试")
		return
	}

	if !auth.VerifyPassword(state.PasswordHash, req.Password) {
		if err := s.limiter.RecordFailure(ctx); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "记录登录失败次数失败")
			return
		}
		s.recordLoginFailure(c, state.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码不正确")
		return
	}

	// 登录成功：清零失败计数、刷新最后登录时间。
	if err := s.limiter.Reset(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "重置登录失败计数失败")
		return
	}
	if err := s.writeSettingString(ctx, settings.KeyAuthLastLoginAt, nowRFC3339()); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新登录时间失败")
		return
	}

	// 启用了第二因子的账号：此时**还没有会话**，只签发一个 5 分钟有效的
	// challenge，等用户完成第二因子后再建立会话。
	if state.OTPEnabled {
		challengeID, err := s.createChallenge(ctx, challengeKindLoginOTP, ip)
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "创建验证流程失败")
			return
		}
		s.writeAudit(c, audit.Event{
			Username: state.Username,
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": false, "stage": "password", "username": state.Username},
			IP:       ip,
		})
		c.JSON(http.StatusOK, gin.H{
			"need_second_factor": true,
			"challenge_id":       challengeID.String(),
			"available_factors":  []string{factorOTP, factorPasskey, factorRecovery},
		})
		return
	}

	token, err := s.deps.Sessions.Create(ctx, "password", ip, c.Request.UserAgent())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建会话失败")
		return
	}
	s.setSessionCookie(c, token)

	s.writeAudit(c, audit.Event{
		Username: state.Username,
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": false, "username": state.Username},
		IP:       ip,
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleLogout 撤销当前会话。
func (s *server) handleLogout(c *gin.Context) {
	ctx := c.Request.Context()

	if cookie, err := c.Cookie(sessionCookieName); err == nil && strings.TrimSpace(cookie) != "" {
		sess, err := s.deps.Sessions.Resolve(ctx, cookie)
		if err == nil && sess != nil {
			if err := s.deps.Sessions.Revoke(ctx, sess.ID); err != nil {
				respondError(c, http.StatusInternalServerError, codeInternal, "撤销会话失败")
				return
			}
			s.writeAudit(c, audit.Event{
				Username: s.auditUsername(c),
				Action:   audit.ActionLogout,
				Detail:   map[string]any{},
				IP:       s.clientIP(c),
			})
		}
	}

	s.clearSessionCookie(c)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleMe 返回当前登录用户的信息。
func (s *server) handleMe(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	state, err := s.loadAccountState(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
		return
	}

	// 单用户模式没有角色概念，也没有独立的注册时间：
	// 账号「创建时间」用密码最近一次设置时间近似。
	createdAt := state.PasswordUpdatedAt
	if createdAt == "" {
		createdAt = ""
	}

	c.JSON(http.StatusOK, gin.H{
		"username":             state.Username,
		"display_name":         state.Username,
		"must_change_password": state.MustChangePassword,
		"otp_enabled":          state.OTPEnabled,
		"passkey_count":        len(state.Passkeys),
		"last_login_at":        state.LastLoginAt,
		"created_at":           createdAt,
	})
}

// recordLoginFailure 写入失败登录审计。
func (s *server) recordLoginFailure(c *gin.Context, username string) {
	s.writeAudit(c, audit.Event{
		Username: username,
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": true, "username": username},
		IP:       s.clientIP(c),
	})
}

// auditUsername 取当前请求对应的用户名；取不到时回落到 "system"。
func (s *server) auditUsername(c *gin.Context) string {
	if user := currentUserOf(c); user != nil && strings.TrimSpace(user.Username) != "" {
		return user.Username
	}
	if state, err := s.loadAccountState(c.Request.Context()); err == nil && strings.TrimSpace(state.Username) != "" {
		return state.Username
	}
	return "system"
}

// writeAudit 写审计日志，失败只记录不中断请求。
func (s *server) writeAudit(c *gin.Context, e audit.Event) {
	if s.deps.Audit == nil {
		return
	}
	if err := s.deps.Audit.Write(c.Request.Context(), e); err != nil {
		c.Error(err)
	}
}

// setSessionCookie 写出会话 Cookie。
func (s *server) setSessionCookie(c *gin.Context, token string) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.deps.Cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.deps.Cfg.SessionTTL.Seconds()),
	})
}

// clearSessionCookie 清除会话 Cookie。
func (s *server) clearSessionCookie(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.deps.Cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// clientIP 取请求来源 IP。
func (s *server) clientIP(c *gin.Context) string {
	return c.ClientIP()
}

// validatePassword 校验密码强度。
func validatePassword(password string) (code, message string, ok bool) {
	if password == "" {
		return codeInvalidRequest, "密码不能为空", false
	}
	if len(password) < minPasswordLength {
		return codeWeakPassword, "密码长度至少 8 位", false
	}
	return "", "", true
}

// generateUserHandle 生成 16 字节随机用户句柄（base64）。
func generateUserHandle() (string, error) {
	raw := make([]byte, userHandleBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// retryAfterSeconds 计算 Retry-After 秒数。
func retryAfterSeconds(until time.Time) string {
	seconds := int(time.Until(until).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}
