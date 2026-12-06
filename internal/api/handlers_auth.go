package api

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// dummyHash 是用户不存在时用于抹平响应时间的哑元哈希。
var dummyHash = func() string {
	hash, err := auth.HashPassword("diting-dummy-password-timing-equalization")
	if err != nil {
		return ""
	}
	return hash
}()

// 密码强度要求：至少 8 位。
const minPasswordLength = 8

// 角色取值。
const (
	roleAdmin = "admin"
	roleUser  = "user"
)

// setupRequest 是初始化请求。
//
// 单用户模式：不再由调用方指定用户名与角色，显示名可选（默认 DiTing）。
type setupRequest struct {
	Password       string `json:"password"`
	DisplayName    string `json:"display_name"`
	BootstrapToken string `json:"bootstrap_token"`
}

// loginRequest 是登录请求。
//
// 单用户模式：系统只有一个用户，登录只需要密码。
type loginRequest struct {
	Password string `json:"password"`
}

// handleSetup 执行首次初始化：为系统唯一用户设置密码。
//
// 只在「尚未设置密码」时可用；需要提供初始化令牌（请求头或请求体）。
// 已初始化时返回 409，且不覆盖已有的密码哈希。
func (s *server) handleSetup(c *gin.Context) {
	var req setupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	// 环境变量 SETUP_TOKEN 优先；没配置时用系统设置里保存的令牌
	// （serve 首启生成、`diting setup-token` 可再次打印）。
	expected := strings.TrimSpace(s.deps.Cfg.SetupToken)
	if expected == "" && s.deps.BootstrapToken != nil {
		expected = strings.TrimSpace(s.deps.BootstrapToken(c.Request.Context()))
	}
	if expected == "" {
		respondError(c, http.StatusForbidden, codeSetupNotConfigured, "服务端未配置初始化令牌")
		return
	}

	provided := c.GetHeader(setupTokenHeaderName)
	if strings.TrimSpace(provided) == "" {
		provided = req.BootstrapToken
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		respondError(c, http.StatusForbidden, codeInvalidSetupToken, "初始化令牌无效")
		return
	}

	if len(req.Password) < minPasswordLength {
		respondError(c, http.StatusBadRequest, codeWeakPassword, "密码长度至少 8 位")
		return
	}

	ctx := c.Request.Context()

	// 已设置过密码后不允许再次初始化（幂等保护：不覆盖已有哈希）。
	initialized, err := s.isInitialized(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取初始化状态失败")
		return
	}
	if initialized {
		respondError(c, http.StatusConflict, codeSetupDone, "系统已完成初始化")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	handle, err := randomUserHandle()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成用户句柄失败")
		return
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = defaultUsername
	}

	if err := s.saveInitialAccount(ctx, displayName, handle, hash); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "初始化账号失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: displayName,
		Action:   audit.ActionUserCreate,
		Detail:   map[string]any{"username": displayName, "via": "setup"},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusCreated, gin.H{
		"ok":                   true,
		"username":             displayName,
		"must_change_password": true,
	})
}

// handleLogin 处理登录。
//
// 单用户模式：请求体只有密码，系统只认一个身份（显示名取自 KV，默认 DiTing）。
// 密码错误统一返回 401，不区分「用户不存在」与「密码错误」。
func (s *server) handleLogin(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	ip := s.clientIP(c)

	// 未初始化时明确告知前端去走初始化流程。
	initialized, err := s.isInitialized(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取初始化状态失败")
		return
	}
	if !initialized {
		respondError(c, http.StatusNotFound, codeNotInitialized, "系统尚未初始化")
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
		respondError(c, http.StatusTooManyRequests, codeAccountLocked, "账号已被临时锁定，请稍后再试")
		return
	}

	user, err := s.loadCurrentUser(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
		return
	}

	// 密码哈希是敏感项：未设置时 Get 返回 nil（不报错）。
	raw, _, err := s.deps.Settings.Get(ctx, settings.KeyAuthPasswordHash)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取密码哈希失败")
		return
	}
	passwordHash, _ := raw.(string)
	if passwordHash == "" {
		auth.VerifyPassword(dummyHash, req.Password)
		s.recordLoginFailure(c, user.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "密码不正确")
		return
	}

	if !auth.VerifyPassword(passwordHash, req.Password) {
		if err := s.limiter.RecordFailure(ctx); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "记录登录失败次数失败")
			return
		}
		s.recordLoginFailure(c, user.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "密码不正确")
		return
	}

	// 登录成功：清零失败计数、刷新最后登录时间。
	if err := s.limiter.Reset(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "重置登录失败计数失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthLastLoginAt,
		time.Now().UTC().Format(time.RFC3339), false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新登录时间失败")
		return
	}

	// 启用了第二因子的账号：此时**还没有会话**，只签发一个 5 分钟有效的
	// challenge，等用户完成第二因子后再建立会话（设计文档 §7 登录流程）。
	//
	// 单用户模式下因子状态全在 system_settings 的 auth.* 键里，
	// 因此这里不按用户 ID 查表，而是直接读设置。
	factors, err := s.availableFactors(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子状态失败")
		return
	}
	if len(factors) > 0 {
		// 按可用因子选挑战类型：有验证码就用验证码，只有 Passkey 时用
		// Passkey，只有恢复码时用恢复码。
		kind := challengeKindLoginRecovery
		switch {
		case containsFactor(factors, factorOTP):
			kind = challengeKindLoginOTP
		case containsFactor(factors, factorPasskey):
			kind = challengeKindLoginPasskey
		}
		challengeID, err := s.createLoginChallenge(ctx, kind, ip)
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "创建验证流程失败")
			return
		}
		s.writeAudit(c, audit.Event{
			Username: user.Username,
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": false, "stage": "password", "username": user.Username},
			IP:       ip,
		})
		c.JSON(http.StatusOK, gin.H{
			"need_second_factor": true,
			"challenge_id":       challengeID,
			"available_factors":  factors,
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
		Username: user.Username,
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": false, "username": user.Username},
		IP:       ip,
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "username": user.Username})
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
				Username: usernameOf(c),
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
//
// 单用户模式下没有用户表：账号信息与 MFA 状态都来自 system_settings。
func (s *server) handleMe(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var lastLoginAt any
	if raw, _, err := s.deps.Settings.Get(c.Request.Context(), settings.KeyAuthLastLoginAt); err == nil {
		lastLoginAt = raw
	}
	var createdAt any
	if raw, _, err := s.deps.Settings.Get(c.Request.Context(), settings.KeyAuthPasswordUpdatedAt); err == nil {
		createdAt = raw
	}

	c.JSON(http.StatusOK, gin.H{
		"username":             user.Username,
		"display_name":         user.Username,
		"must_change_password": user.MustChangePassword,
		"otp_enabled":          user.OTPEnabled,
		"passkey_count":        user.PasskeyCount,
		"last_login_at":        lastLoginAt,
		"created_at":           createdAt,
	})
}

// recordLoginFailure 写入失败登录审计。
//
// IP 维度限流靠审计里的 detail.failed 统计，因此失败必须落审计。
func (s *server) recordLoginFailure(c *gin.Context, username string) {
	s.writeAudit(c, audit.Event{
		Username: username,
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": true, "username": username},
		IP:       s.clientIP(c),
	})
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

// nullableString 把空串转成 NULL。
func nullableString(raw string) any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return raw
}

// retryAfterSeconds 计算 Retry-After 秒数。
func retryAfterSeconds(until time.Time) string {
	seconds := int(time.Until(until).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}
