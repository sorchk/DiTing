package api

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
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
type setupRequest struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	DisplayName    string `json:"display_name"`
	Email          string `json:"email"`
	BootstrapToken string `json:"bootstrap_token"`
}

// loginRequest 是登录请求。
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// handleSetup 执行首次初始化：创建首个 admin 用户。
//
// 只在 users 表为空时可用；需要提供初始化令牌（请求头或请求体）。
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

	if code, msg, ok := validateUsernamePassword(req.Username, req.Password); !ok {
		respondError(c, http.StatusBadRequest, code, msg)
		return
	}

	ctx := c.Request.Context()

	// 已有用户后不允许再次初始化。
	var count int
	if err := s.deps.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户数量失败")
		return
	}
	if count > 0 {
		respondError(c, http.StatusConflict, codeSetupDone, "系统已完成初始化")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	const q = `INSERT INTO users (username, display_name, email, password_hash, role, is_active)
	           VALUES ($1, $2, $3, $4, $5, TRUE)
	        RETURNING id, created_at`
	var (
		newID     uuid.UUID
		createdAt time.Time
	)
	err = s.deps.Pool.QueryRow(ctx, q,
		req.Username,
		nullableString(req.DisplayName),
		nullableString(req.Email),
		hash,
		roleAdmin,
	).Scan(&newID, &createdAt)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建管理员失败")
		return
	}

	user := userRecord{
		ID:           newID,
		Username:     req.Username,
		PasswordHash: hash,
		Role:         roleAdmin,
		IsActive:     true,
		CreatedAt:    createdAt,
	}
	if req.DisplayName != "" {
		user.DisplayName = &req.DisplayName
	}
	if req.Email != "" {
		user.Email = &req.Email
	}

	s.writeAudit(c, audit.Event{
		UserID: &newID,
		Action: audit.ActionUserCreate,
		Detail: map[string]any{"username": req.Username, "role": roleAdmin, "via": "setup"},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusCreated, newUserView(user))
}

// handleLogin 处理登录。
//
// 用户不存在与密码错误返回完全相同的 401，避免暴露账号是否存在。
func (s *server) handleLogin(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "用户名不能为空")
		return
	}

	ctx := c.Request.Context()
	ip := s.clientIP(c)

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
	locked, until, err := s.limiter.AccountLock(ctx, req.Username)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "校验账号锁定状态失败")
		return
	}
	if locked {
		c.Header("Retry-After", retryAfterSeconds(until))
		respondError(c, http.StatusTooManyRequests, codeAccountLocked, "账号已被临时锁定，请稍后再试")
		return
	}

	user, err := s.findUserByUsername(ctx, req.Username)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// 用户不存在时也做一次哈希校验，抹平时间差，避免通过响应时间枚举账号。
		auth.VerifyPassword(dummyHash, req.Password)
		s.recordLoginFailure(c, nil, req.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码不正确")
		return
	case err != nil:
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}

	if !user.IsActive {
		auth.VerifyPassword(user.PasswordHash, req.Password)
		s.recordLoginFailure(c, &user.ID, req.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码不正确")
		return
	}

	if !auth.VerifyPassword(user.PasswordHash, req.Password) {
		if err := s.limiter.RecordFailure(ctx, &user.ID, req.Username); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "记录登录失败次数失败")
			return
		}
		s.recordLoginFailure(c, &user.ID, req.Username)
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码不正确")
		return
	}

	// 登录成功：清零失败计数、刷新最后登录时间、建立会话。
	if err := s.limiter.Reset(ctx, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "重置登录失败计数失败")
		return
	}
	if _, err := s.deps.Pool.Exec(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1`, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新登录时间失败")
		return
	}

	// 启用了第二因子的账号：此时**还没有会话**，只签发一个 5 分钟有效的
	// challenge，等用户完成第二因子后再建立会话（设计文档 §7 登录流程）。
	factors, err := s.availableFactors(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子状态失败")
		return
	}
	if len(factors) > 0 {
		kind := challengeKindLoginOTP
		if !containsFactor(factors, factorOTP) {
			kind = challengeKindLoginRecovery
		}
		challengeID, err := s.createChallenge(ctx, user.ID, kind, ip)
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "创建验证流程失败")
			return
		}
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": false, "stage": "password", "username": user.Username},
			IP:     ip,
		})
		c.JSON(http.StatusOK, gin.H{
			"user":                   newUserView(user),
			"requires_second_factor": true,
			"challenge_id":           challengeID.String(),
			"available_factors":      factors,
		})
		return
	}

	token, err := s.deps.Sessions.Create(ctx, user.ID, "password", ip, c.Request.UserAgent())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建会话失败")
		return
	}
	s.setSessionCookie(c, token)

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": false, "username": user.Username},
		IP:     ip,
	})

	c.JSON(http.StatusOK, gin.H{
		"user":                   newUserView(user),
		"requires_second_factor": false,
	})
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
				UserID: &sess.UserID,
				Action: audit.ActionLogout,
				Detail: map[string]any{},
				IP:     s.clientIP(c),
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

	record, err := s.loadUserCtx(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}
	c.JSON(http.StatusOK, newUserView(record))
}

// recordLoginFailure 写入失败登录审计。
func (s *server) recordLoginFailure(c *gin.Context, userID *uuid.UUID, username string) {
	s.writeAudit(c, audit.Event{
		UserID: userID,
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": true, "username": username},
		IP:     s.clientIP(c),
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

// validateUsernamePassword 校验用户名与密码。
func validateUsernamePassword(username, password string) (code, message string, ok bool) {
	if strings.TrimSpace(username) == "" {
		return codeInvalidRequest, "用户名不能为空", false
	}
	if len(password) < minPasswordLength {
		return codeWeakPassword, "密码长度至少 8 位", false
	}
	return "", "", true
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
