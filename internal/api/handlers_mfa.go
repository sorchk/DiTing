// 本文件是多因子认证（M1.5-01 / M1.5-05 / M1.5-06）的接口实现：
// TOTP 启用/确认/禁用、恢复码生成与使用、二次因子登录、以及个人中心的因子状态。
//
// 设计要点（设计文档 §7）：
//   - 二次因子是**可选**加强：密码通过后若用户启用了 TOTP 或已有 Passkey，
//     登录不建立会话，而是签发一个 5 分钟有效、一次性消费的 challenge；
//   - 恢复码是兜底手段：8 组、一次性、只存 SHA-256 哈希，用掉即标记；
//   - 启用 TOTP 时 secret 用 AES-GCM 加密存储（复用设置服务的信封格式），
//     确认启用与生成恢复码在**同一个事务**里完成。
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
)

// challenge 类型（对应 auth_challenges.kind）。
const (
	challengeKindLoginOTP      = "login_otp"
	challengeKindLoginPasskey  = "login_passkey"
	challengeKindLoginRecovery = "login_recovery"
)

// challengeTTL 是二次因子 challenge 的有效期。
//
// 设计文档 §7：challenge 一次性消费，有效期 5 分钟。
const challengeTTL = 5 * time.Minute

// 可用因子标识（登录响应里的 available_factors）。
const (
	factorOTP      = "otp"
	factorPasskey  = "passkey"
	factorRecovery = "recovery"
)

// 会话认证级别（sessions.auth_level）。
const (
	authLevelPasswordOTP     = "password+otp"
	authLevelPasswordPasskey = "password+passkey"
	authLevelPasskey         = "passkey"
	authLevelRecovery        = "recovery"
)

// 二级因子请求体。
type secondFactorRequest struct {
	// ChallengeID 是登录第一步签发的 challenge。
	ChallengeID string `json:"challenge_id"`
	// Code 是 TOTP 验证码或恢复码。
	Code string `json:"code"`
	// Factor 指定因子类型（otp / recovery）；为空时按 otp 处理。
	Factor string `json:"factor"`
}

// otpSetupRequest 是启用 TOTP 的第一步（生成密钥）。
type otpSetupRequest struct {
	// CurrentPassword 是当前密码。
	//
	// 设计文档没写这一步要密码，但会话一旦被劫持，对方就能给自己启用
	// 二次因子把原主锁在外面。所以这里要求当前密码：启用/停用是
	// 「改自己的门锁」，应当知道旧密码。
	CurrentPassword string `json:"current_password"`
}

// otpConfirmRequest 是确认启用 TOTP（输入一次有效验证码）。
type otpConfirmRequest struct {
	Code string `json:"code"`
}

// otpDisableRequest 是停用 TOTP。
type otpDisableRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

// recoveryRegenerateRequest 是重新生成恢复码。
type recoveryRegenerateRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
	// Factor 指定第二因子类型（otp / recovery）；为空时按 otp 处理。
	Factor string `json:"factor"`
}

// profileUpdateRequest 是修改显示名与邮箱。
type profileUpdateRequest struct {
	DisplayName     string `json:"display_name"`
	Email           string `json:"email"`
	CurrentPassword string `json:"current_password"`
}

// 因子状态视图。
type factorsView struct {
	OTPEnabled        bool       `json:"otp_enabled"`
	OTPConfirmedAt    *time.Time `json:"otp_confirmed_at"`
	PasskeyCount      int        `json:"passkey_count"`
	RecoveryRemaining int        `json:"recovery_codes_remaining"`
}

// handleLoginOTP 用 TOTP 验证码完成二次因子登录。
func (s *server) handleLoginOTP(c *gin.Context) {
	var req secondFactorRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	challenge, user, ok := s.loadLoginChallenge(c, req.ChallengeID,
		challengeKindLoginOTP, challengeKindLoginRecovery)
	if !ok {
		return
	}

	secret, err := s.loadOTPSecret(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子密钥失败")
		return
	}
	if secret == "" {
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "该账号未启用验证码")
		return
	}

	valid, err := auth.ValidateTOTP(secret, req.Code, time.Now())
	if err != nil || !valid {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true, "stage": "otp"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	if !s.consumeChallenge(ctx, challenge.ID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.completeLogin(c, user, authLevelPasswordOTP)
}

// handleLoginRecovery 用恢复码完成二次因子登录。
func (s *server) handleLoginRecovery(c *gin.Context) {
	var req secondFactorRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	challenge, user, ok := s.loadLoginChallenge(c, req.ChallengeID,
		challengeKindLoginOTP, challengeKindLoginRecovery)
	if !ok {
		return
	}

	used, err := s.consumeRecoveryCode(ctx, user.ID, req.Code)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "校验恢复码失败")
		return
	}
	if !used {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true, "stage": "recovery"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "恢复码不正确或已被使用")
		return
	}

	if !s.consumeChallenge(ctx, challenge.ID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionRecoveryUsed,
		Detail: map[string]any{"via": "login"},
		IP:     s.clientIP(c),
	})

	s.completeLogin(c, user, authLevelRecovery)
}

// handleProfileFactors 返回当前用户的二次因子状态。
func (s *server) handleProfileFactors(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	view, err := s.loadFactors(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子状态失败")
		return
	}
	c.JSON(http.StatusOK, view)
}

// handleOTPSetup 生成 TOTP 密钥，等待用户扫码确认。
//
// 密钥此时还没生效（otp_enabled 仍是 FALSE），只有确认接口校验通过后才启用。
func (s *server) handleOTPSetup(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpSetupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, user.ID, req.CurrentPassword) {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionOTPEnable,
			Detail: map[string]any{"failed": true, "stage": "setup"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成验证码密钥失败")
		return
	}
	enc, err := s.encryptSecret(secret)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "加密验证码密钥失败")
		return
	}

	// 只更新密钥，不动 otp_enabled：确认之前它还没有生效。
	const q = `UPDATE users SET otp_secret_encrypted = $2, otp_confirmed_at = NULL, updated_at = NOW()
	           WHERE id = $1`
	if _, err := s.deps.Pool.Exec(ctx, q, user.ID, enc); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存验证码密钥失败")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"secret":           secret,
		"provisioning_uri": auth.TOTPProvisioningURI(secret, "DiTing", user.Username),
	})
}

// handleOTPConfirm 确认启用 TOTP，并一次性返回 8 组恢复码。
//
// 启用标记与恢复码生成在同一个事务里：要么都成功，要么都不生效。
func (s *server) handleOTPConfirm(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpConfirmRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	secret, err := s.loadOTPSecret(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取验证码密钥失败")
		return
	}
	if secret == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请先生成验证码密钥")
		return
	}

	valid, err := auth.ValidateTOTP(secret, req.Code, time.Now())
	if err != nil || !valid {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionOTPEnable,
			Detail: map[string]any{"failed": true, "stage": "confirm"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	codes, err := auth.GenerateRecoveryCodes()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成恢复码失败")
		return
	}

	tx, err := s.deps.Pool.Begin(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "开启事务失败")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// 同一事务：置启用标记 + 清掉旧恢复码 + 写入新恢复码。
	if _, err := tx.Exec(ctx,
		`UPDATE users SET otp_enabled = TRUE, otp_confirmed_at = NOW(), updated_at = NOW() WHERE id = $1`,
		user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "启用验证码失败")
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "清理旧恢复码失败")
		return
	}
	for _, code := range codes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, $2)`,
			user.ID, auth.HashRecoveryCode(code)); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "保存恢复码失败")
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "提交事务失败")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionOTPEnable,
		Detail: map[string]any{"recovery_codes": len(codes)},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// handleOTPDisable 停用 TOTP：需当前密码 + 一次有效验证码。
func (s *server) handleOTPDisable(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpDisableRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, user.ID, req.CurrentPassword) {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionOTPDisable,
			Detail: map[string]any{"failed": true, "stage": "password"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	secret, err := s.loadOTPSecret(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取验证码密钥失败")
		return
	}
	if secret == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "该账号未启用验证码")
		return
	}
	valid, err := auth.ValidateTOTP(secret, req.Code, time.Now())
	if err != nil || !valid {
		s.writeAudit(c, audit.Event{
			UserID: &user.ID,
			Action: audit.ActionOTPDisable,
			Detail: map[string]any{"failed": true, "stage": "otp"},
			IP:     s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	tx, err := s.deps.Pool.Begin(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "开启事务失败")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`UPDATE users SET otp_enabled = FALSE, otp_secret_encrypted = NULL, otp_confirmed_at = NULL, updated_at = NOW()
		 WHERE id = $1`, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "停用验证码失败")
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "清理恢复码失败")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "提交事务失败")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionOTPDisable,
		Detail: map[string]any{},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleRecoveryRegenerate 重新生成恢复码：需当前密码 + 二次因子。
func (s *server) handleRecoveryRegenerate(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req recoveryRegenerateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, user.ID, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	// 启用了 TOTP 就必须再过一次第二因子；没启用时密码本身就是唯一凭据。
	factors, err := s.loadFactors(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子状态失败")
		return
	}
	if factors.OTPEnabled {
		if !s.verifySecondFactor(ctx, user.ID, req.Factor, req.Code) {
			s.writeAudit(c, audit.Event{
				UserID: &user.ID,
				Action: audit.ActionRecoveryRegenerate,
				Detail: map[string]any{"failed": true},
				IP:     s.clientIP(c),
			})
			respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "第二因子验证不正确")
			return
		}
	}

	codes, err := auth.GenerateRecoveryCodes()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成恢复码失败")
		return
	}

	tx, err := s.deps.Pool.Begin(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "开启事务失败")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "清理旧恢复码失败")
		return
	}
	for _, code := range codes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, $2)`,
			user.ID, auth.HashRecoveryCode(code)); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "保存恢复码失败")
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "提交事务失败")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionRecoveryRegenerate,
		Detail: map[string]any{"recovery_codes": len(codes)},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// handleProfileUpdate 修改显示名与邮箱（需当前密码）。
func (s *server) handleProfileUpdate(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req profileUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, user.ID, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	if _, err := s.deps.Pool.Exec(ctx,
		`UPDATE users SET display_name = $2, email = $3, updated_at = NOW() WHERE id = $1`,
		user.ID, nullableString(req.DisplayName), nullableString(req.Email)); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新个人资料失败")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionProfileUpdate,
		Detail: map[string]any{"fields": []string{"display_name", "email"}},
		IP:     s.clientIP(c),
	})

	record, err := s.loadUserCtx(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": newUserView(record)})
}

// loadFactors 读取用户的二次因子状态。
func (s *server) loadFactors(ctx context.Context, userID uuid.UUID) (factorsView, error) {
	var view factorsView
	var confirmed *time.Time
	err := s.deps.Pool.QueryRow(ctx,
		`SELECT otp_enabled, otp_confirmed_at FROM users WHERE id = $1`, userID).
		Scan(&view.OTPEnabled, &confirmed)
	if err != nil {
		return factorsView{}, fmt.Errorf("查询二次因子状态失败：%w", err)
	}
	view.OTPConfirmedAt = confirmed

	if err := s.deps.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM user_passkeys WHERE user_id = $1`, userID).
		Scan(&view.PasskeyCount); err != nil {
		return factorsView{}, fmt.Errorf("查询 Passkey 数量失败：%w", err)
	}
	if err := s.deps.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).
		Scan(&view.RecoveryRemaining); err != nil {
		return factorsView{}, fmt.Errorf("查询剩余恢复码失败：%w", err)
	}
	return view, nil
}

// availableFactors 返回该用户可用的二次因子。
//
// 没有启用任何第二因子时返回空切片——登录会直接建立会话。
func (s *server) availableFactors(ctx context.Context, userID uuid.UUID) ([]string, error) {
	factors, err := s.loadFactors(ctx, userID)
	if err != nil {
		return nil, err
	}
	var list []string
	if factors.OTPEnabled {
		list = append(list, factorOTP)
	}
	if factors.PasskeyCount > 0 {
		list = append(list, factorPasskey)
	}
	if factors.RecoveryRemaining > 0 {
		list = append(list, factorRecovery)
	}
	return list, nil
}

// createChallenge 签发一个二次因子 challenge。
func (s *server) createChallenge(ctx context.Context, userID uuid.UUID, kind, ip string) (uuid.UUID, error) {
	var id uuid.UUID
	const q = `INSERT INTO auth_challenges (user_id, kind, ip, expires_at)
	           VALUES ($1, $2, $3, NOW() + $4::interval)
	           RETURNING id`
	err := s.deps.Pool.QueryRow(ctx, q, userID, kind, nullableString(ip), challengeTTL.String()).
		Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("创建验证流程失败：%w", err)
	}
	return id, nil
}

// challengeRecord 是一条 challenge 记录。
type challengeRecord struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	Kind      string
	ExpiresAt time.Time
	Consumed  bool
}

// loadLoginChallenge 读取并校验登录用的 challenge。
//
// kinds 是这个入口允许的 challenge 类型。登录只签发一个「待完成第二因子」的
// challenge，验证码与恢复码两个入口都能用它——凭哪种因子由用户自己选，
// 两个入口各自校验自己的因子（验证码走 TOTP 密钥，恢复码走一次性哈希表）。
func (s *server) loadLoginChallenge(c *gin.Context, rawID string, kinds ...string) (challengeRecord, userRecord, bool) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程标识不正确")
		return challengeRecord{}, userRecord{}, false
	}

	ctx := c.Request.Context()
	var (
		rec      challengeRecord
		consumed *time.Time
	)
	const q = `SELECT id, user_id, kind, expires_at, consumed_at FROM auth_challenges WHERE id = $1`
	err = s.deps.Pool.QueryRow(ctx, q, id).
		Scan(&rec.ID, &rec.UserID, &rec.Kind, &rec.ExpiresAt, &consumed)
	if errors.Is(err, pgx.ErrNoRows) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return challengeRecord{}, userRecord{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取验证流程失败")
		return challengeRecord{}, userRecord{}, false
	}
	if consumed != nil {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return challengeRecord{}, userRecord{}, false
	}
	if time.Now().After(rec.ExpiresAt) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已过期，请重新登录")
		return challengeRecord{}, userRecord{}, false
	}
	if !containsFactor(kinds, rec.Kind) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选方式不匹配")
		return challengeRecord{}, userRecord{}, false
	}

	user, err := s.loadUserCtx(ctx, rec.UserID)
	if err != nil {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return challengeRecord{}, userRecord{}, false
	}
	if !user.IsActive {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码不正确")
		return challengeRecord{}, userRecord{}, false
	}
	return rec, user, true
}

// consumeChallenge 一次性消费 challenge。
//
// 用 UPDATE ... WHERE consumed_at IS NULL RETURNING 的写法，
// 保证并发提交同一个 challenge 时只有一个能成功。
func (s *server) consumeChallenge(ctx context.Context, id uuid.UUID) bool {
	tag, err := s.deps.Pool.Exec(ctx,
		`UPDATE auth_challenges SET consumed_at = NOW() WHERE id = $1 AND consumed_at IS NULL`, id)
	if err != nil {
		return false
	}
	return tag.RowsAffected() == 1
}

// completeLogin 建立会话并返回登录结果。
func (s *server) completeLogin(c *gin.Context, user userRecord, authLevel string) {
	ctx := c.Request.Context()
	ip := s.clientIP(c)

	token, err := s.deps.Sessions.Create(ctx, user.ID, authLevel, ip, c.Request.UserAgent())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建会话失败")
		return
	}
	s.setSessionCookie(c, token)

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": false, "stage": "second_factor", "auth_level": authLevel},
		IP:     ip,
	})

	c.JSON(http.StatusOK, gin.H{"user": newUserView(user), "auth_level": authLevel})
}

// loadOTPSecret 读取并解密用户的 TOTP 密钥。
func (s *server) loadOTPSecret(ctx context.Context, userID uuid.UUID) (string, error) {
	var enc []byte
	err := s.deps.Pool.QueryRow(ctx,
		`SELECT otp_secret_encrypted FROM users WHERE id = $1`, userID).Scan(&enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("查询验证码密钥失败：%w", err)
	}
	if len(enc) == 0 {
		return "", nil
	}
	if s.deps.Settings == nil {
		return "", errors.New("设置服务未注入，无法解密验证码密钥")
	}
	secret, err := s.deps.Settings.DecryptSecret(enc)
	if err != nil {
		return "", fmt.Errorf("解密验证码密钥失败：%w", err)
	}
	return secret, nil
}

// encryptSecret 用设置服务的密钥加密明文。
func (s *server) encryptSecret(plain string) ([]byte, error) {
	if s.deps.Settings == nil {
		return nil, errors.New("设置服务未注入，无法加密敏感数据")
	}
	return s.deps.Settings.EncryptSecret(plain)
}

// verifyCurrentPassword 校验当前密码。
func (s *server) verifyCurrentPassword(ctx context.Context, userID uuid.UUID, password string) bool {
	if strings.TrimSpace(password) == "" {
		return false
	}
	var hash string
	err := s.deps.Pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&hash)
	if err != nil {
		return false
	}
	return auth.VerifyPassword(hash, password)
}

// verifySecondFactor 校验第二因子（TOTP 验证码或恢复码）。
//
// factor 为空时按 otp 处理；恢复码校验通过即视为用掉（一次性）。
func (s *server) verifySecondFactor(ctx context.Context, userID uuid.UUID, factor, code string) bool {
	switch strings.ToLower(strings.TrimSpace(factor)) {
	case "", factorOTP:
		secret, err := s.loadOTPSecret(ctx, userID)
		if err != nil || secret == "" {
			return false
		}
		valid, err := auth.ValidateTOTP(secret, code, time.Now())
		return err == nil && valid
	case factorRecovery:
		used, err := s.consumeRecoveryCode(ctx, userID, code)
		return err == nil && used
	default:
		return false
	}
}

// consumeRecoveryCode 校验并用掉一个恢复码。
//
// 返回 true 表示这个恢复码有效且已被标记为用掉。
func (s *server) consumeRecoveryCode(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
	if strings.TrimSpace(code) == "" {
		return false, nil
	}
	hash := auth.HashRecoveryCode(code)
	tag, err := s.deps.Pool.Exec(ctx,
		`UPDATE user_recovery_codes SET used_at = NOW()
		 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hash)
	if err != nil {
		return false, fmt.Errorf("消费恢复码失败：%w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// containsFactor 判断因子列表里是否含有指定因子。
func containsFactor(factors []string, want string) bool {
	for _, f := range factors {
		if f == want {
			return true
		}
	}
	return false
}
