// 本文件是多因子认证（M1.5-01 / M1.5-05 / M1.5-06）的接口实现：
// TOTP 启用/确认/禁用、恢复码生成与使用、二次因子登录、以及个人中心的因子状态。
//
// 设计要点（设计文档 §7）：
//   - 二次因子是**可选**加强：密码通过后若用户启用了 TOTP 或已有 Passkey，
//     登录不建立会话，而是签发一个 5 分钟有效、一次性消费的 challenge；
//   - 恢复码是兜底手段：8 组、一次性、只存 SHA-256 哈希，用掉即标记；
//   - 启用 TOTP 时 secret 用 AES-GCM 加密存储（复用设置服务的信封格式），
//     确认启用与生成恢复码在**同一个事务**里完成。
//
// 单用户模式（本文件按此改造）：
//   - 没有 users 表，账号与因子状态全部落在 system_settings 的 auth.* 键：
//     auth.otp_enabled、auth.otp_secret、auth.otp_confirmed_at、
//     auth.passkeys、auth.recovery_codes；
//   - challenge 表不再有 user_id 列（二次因子只属于唯一身份），登录时按
//     kind 区分待完成的因子类型。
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
	"github.com/diting/diting/internal/settings"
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

// profileUpdateRequest 是修改显示名。
//
// 单用户模式没有邮箱：账号只有一个，邮箱无处可存，因此请求体里没有 email。
type profileUpdateRequest struct {
	DisplayName     string `json:"display_name"`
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
	challenge, ok := s.loadLoginChallenge(c, req.ChallengeID,
		challengeKindLoginOTP, challengeKindLoginRecovery)
	if !ok {
		return
	}

	secret, err := s.loadOTPSecret(ctx)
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
			Username: usernameOf(c),
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": true, "stage": "otp"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	if !s.consumeChallenge(ctx, challenge.ID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.completeLogin(c, authLevelPasswordOTP)
}

// handleLoginRecovery 用恢复码完成二次因子登录。
func (s *server) handleLoginRecovery(c *gin.Context) {
	var req secondFactorRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	challenge, ok := s.loadLoginChallenge(c, req.ChallengeID,
		challengeKindLoginOTP, challengeKindLoginRecovery)
	if !ok {
		return
	}

	used, err := s.consumeRecoveryCode(ctx, req.Code)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "校验恢复码失败")
		return
	}
	if !used {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": true, "stage": "recovery"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "恢复码不正确或已被使用")
		return
	}

	if !s.consumeChallenge(ctx, challenge.ID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionRecoveryUsed,
		Detail:   map[string]any{"via": "login"},
		IP:       s.clientIP(c),
	})

	s.completeLogin(c, authLevelRecovery)
}

// handleProfileFactors 返回当前用户的二次因子状态。
func (s *server) handleProfileFactors(c *gin.Context) {
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	view, err := s.loadFactors(c.Request.Context())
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
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpSetupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, req.CurrentPassword) {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionOTPEnable,
			Detail:   map[string]any{"failed": true, "stage": "setup"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成验证码密钥失败")
		return
	}

	// 只更新密钥，不动 otp_enabled：确认之前它还没有生效。
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPSecret, secret, true); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存验证码密钥失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPConfirmedAt, nil, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存验证码密钥失败")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"secret":           secret,
		"provisioning_uri": auth.TOTPProvisioningURI(secret, "DiTing", usernameOf(c)),
	})
}

// handleOTPConfirm 确认启用 TOTP，并一次性返回 8 组恢复码。
//
// 启用标记与恢复码生成要同时生效：先写恢复码，再置启用标记。
func (s *server) handleOTPConfirm(c *gin.Context) {
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpConfirmRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	secret, err := s.loadOTPSecret(ctx)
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
			Username: usernameOf(c),
			Action:   audit.ActionOTPEnable,
			Detail:   map[string]any{"failed": true, "stage": "confirm"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	codes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成恢复码失败")
		return
	}

	// 恢复码只存哈希；明文仅在此处返回一次。
	now := time.Now().UTC().Format(time.RFC3339)
	list := make([]auth.RecoveryCode, 0, len(codes))
	for _, code := range codes {
		list = append(list, auth.RecoveryCode{
			CodeHash:  auth.HashRecoveryCode(code),
			CreatedAt: now,
		})
	}
	if err := auth.SaveRecoveryCodes(ctx, s.deps.Settings, list); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存恢复码失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPEnabled, true, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "启用验证码失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPConfirmedAt, now, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "启用验证码失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionOTPEnable,
		Detail:   map[string]any{"recovery_codes": len(codes)},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// handleOTPDisable 停用 TOTP：需当前密码 + 一次有效验证码。
func (s *server) handleOTPDisable(c *gin.Context) {
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req otpDisableRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, req.CurrentPassword) {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionOTPDisable,
			Detail:   map[string]any{"failed": true, "stage": "password"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	secret, err := s.loadOTPSecret(ctx)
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
			Username: usernameOf(c),
			Action:   audit.ActionOTPDisable,
			Detail:   map[string]any{"failed": true, "stage": "otp"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "验证码不正确")
		return
	}

	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPEnabled, false, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "停用验证码失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPSecret, nil, true); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "停用验证码失败")
		return
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthOTPConfirmedAt, nil, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "停用验证码失败")
		return
	}
	if err := auth.SaveRecoveryCodes(ctx, s.deps.Settings, nil); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "清理恢复码失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionOTPDisable,
		Detail:   map[string]any{},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleRecoveryRegenerate 重新生成恢复码：需当前密码 + 二次因子。
func (s *server) handleRecoveryRegenerate(c *gin.Context) {
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req recoveryRegenerateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	// 启用了 TOTP 就必须再过一次第二因子；没启用时密码本身就是唯一凭据。
	factors, err := s.loadFactors(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取二次因子状态失败")
		return
	}
	if factors.OTPEnabled {
		if !s.verifySecondFactor(ctx, req.Factor, req.Code) {
			s.writeAudit(c, audit.Event{
				Username: usernameOf(c),
				Action:   audit.ActionRecoveryRegenerate,
				Detail:   map[string]any{"failed": true},
				IP:       s.clientIP(c),
			})
			respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "第二因子验证不正确")
			return
		}
	}

	codes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "生成恢复码失败")
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	list := make([]auth.RecoveryCode, 0, len(codes))
	for _, code := range codes {
		list = append(list, auth.RecoveryCode{
			CodeHash:  auth.HashRecoveryCode(code),
			CreatedAt: now,
		})
	}
	if err := auth.SaveRecoveryCodes(ctx, s.deps.Settings, list); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存恢复码失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionRecoveryRegenerate,
		Detail:   map[string]any{"recovery_codes": len(codes)},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// handleProfileUpdate 修改显示名（需当前密码）。
//
// 单用户模式没有邮箱字段：账号只有一个，邮箱无处可存，因此只改显示名。
func (s *server) handleProfileUpdate(c *gin.Context) {
	if currentUserOf(c) == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req profileUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		name = defaultUsername
	}
	if err := s.deps.Settings.Set(ctx, settings.KeyAuthUsername, name, false); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新个人资料失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionProfileUpdate,
		Detail:   map[string]any{"fields": []string{"display_name"}},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "username": name})
}

// loadFactors 读取二次因子状态（全部来自 system_settings 的 auth.* 键）。
func (s *server) loadFactors(ctx context.Context) (factorsView, error) {
	var view factorsView
	if s.deps.Settings == nil {
		return view, errors.New("设置服务未注入，无法读取二次因子状态")
	}

	enabled, _, err := s.deps.Settings.GetBool(ctx, settings.KeyAuthOTPEnabled)
	if err != nil {
		return factorsView{}, fmt.Errorf("读取验证码开关失败：%w", err)
	}
	view.OTPEnabled = enabled

	confirmed, _, err := s.deps.Settings.GetString(ctx, settings.KeyAuthOTPConfirmedAt)
	if err != nil {
		return factorsView{}, fmt.Errorf("读取验证码确认时间失败：%w", err)
	}
	if strings.TrimSpace(confirmed) != "" {
		if parsed, perr := time.Parse(time.RFC3339, confirmed); perr == nil {
			view.OTPConfirmedAt = &parsed
		}
	}

	passkeys, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		return factorsView{}, fmt.Errorf("查询 Passkey 数量失败：%w", err)
	}
	view.PasskeyCount = len(passkeys)

	codes, err := auth.LoadRecoveryCodes(ctx, s.deps.Settings)
	if err != nil {
		return factorsView{}, fmt.Errorf("查询剩余恢复码失败：%w", err)
	}
	for _, item := range codes {
		if item.UsedAt == nil {
			view.RecoveryRemaining++
		}
	}
	return view, nil
}

// availableFactors 返回当前可用的二次因子。
//
// 没有启用任何第二因子时返回空切片——登录会直接建立会话。
func (s *server) availableFactors(ctx context.Context) ([]string, error) {
	factors, err := s.loadFactors(ctx)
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

// challengeRecord 是一条 challenge 记录。
type challengeRecord struct {
	ID        uuid.UUID
	Kind      string
	ExpiresAt time.Time
	Consumed  bool
}

// loadLoginChallenge 读取并校验登录用的 challenge。
//
// kinds 是这个入口允许的 challenge 类型。登录只签发一个「待完成第二因子」的
// challenge，验证码与恢复码两个入口都能用它——凭哪种因子由用户自己选，
// 两个入口各自校验自己的因子（验证码走 TOTP 密钥，恢复码走一次性哈希列表）。
func (s *server) loadLoginChallenge(c *gin.Context, rawID string, kinds ...string) (challengeRecord, bool) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程标识不正确")
		return challengeRecord{}, false
	}

	ctx := c.Request.Context()
	var (
		rec      challengeRecord
		consumed *time.Time
	)
	const q = `SELECT id, kind, expires_at, consumed_at FROM auth_challenges WHERE id = $1`
	err = s.deps.Pool.QueryRow(ctx, q, id).
		Scan(&rec.ID, &rec.Kind, &rec.ExpiresAt, &consumed)
	if errors.Is(err, pgx.ErrNoRows) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return challengeRecord{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取验证流程失败")
		return challengeRecord{}, false
	}
	if consumed != nil {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return challengeRecord{}, false
	}
	if time.Now().After(rec.ExpiresAt) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已过期，请重新登录")
		return challengeRecord{}, false
	}
	if !containsFactor(kinds, rec.Kind) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选方式不匹配")
		return challengeRecord{}, false
	}
	return rec, true
}

// consumeChallenge 一次性消费 challenge。
//
// 用 UPDATE ... WHERE consumed_at IS NULL 的写法，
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
func (s *server) completeLogin(c *gin.Context, authLevel string) {
	s.completeLoginStage(c, authLevel, "second_factor")
}

// completeLoginStage 建立会话并返回登录结果，同时记录登录阶段。
//
// stage 是审计里的阶段标识：second_factor 表示密码之后又走了一次因子，
// passkey 表示本次登录由 Passkey 完成。
func (s *server) completeLoginStage(c *gin.Context, authLevel, stage string) {
	ctx := c.Request.Context()
	ip := s.clientIP(c)

	token, err := s.deps.Sessions.Create(ctx, authLevel, ip, c.Request.UserAgent())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建会话失败")
		return
	}
	s.setSessionCookie(c, token)

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": false, "stage": stage, "auth_level": authLevel},
		IP:       ip,
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "username": usernameOf(c), "auth_level": authLevel})
}

// loadOTPSecret 读取并解密 TOTP 密钥。
//
// 密钥存放在敏感设置项 auth.otp_secret 下，由设置服务负责加密与解密，
// 这里拿到的是明文。
func (s *server) loadOTPSecret(ctx context.Context) (string, error) {
	if s.deps.Settings == nil {
		return "", errors.New("设置服务未注入，无法解密验证码密钥")
	}
	secret, ok, err := s.deps.Settings.GetString(ctx, settings.KeyAuthOTPSecret)
	if err != nil {
		return "", fmt.Errorf("查询验证码密钥失败：%w", err)
	}
	if !ok {
		return "", nil
	}
	return strings.TrimSpace(secret), nil
}

// verifyCurrentPassword 校验当前密码。
func (s *server) verifyCurrentPassword(ctx context.Context, password string) bool {
	if strings.TrimSpace(password) == "" {
		return false
	}
	if s.deps.Settings == nil {
		return false
	}
	hash, _, err := s.deps.Settings.GetString(ctx, settings.KeyAuthPasswordHash)
	if err != nil || hash == "" {
		return false
	}
	return auth.VerifyPassword(hash, password)
}

// verifySecondFactor 校验第二因子（TOTP 验证码或恢复码）。
//
// factor 为空时按 otp 处理；恢复码校验通过即视为用掉（一次性）。
func (s *server) verifySecondFactor(ctx context.Context, factor, code string) bool {
	switch strings.ToLower(strings.TrimSpace(factor)) {
	case "", factorOTP:
		secret, err := s.loadOTPSecret(ctx)
		if err != nil || secret == "" {
			return false
		}
		valid, err := auth.ValidateTOTP(secret, code, time.Now())
		return err == nil && valid
	case factorRecovery:
		used, err := s.consumeRecoveryCode(ctx, code)
		return err == nil && used
	default:
		return false
	}
}

// consumeRecoveryCode 校验并用掉一个恢复码。
//
// 返回 true 表示这个恢复码有效且已被标记为用掉。
func (s *server) consumeRecoveryCode(ctx context.Context, code string) (bool, error) {
	if strings.TrimSpace(code) == "" {
		return false, nil
	}
	list, err := auth.LoadRecoveryCodes(ctx, s.deps.Settings)
	if err != nil {
		return false, fmt.Errorf("读取恢复码失败：%w", err)
	}
	index, ok := auth.VerifyRecoveryCode(list, code)
	if !ok {
		return false, nil
	}
	usedAt := time.Now().UTC().Format(time.RFC3339)
	list[index].UsedAt = &usedAt
	if err := auth.SaveRecoveryCodes(ctx, s.deps.Settings, list); err != nil {
		return false, fmt.Errorf("消费恢复码失败：%w", err)
	}
	return true, nil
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
