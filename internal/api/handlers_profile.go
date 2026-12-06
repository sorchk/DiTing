package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// changePasswordRequest 是用户自助修改密码的请求。
type changePasswordRequest struct {
	// CurrentPassword 是当前密码。
	CurrentPassword string `json:"current_password"`
	// NewPassword 是新密码。
	NewPassword string `json:"new_password"`
	// Code 是第二因子验证码（TOTP）或恢复码。
	//
	// 账号启用了二次因子时必填（设计文档 §7：改密码需当前密码 + 二次因子）。
	Code string `json:"code"`
	// Factor 指定第二因子类型（otp / recovery）；为空时按 otp 处理。
	Factor string `json:"factor"`
}

// handleChangePassword 修改当前用户的密码。
//
// 供「必须改密」的用户使用：改密成功后清除 must_change_password 标志，
// 并撤销除当前会话外的全部会话。
//
// 单用户模式：密码哈希与相关状态都写在 system_settings 的 auth.* 键上。
func (s *server) handleChangePassword(c *gin.Context) {
	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	if strings.TrimSpace(req.CurrentPassword) == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "当前密码不能为空")
		return
	}
	if len(req.NewPassword) < minPasswordLength {
		respondError(c, http.StatusBadRequest, codeWeakPassword, "新密码至少 8 位")
		return
	}

	ctx := c.Request.Context()
	state, err := s.loadAccountState(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取账号状态失败")
		return
	}
	if !state.PasswordConfigured || !auth.VerifyPassword(state.PasswordHash, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	// 启用了二次因子就再要一次第二因子：改密码是账号的最后一层保险，
	// 只凭密码就改掉，等于让拿到密码的人能长期驻留。
	if state.OTPEnabled {
		if !s.verifySecondFactor(ctx, req.Factor, req.Code) {
			s.writeAudit(c, audit.Event{
				Username: user.Username,
				Action:   audit.ActionPasswordChange,
				Detail:   map[string]any{"failed": true, "stage": "second_factor"},
				IP:       s.clientIP(c),
			})
			respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "第二因子验证不正确")
			return
		}
	}

	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	entries := []settingEntry{
		{Key: settings.KeyAuthPasswordHash, Raw: mustJSON(hash)},
		{Key: settings.KeyAuthPasswordUpdatedAt, Raw: mustJSON(nowRFC3339())},
		{Key: settings.KeyAuthMustChangePassword, Raw: []byte("false")},
		{Key: settings.KeyAuthFailedLoginAttempts, Raw: []byte("0")},
		{Key: settings.KeyAuthLockedUntil, Raw: mustJSON("")},
	}
	if err := s.writeSettingsAtomic(ctx, entries); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新密码失败")
		return
	}

	// 改密后撤销除当前会话外的全部会话。
	if err := s.revokeOtherSessions(c, ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "撤销其他会话失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: user.Username,
		Action:   audit.ActionPasswordChange,
		Detail:   map[string]any{"username": state.Username},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// revokeOtherSessions 撤销除当前会话外的全部会话。
//
// 单用户模式下会话不再绑定用户，只有「保留当前会话」这一个维度。
func (s *server) revokeOtherSessions(c *gin.Context, ctx context.Context) error {
	if current, ok := c.Get(contextKeyCurrentSession); ok {
		if id, valid := current.(uuid.UUID); valid {
			return s.deps.Sessions.RevokeAllExcept(ctx, id)
		}
	}
	return s.deps.Sessions.RevokeAll(ctx)
}
