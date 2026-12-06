package api

// 本文件实现个人中心与账号自助操作。
//
// 单用户模式：没有「他人」，因此管理员重置他人密码的接口整组删除，
// 破窗改由本机命令 `diting admin reset-password` 承担。

import (
	"context"
	"net/http"
	"strings"
	"time"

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

// handleChangePassword 修改系统唯一用户的密码。
//
// 供「必须改密」的用户使用：改密成功后清除 must_change_password 标志，
// 清零失败计数与锁定，并撤销除当前会话外的全部会话。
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

	raw, _, err := s.deps.Settings.Get(ctx, settings.KeyAuthPasswordHash)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取密码失败")
		return
	}
	currentHash, _ := raw.(string)
	if !auth.VerifyPassword(currentHash, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	// 启用了二次因子就再要一次第二因子：改密码是账号的最后一层保险，
	// 只凭密码就改掉，等于让拿到密码的人能长期驻留。
	if user.OTPEnabled {
		if !s.verifySecondFactor(ctx, req.Factor, req.Code) {
			s.writeAudit(c, audit.Event{
				Username: usernameOf(c),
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

	if err := s.savePasswordChange(ctx, hash); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新密码失败")
		return
	}

	// 改密后撤销其他会话，当前会话保留。
	if err := s.revokeOtherSessions(c, ctx); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "撤销其他会话失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: user.Username,
		Action:   audit.ActionPasswordChange,
		Detail:   map[string]any{"username": user.Username},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// savePasswordChange 写入改密结果：新哈希、更新时间，并清零强制改密与限流状态。
func (s *server) savePasswordChange(ctx context.Context, hash string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, item := range []struct {
		key   string
		value any
	}{
		{settings.KeyAuthPasswordHash, hash},
		{settings.KeyAuthPasswordUpdatedAt, now},
		{settings.KeyAuthMustChangePassword, false},
		{settings.KeyAuthFailedLoginAttempts, 0},
		{settings.KeyAuthLockedUntil, nil},
	} {
		if err := s.deps.Settings.Set(ctx, item.key, item.value, false); err != nil {
			return err
		}
	}
	return nil
}

// revokeAllSessions 撤销全部会话、作废未消费的 challenge，并吊销全部 MCP 令牌。
//
// 单用户模式下这些对象都只有一份归属，因此不再按用户过滤。
func (s *server) revokeAllSessions(ctx context.Context) error {
	if err := s.deps.Sessions.RevokeAll(ctx); err != nil {
		return err
	}
	if _, err := s.deps.Pool.Exec(ctx,
		`UPDATE auth_challenges SET consumed_at = NOW() WHERE consumed_at IS NULL`); err != nil {
		return err
	}
	if _, err := s.deps.Pool.Exec(ctx,
		`UPDATE mcp_tokens SET revoked_at = NOW() WHERE revoked_at IS NULL`); err != nil {
		return err
	}
	return nil
}

// revokeOtherSessions 撤销除当前会话外的全部会话。
func (s *server) revokeOtherSessions(c *gin.Context, ctx context.Context) error {
	if current, ok := c.Get(contextKeyCurrentSession); ok {
		if id, valid := current.(uuid.UUID); valid {
			return s.deps.Sessions.RevokeAllExcept(ctx, id)
		}
	}
	return s.deps.Sessions.RevokeAll(ctx)
}
