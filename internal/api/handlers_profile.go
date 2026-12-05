package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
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

// resetPasswordRequest 是管理员重置他人密码的请求。
//
// 按设计文档 D17 / C9，管理员不能直接指定新密码：
// 服务端生成一次性临时密码，仅此一次返回，强制用户首次登录后自行修改。
type resetPasswordRequest struct {
	// NewPassword 可选；为空时由服务端生成一次性临时密码。
	NewPassword string `json:"new_password"`
}

// 临时密码长度（字节）。
const tempPasswordBytes = 12

// handleChangePassword 修改当前用户的密码。
//
// 供「必须改密」的用户使用：改密成功后清除 must_change_password 标志，
// 并撤销该用户的其他会话（保留当前会话）。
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
	record, err := s.loadUserCtx(ctx, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}
	if !auth.VerifyPassword(record.PasswordHash, req.CurrentPassword) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	// 启用了二次因子就再要一次第二因子：改密码是账号的最后一层保险，
	// 只凭密码就改掉，等于让拿到密码的人能长期驻留。
	if record.OTPEnabled {
		if !s.verifySecondFactor(ctx, user.ID, req.Factor, req.Code) {
			s.writeAudit(c, audit.Event{
				UserID: &user.ID,
				Action: audit.ActionPasswordChange,
				Detail: map[string]any{"failed": true, "stage": "second_factor"},
				IP:     s.clientIP(c),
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

	const q = `UPDATE users
	              SET password_hash = $2,
	                  must_change_password = FALSE,
	                  failed_login_attempts = 0,
	                  locked_until = NULL,
	                  updated_at = NOW()
	            WHERE id = $1`
	if _, err := s.deps.Pool.Exec(ctx, q, user.ID, hash); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新密码失败")
		return
	}

	// 改密后撤销该用户的其他会话，当前会话保留。
	if err := s.revokeOtherSessions(c, ctx, user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "撤销其他会话失败")
		return
	}

	s.writeAudit(c, audit.Event{
		UserID: &user.ID,
		Action: audit.ActionPasswordChange,
		Detail: map[string]any{"username": record.Username},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleResetUserPassword 管理员重置他人密码（设计文档 D17 / C9）。
//
// 生成一次性临时密码并仅此一次返回，同时置 must_change_password = TRUE，
// 撤销该用户全部会话与未消费的 challenge。
func (s *server) handleResetUserPassword(c *gin.Context) {
	rawID := c.Param("id")
	id, err := uuid.Parse(rawID)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "用户 ID 格式不正确")
		return
	}

	var req resetPasswordRequest
	_ = c.ShouldBindJSON(&req)

	ctx := c.Request.Context()
	record, err := s.loadUserCtx(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			respondError(c, http.StatusNotFound, codeUserNotFound, "用户不存在")
			return
		}
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}

	password := strings.TrimSpace(req.NewPassword)
	if password == "" {
		password, err = generateTempPassword()
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "生成临时密码失败")
			return
		}
	} else if len(password) < minPasswordLength {
		respondError(c, http.StatusBadRequest, codeWeakPassword, "密码至少 8 位")
		return
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	const q = `UPDATE users
	              SET password_hash = $2,
	                  must_change_password = TRUE,
	                  failed_login_attempts = 0,
	                  locked_until = NULL,
	                  updated_at = NOW()
	            WHERE id = $1`
	if _, err := s.deps.Pool.Exec(ctx, q, id, hash); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "重置密码失败")
		return
	}

	if err := s.revokeAllForUser(ctx, id); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "撤销用户会话失败")
		return
	}

	actor := currentUserOf(c)
	var actorID *uuid.UUID
	if actor != nil {
		actorID = &actor.ID
	}
	s.writeAudit(c, audit.Event{
		UserID: actorID,
		Action: audit.ActionUserPasswordReset,
		Detail: map[string]any{
			"target_user_id": id.String(),
			"username":       record.Username,
		},
		IP: s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{
		"temporary_password":   password,
		"must_change_password": true,
	})
}

// revokeAllForUser 撤销某用户的全部会话与未消费的 challenge，并吊销其 MCP 令牌。
//
// 吊销 MCP 令牌的依据是设计文档 §7「禁用用户时撤销其全部会话与 MCP 令牌」。
func (s *server) revokeAllForUser(ctx context.Context, userID uuid.UUID) error {
	if err := s.deps.Sessions.RevokeAllForUser(ctx, userID); err != nil {
		return err
	}
	if _, err := s.deps.Pool.Exec(ctx,
		`UPDATE auth_challenges SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL`,
		userID); err != nil {
		return err
	}
	if _, err := s.deps.Pool.Exec(ctx,
		`UPDATE mcp_tokens SET revoked_at = NOW() WHERE created_by = $1 AND revoked_at IS NULL`,
		userID); err != nil {
		return err
	}
	return nil
}

// revokeOtherSessions 撤销某用户除当前会话外的全部会话。
func (s *server) revokeOtherSessions(c *gin.Context, ctx context.Context, userID uuid.UUID) error {
	if current, ok := c.Get(contextKeyCurrentSession); ok {
		if id, valid := current.(uuid.UUID); valid {
			return s.deps.Sessions.RevokeAllForUserExcept(ctx, userID, id)
		}
	}
	return s.deps.Sessions.RevokeAllForUser(ctx, userID)
}

// generateTempPassword 生成一次性临时密码。
func generateTempPassword() (string, error) {
	raw := make([]byte, tempPasswordBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
