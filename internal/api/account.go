package api

// 本文件实现单用户模式的账号状态读写辅助函数。
//
// 单用户模式下没有 users 表：账号状态（显示名、密码哈希、强制改密标记、
// 限流计数、锁定时间、最后登录时间、MFA 状态）全部落在 system_settings 的
// auth.* 键里，因此这里把这些读写收敛成一组小函数，避免各处理器各写一遍。

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/settings"
)

const (
	// userHandleBytes 是 WebAuthn 用户句柄的字节数。
	userHandleBytes = 16
	// loginChallengeTTL 是二次因子挑战的有效期（设计文档 §7：5 分钟）。
	loginChallengeTTL = 5 * time.Minute
)

// isInitialized 判断系统是否已完成初始化（即是否设置过密码）。
//
// 判据是 auth.password_hash 有非空值：键不存在或值为 JSON null 都算未初始化。
func (s *server) isInitialized(ctx context.Context) (bool, error) {
	if s.deps.Settings == nil {
		return false, nil
	}
	hash, _, err := s.deps.Settings.GetString(ctx, settings.KeyAuthPasswordHash)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(hash) != "", nil
}

// saveInitialAccount 写入首次初始化的账号状态。
//
// 一次写入显示名、密码哈希、WebAuthn 用户句柄与初始标记：
//   - auth.must_change_password = true，强制首次登录后改密；
//   - auth.failed_login_attempts = 0、auth.locked_until = nil，从干净状态开始。
func (s *server) saveInitialAccount(ctx context.Context, displayName, userHandle, passwordHash string) error {
	if s.deps.Settings == nil {
		return errors.New("系统设置服务未配置")
	}

	now := time.Now().UTC().Format(time.RFC3339)
	for _, item := range []struct {
		key   string
		value any
	}{
		{settings.KeyAuthUsername, displayName},
		{settings.KeyAuthUserHandle, userHandle},
		{settings.KeyAuthPasswordHash, passwordHash},
		{settings.KeyAuthPasswordUpdatedAt, now},
		{settings.KeyAuthMustChangePassword, true},
		{settings.KeyAuthFailedLoginAttempts, 0},
		{settings.KeyAuthLockedUntil, nil},
	} {
		if err := s.deps.Settings.Set(ctx, item.key, item.value, false); err != nil {
			return fmt.Errorf("写入 %s 失败：%w", item.key, err)
		}
	}
	return nil
}

// randomUserHandle 生成 WebAuthn 用户句柄（16 字节随机值的 base64url 编码）。
//
// 单用户模式下它恒定不变：Passkey 的 discoverable 登录靠它把断言映射回唯一身份。
func randomUserHandle() (string, error) {
	raw := make([]byte, userHandleBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// createLoginChallenge 建立一条待验证的二次因子挑战，返回挑战 ID。
//
// 单用户模式下没有 user_id；challenge 与 state 留给具体因子（OTP/Passkey/恢复码）
// 的实现填写，有效期 5 分钟。
//
// kind 是待完成的因子类型（login_otp / login_passkey / login_recovery）：
// 它决定登录第二步允许用哪种凭据来结束这次挑战。
func (s *server) createLoginChallenge(ctx context.Context, kind, ip string) (string, error) {
	var id string
	const q = `INSERT INTO auth_challenges (kind, ip, expires_at)
	           VALUES ($1, $2, $3)
	           RETURNING id::text`
	if err := s.deps.Pool.QueryRow(ctx, q, kind, nullableIP(ip),
		time.Now().Add(loginChallengeTTL)).Scan(&id); err != nil {
		return "", fmt.Errorf("写入二次认证挑战失败：%w", err)
	}
	return id, nil
}

// usernameOf 从上下文取当前用户名；没有会话时回落默认显示名。
func usernameOf(c *gin.Context) string {
	if user := currentUserOf(c); user != nil && strings.TrimSpace(user.Username) != "" {
		return user.Username
	}
	return defaultUsername
}

// nullableIP 把字符串 IP 转成可写入 inet 列的值；非法或空值写 SQL NULL。
func nullableIP(raw string) any {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	return addr
}
