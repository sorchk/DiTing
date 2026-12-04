package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 会话相关的错误。
var (
	// ErrEmptyToken 表示传入的会话令牌为空。
	ErrEmptyToken = errors.New("会话令牌为空")
	// ErrSessionNotFound 表示会话不存在、已撤销或已过期。
	ErrSessionNotFound = errors.New("会话不存在或已失效")
)

const (
	// tokenBytes 是会话令牌的字节数（设计文档 §7：32 字节随机 token）。
	tokenBytes = 32
	// maxUserAgentLen 是入库的 User-Agent 最大长度，超出部分截断。
	maxUserAgentLen = 512
)

// Session 是一次已建立的会话。
type Session struct {
	// ID 是会话在数据库里的主键。
	ID uuid.UUID
	// UserID 是会话所属用户。
	UserID uuid.UUID
	// AuthLevel 是认证方式：password | password+otp | passkey | recovery 等。
	AuthLevel string
	// ExpiresAt 是会话过期时间。
	ExpiresAt time.Time
}

// SessionManager 负责会话的创建、解析与撤销。
type SessionManager struct {
	pool *pgxpool.Pool
	ttl  time.Duration
}

// NewSessionManager 建立会话管理器。
//
// ttl 是会话有效期（过期时间 = 创建时刻 + ttl）；ttl 为负数时创建的会话立即过期，
// 仅用于测试。
func NewSessionManager(pool *pgxpool.Pool, ttl time.Duration) *SessionManager {
	return &SessionManager{pool: pool, ttl: ttl}
}

// TTL 返回会话有效期。
func (m *SessionManager) TTL() time.Duration { return m.ttl }

// Create 创建会话并返回明文 cookie token。
//
// 服务端只保存 token 的 SHA-256 十六进制值；明文只在创建时返回一次。
func (m *SessionManager) Create(ctx context.Context, userID uuid.UUID, level, ip, ua string) (string, error) {
	if m.pool == nil {
		return "", errors.New("会话管理器未配置数据库连接池")
	}

	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("生成会话令牌失败：%w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	id := uuid.New()
	expiresAt := time.Now().Add(m.ttl)

	const q = `INSERT INTO sessions (id, user_id, token_hash, auth_level, ip, user_agent, expires_at)
	           VALUES ($1, $2, $3, $4, $5, $6, $7)`
	_, err := m.pool.Exec(ctx, q,
		id,
		userID,
		hashToken(token),
		level,
		nullableIP(ip),
		truncateString(ua, maxUserAgentLen),
		expiresAt,
	)
	if err != nil {
		return "", fmt.Errorf("写入会话失败：%w", err)
	}
	return token, nil
}

// Resolve 解析会话令牌，返回有效会话。
//
// 令牌为空时直接返回错误，不访问数据库；已撤销或已过期的会话同样视为无效。
func (m *SessionManager) Resolve(ctx context.Context, token string) (*Session, error) {
	if strings.TrimSpace(token) == "" {
		return nil, ErrEmptyToken
	}
	if m.pool == nil {
		return nil, errors.New("会话管理器未配置数据库连接池")
	}

	var sess Session
	const q = `SELECT id, user_id, auth_level, expires_at
	           FROM sessions
	           WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`
	err := m.pool.QueryRow(ctx, q, hashToken(token)).
		Scan(&sess.ID, &sess.UserID, &sess.AuthLevel, &sess.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("查询会话失败：%w", err)
	}

	// 顺手更新 last_seen_at：活跃时间不影响会话有效性，失败也不该中断请求。
	if _, err := m.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = NOW() WHERE id = $1`, sess.ID); err != nil {
		return &sess, nil
	}
	return &sess, nil
}

// Revoke 撤销指定会话。
func (m *SessionManager) Revoke(ctx context.Context, id uuid.UUID) error {
	if m.pool == nil {
		return errors.New("会话管理器未配置数据库连接池")
	}
	const q = `UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`
	if _, err := m.pool.Exec(ctx, q, id); err != nil {
		return fmt.Errorf("撤销会话失败：%w", err)
	}
	return nil
}

// RevokeAllForUser 撤销某用户的全部未撤销会话。
func (m *SessionManager) RevokeAllForUser(ctx context.Context, userID uuid.UUID) error {
	if m.pool == nil {
		return errors.New("会话管理器未配置数据库连接池")
	}
	const q = `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`
	if _, err := m.pool.Exec(ctx, q, userID); err != nil {
		return fmt.Errorf("撤销用户会话失败：%w", err)
	}
	return nil
}

// RevokeAllForUserExcept 撤销某用户除指定会话外的全部未撤销会话。
//
// 用于「修改密码后撤销其他会话」：当前会话保留，其余全部失效。
func (m *SessionManager) RevokeAllForUserExcept(ctx context.Context, userID, keepID uuid.UUID) error {
	if m.pool == nil {
		return errors.New("会话管理器未配置数据库连接池")
	}
	const q = `UPDATE sessions SET revoked_at = NOW()
	            WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`
	if _, err := m.pool.Exec(ctx, q, userID, keepID); err != nil {
		return fmt.Errorf("撤销用户会话失败：%w", err)
	}
	return nil
}

// hashToken 计算会话令牌的 SHA-256 十六进制值。
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// nullableIP 把字符串转成可写入 INET 列的值；非法或空值一律写 NULL。
//
// 返回 netip.Addr：pgx 会把它按 inet 类型编码，零值地址编码为 SQL NULL。
func nullableIP(raw string) any {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}
	}
	return addr
}

// truncateString 截断超长字符串。
func truncateString(raw string, max int) string {
	if len(raw) <= max {
		return raw
	}
	return raw[:max]
}
