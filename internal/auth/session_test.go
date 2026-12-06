package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newTestPool 建立隔离的测试 schema 并执行迁移。
func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// newTestSettings 建立设置服务实例。
//
// 加密密钥固定为 32 字节的测试值：本包只用到非敏感键，密钥内容不影响断言。
func newTestSettings(t *testing.T, pool *pgxpool.Pool) *settings.Service {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return settings.New(pool, key)
}

// TestSession_CreateAndResolve_NoUser 断言会话不再绑定用户。
//
// 单用户模式下系统可能还没有初始化（users 表为空），会话照样能建立并解析；
// 解析出来的会话里没有用户信息，库里的 user_id 列也必须是 NULL。
//
// users 表与 sessions.user_id 列会在收尾迁移（0008）里删掉，
// 所以这里按「对象是否存在」分支断言，不让测试卡住后续迁移。
func TestSession_CreateAndResolve_NoUser(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	// 前提：users 表若还在，必须是空的（单用户模式尚未初始化）。
	// to_regclass 在表不存在时返回 NULL，必须用 COALESCE 兜成空串，否则扫描会失败。
	var usersTable string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(to_regclass('users')::text, '')`).Scan(&usersTable); err != nil {
		t.Fatalf("查询 users 表是否存在失败：%v", err)
	}
	if usersTable != "" {
		var users int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
			t.Fatalf("统计用户数失败：%v", err)
		}
		if users != 0 {
			t.Fatalf("测试前提不成立：users 表应有 0 行，实际 %d 行", users)
		}
	}

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, "password", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	if token == "" {
		t.Fatal("Create 应返回非空 token")
	}

	sess, err := m.Resolve(ctx, token)
	if err != nil {
		t.Fatalf("Resolve 返回错误：%v", err)
	}
	if sess.AuthLevel != "password" {
		t.Errorf("auth_level = %q，期望 %q", sess.AuthLevel, "password")
	}
	if sess.ID == uuid.Nil {
		t.Error("会话 ID 不应为空")
	}
	if !sess.ExpiresAt.After(time.Now()) {
		t.Errorf("会话过期时间 = %s，应晚于当前时间", sess.ExpiresAt)
	}

	// 会话行不得绑定用户：user_id 列还在时它必须是 NULL，列已删掉则天然不绑定。
	var hasUserID bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (
		     SELECT 1 FROM information_schema.columns
		      WHERE table_schema = current_schema() AND table_name = 'sessions' AND column_name = 'user_id'
		 )`).Scan(&hasUserID); err != nil {
		t.Fatalf("查询 sessions.user_id 列是否存在失败：%v", err)
	}
	if hasUserID {
		var bound bool
		if err := pool.QueryRow(ctx,
			`SELECT user_id IS NOT NULL FROM sessions WHERE id = $1`, sess.ID).Scan(&bound); err != nil {
			t.Fatalf("查询会话的 user_id 失败：%v", err)
		}
		if bound {
			t.Error("会话不应绑定用户，sessions.user_id 应为 NULL")
		}
	}
}

// TestSessionManager_CreateAndResolve 断言会话创建后可被解析，且信息一致。
func TestSessionManager_CreateAndResolve(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, "password", "192.0.2.10", "test-agent")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	if token == "" {
		t.Fatal("Create 应返回非空 token")
	}

	// 明文 token 必须是 32 字节随机的 base64url（无填充）。
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token 不是合法的 base64url：%v", err)
	}
	if len(raw) != 32 {
		t.Errorf("token 字节数 = %d，期望 32", len(raw))
	}

	sess, err := m.Resolve(ctx, token)
	if err != nil {
		t.Fatalf("Resolve 返回错误：%v", err)
	}
	if sess.AuthLevel != "password" {
		t.Errorf("auth_level = %q，期望 %q", sess.AuthLevel, "password")
	}
	if sess.ID == uuid.Nil {
		t.Error("会话 ID 不应为空")
	}
	if !sess.ExpiresAt.After(time.Now()) {
		t.Errorf("会话过期时间 = %s，应晚于当前时间", sess.ExpiresAt)
	}
}

// TestSessionManager_StoresSHA256Hash 断言库里只存 token 的 SHA-256 十六进制值。
func TestSessionManager_StoresSHA256Hash(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, "password", "192.0.2.11", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}

	var stored string
	if err := pool.QueryRow(ctx, `SELECT token_hash FROM sessions LIMIT 1`).Scan(&stored); err != nil {
		t.Fatalf("查询 token_hash 失败：%v", err)
	}
	if stored == token {
		t.Error("库里不应存放明文 token")
	}
	if len(stored) != 64 {
		t.Errorf("token_hash 长度 = %d，期望 64（SHA-256 hex）", len(stored))
	}
	if _, err := hex.DecodeString(stored); err != nil {
		t.Errorf("token_hash 不是合法 hex：%v", err)
	}
}

// TestSessionManager_ResolveEmptyTokenSkipsDB 断言空 token 直接报错且不访问数据库。
func TestSessionManager_ResolveEmptyTokenSkipsDB(t *testing.T) {
	// 传 nil 连接池：若实现先查库就会 panic，而不是返回错误。
	m := auth.NewSessionManager(nil, time.Hour)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("空 token 不应触发数据库访问，却 panic：%v", r)
		}
	}()
	if _, err := m.Resolve(context.Background(), ""); err == nil {
		t.Error("空 token 应返回错误")
	}
	if _, err := m.Resolve(context.Background(), "   "); err == nil {
		t.Error("空白 token 应返回错误")
	}
}

// TestSessionManager_ResolveExpiredFails 断言过期会话解析失败。
func TestSessionManager_ResolveExpiredFails(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	// TTL 为负：创建出来就是过期的会话。
	m := auth.NewSessionManager(pool, -time.Minute)
	token, err := m.Create(ctx, "password", "192.0.2.12", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	if _, err := m.Resolve(ctx, token); err == nil {
		t.Error("过期会话应解析失败")
	}
}

// TestSessionManager_Revoke 断言撤销后会话不可用。
func TestSessionManager_Revoke(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, "password", "192.0.2.13", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	sess, err := m.Resolve(ctx, token)
	if err != nil {
		t.Fatalf("Resolve 返回错误：%v", err)
	}
	if err := m.Revoke(ctx, sess.ID); err != nil {
		t.Fatalf("Revoke 返回错误：%v", err)
	}
	if _, err := m.Resolve(ctx, token); err == nil {
		t.Error("撤销后会话不应再解析成功")
	}
}

// TestSessionManager_RevokeAll 断言可一次性撤销全部会话。
func TestSessionManager_RevokeAll(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	m := auth.NewSessionManager(pool, time.Hour)
	tokens := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		token, err := m.Create(ctx, "password", "192.0.2.14", "ua")
		if err != nil {
			t.Fatalf("Create 返回错误：%v", err)
		}
		tokens = append(tokens, token)
	}
	if err := m.RevokeAll(ctx); err != nil {
		t.Fatalf("RevokeAll 返回错误：%v", err)
	}
	for i, token := range tokens {
		if _, err := m.Resolve(ctx, token); err == nil {
			t.Errorf("第 %d 个会话撤销后不应再解析成功", i+1)
		}
	}
}

// TestSession_RevokeAllExcept 断言可撤销除指定会话外的全部会话。
func TestSession_RevokeAllExcept(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	m := auth.NewSessionManager(pool, time.Hour)
	keepToken, err := m.Create(ctx, "password", "192.0.2.15", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	otherToken, err := m.Create(ctx, "password", "192.0.2.16", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}
	keep, err := m.Resolve(ctx, keepToken)
	if err != nil {
		t.Fatalf("Resolve 返回错误：%v", err)
	}

	if err := m.RevokeAllExcept(ctx, keep.ID); err != nil {
		t.Fatalf("RevokeAllExcept 返回错误：%v", err)
	}

	if _, err := m.Resolve(ctx, keepToken); err != nil {
		t.Errorf("保留的会话不应被撤销：%v", err)
	}
	if _, err := m.Resolve(ctx, otherToken); err == nil {
		t.Error("其余会话应被撤销")
	}
}

// TestSessionManager_ResolveUnknownToken 断言未知 token 解析失败。
func TestSessionManager_ResolveUnknownToken(t *testing.T) {
	pool := newTestPool(t)
	m := auth.NewSessionManager(pool, time.Hour)
	if _, err := m.Resolve(context.Background(), "not-a-real-token"); err == nil {
		t.Error("未知 token 应解析失败")
	}
}
