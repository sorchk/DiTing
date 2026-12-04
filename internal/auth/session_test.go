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

// insertUser 插入一个测试用户并返回其 ID。
func insertUser(t *testing.T, pool *pgxpool.Pool, username string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := uuid.New()
	_, err := pool.Exec(ctx,
		`INSERT INTO users (id, username, password_hash, role, is_active) VALUES ($1, $2, 'x', 'user', TRUE)`,
		id, username)
	if err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}
	return id
}

// TestSessionManager_CreateAndResolve 断言会话创建后可被解析，且信息一致。
func TestSessionManager_CreateAndResolve(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "alice")

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, userID, "password", "192.0.2.10", "test-agent")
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
	if sess.UserID != userID {
		t.Errorf("会话用户 = %s，期望 %s", sess.UserID, userID)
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
	userID := insertUser(t, pool, "bob")

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, userID, "password", "192.0.2.11", "ua")
	if err != nil {
		t.Fatalf("Create 返回错误：%v", err)
	}

	var stored string
	if err := pool.QueryRow(ctx, `SELECT token_hash FROM sessions WHERE user_id = $1`, userID).Scan(&stored); err != nil {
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
	userID := insertUser(t, pool, "carol")

	// TTL 为负：创建出来就是过期的会话。
	m := auth.NewSessionManager(pool, -time.Minute)
	token, err := m.Create(ctx, userID, "password", "192.0.2.12", "ua")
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
	userID := insertUser(t, pool, "dave")

	m := auth.NewSessionManager(pool, time.Hour)
	token, err := m.Create(ctx, userID, "password", "192.0.2.13", "ua")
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

// TestSessionManager_RevokeAllForUser 断言可一次性撤销某用户的全部会话。
func TestSessionManager_RevokeAllForUser(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "erin")

	m := auth.NewSessionManager(pool, time.Hour)
	tokens := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		token, err := m.Create(ctx, userID, "password", "192.0.2.14", "ua")
		if err != nil {
			t.Fatalf("Create 返回错误：%v", err)
		}
		tokens = append(tokens, token)
	}
	if err := m.RevokeAllForUser(ctx, userID); err != nil {
		t.Fatalf("RevokeAllForUser 返回错误：%v", err)
	}
	for i, token := range tokens {
		if _, err := m.Resolve(ctx, token); err == nil {
			t.Errorf("第 %d 个会话撤销后不应再解析成功", i+1)
		}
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
