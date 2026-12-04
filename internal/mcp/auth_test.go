package mcp

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newTokenPool 建立隔离测试库。
func newTokenPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// insertToken 写入一个令牌。
func insertToken(t *testing.T, pool *pgxpool.Pool, plain string, revoked bool, expired bool) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var userID uuid.UUID
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash) VALUES ($1,'x') RETURNING id`,
		"admin-"+plain).Scan(&userID); err != nil {
		t.Fatalf("写入用户失败：%v", err)
	}
	var expires *time.Time
	if expired {
		past := time.Now().Add(-time.Hour)
		expires = &past
	}
	var revokedAt *time.Time
	if revoked {
		now := time.Now()
		revokedAt = &now
	}
	var id uuid.UUID
	if err := pool.QueryRow(ctx,
		`INSERT INTO mcp_tokens (name, token_prefix, token_hash, created_by, expires_at, revoked_at)
		 VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		"测试令牌", plain[:min(8, len(plain))], HashToken(plain), userID, expires, revokedAt).Scan(&id); err != nil {
		t.Fatalf("写入令牌失败：%v", err)
	}
	return id
}

func TestDBTokenVerifier_ValidToken(t *testing.T) {
	pool := newTokenPool(t)
	ctx := context.Background()
	id := insertToken(t, pool, "valid-token-value", false, false)

	v := NewDBTokenVerifier(pool)
	info, err := v.Verify(ctx, "valid-token-value")
	if err != nil {
		t.Fatalf("校验失败：%v", err)
	}
	if info.ID != id {
		t.Errorf("令牌 ID = %v，期望 %v", info.ID, id)
	}
	if info.Name != "测试令牌" {
		t.Errorf("令牌名称 = %q，期望 测试令牌", info.Name)
	}

	// last_used_at 应被更新。
	var lastUsed *time.Time
	if err := pool.QueryRow(ctx,
		`SELECT last_used_at FROM mcp_tokens WHERE id = $1`, id).Scan(&lastUsed); err != nil {
		t.Fatalf("读取 last_used_at 失败：%v", err)
	}
	if lastUsed == nil {
		t.Error("last_used_at 未更新")
	}
}

func TestDBTokenVerifier_InvalidToken(t *testing.T) {
	pool := newTokenPool(t)
	ctx := context.Background()
	insertToken(t, pool, "revoked-token-value", true, false)
	insertToken(t, pool, "expired-token-value", false, true)

	v := NewDBTokenVerifier(pool)
	for _, token := range []string{
		"",
		"never-existed",
		"revoked-token-value",
		"expired-token-value",
	} {
		_, err := v.Verify(ctx, token)
		if err == nil {
			t.Errorf("令牌 %q 期望校验失败，实际通过", token)
			continue
		}
		if err != ErrInvalidToken {
			t.Errorf("令牌 %q 的错误 = %v，期望统一返回 ErrInvalidToken", token, err)
		}
	}
}

func TestHashToken_Stable(t *testing.T) {
	a := HashToken("token")
	b := HashToken("token")
	if a != b {
		t.Error("同一令牌两次摘要不一致")
	}
	if len(a) != 64 {
		t.Errorf("摘要长度 = %d，期望 64", len(a))
	}
	if HashToken("token2") == a {
		t.Error("不同令牌摘要相同")
	}
}
