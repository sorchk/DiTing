package mcp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/mcp"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newTokenDB 建立已迁移的测试库与一个测试用户，返回库与该用户 id。
func newTokenDB(t *testing.T) (*pgxpool.Pool, uuid.UUID) {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("迁移测试库失败：%v", err)
	}

	var userID uuid.UUID
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash, role) VALUES ('tester', 'x', 'admin') RETURNING id`).
		Scan(&userID); err != nil {
		t.Fatalf("创建测试用户失败：%v", err)
	}
	return pool, userID
}

// TestGenerateToken 验证明文形态与散列可用性。
func TestGenerateToken(t *testing.T) {
	plaintext, hash, err := mcp.GenerateToken()
	if err != nil {
		t.Fatalf("生成令牌失败：%v", err)
	}
	if !strings.HasPrefix(plaintext, mcp.TokenPrefix) {
		t.Errorf("明文应以 %q 开头，实际 %q", mcp.TokenPrefix, plaintext)
	}
	if len(plaintext) <= len(mcp.TokenPrefix) {
		t.Errorf("明文长度异常：%q", plaintext)
	}
	if hash != mcp.HashToken(plaintext) {
		t.Error("返回的散列与 HashToken(明文) 不一致")
	}
	if strings.Contains(plaintext, hash) {
		t.Error("明文不应包含散列")
	}

	// 两次生成必须不同（256 位随机）。
	other, _, err := mcp.GenerateToken()
	if err != nil {
		t.Fatalf("生成令牌失败：%v", err)
	}
	if other == plaintext {
		t.Error("两次生成的明文相同，随机源有问题")
	}
}

// TestCreateTokenStoresHashOnly 验证库里只留摘要与可公开前缀，并可用明文校验。
func TestCreateTokenStoresHashOnly(t *testing.T) {
	pool, userID := newTokenDB(t)
	ctx := context.Background()

	plaintext, id, err := mcp.CreateToken(ctx, pool, "  claude-desktop  ", userID)
	if err != nil {
		t.Fatalf("创建令牌失败：%v", err)
	}
	if id == uuid.Nil {
		t.Fatal("令牌 id 不应为空")
	}

	var name, prefix, storedHash string
	if err := pool.QueryRow(ctx,
		`SELECT name, token_prefix, token_hash FROM mcp_tokens WHERE id = $1`, id).
		Scan(&name, &prefix, &storedHash); err != nil {
		t.Fatalf("读取令牌失败：%v", err)
	}
	if name != "claude-desktop" {
		t.Errorf("名称应去掉首尾空白，实际 %q", name)
	}
	if prefix == "" || !strings.HasPrefix(plaintext, prefix) {
		t.Errorf("前缀应是明文的前缀，实际 prefix=%q 明文=%q", prefix, plaintext)
	}
	if len(prefix) >= len(plaintext) {
		t.Error("前缀不应等于完整明文（否则等于明文入库）")
	}
	if storedHash != mcp.HashToken(plaintext) {
		t.Error("库内摘要与 HashToken(明文) 不一致")
	}
	if strings.Contains(storedHash, plaintext) {
		t.Error("库内不应出现明文")
	}

	// 明文必须能通过校验器（Verifier 接口由 cmd 层的 DB 实现）。
	verifier := mcp.NewDBTokenVerifier(pool)
	if _, err := verifier.Verify(ctx, plaintext); err != nil {
		t.Fatalf("用新建令牌校验应通过：%v", err)
	}
	if _, err := verifier.Verify(ctx, "dtk_不存在的令牌"); err == nil {
		t.Error("不存在的令牌应校验失败")
	}
}

// TestCreateTokenRejectsEmptyName 验证空名称被拒绝且不落库。
func TestCreateTokenRejectsEmptyName(t *testing.T) {
	pool, userID := newTokenDB(t)
	ctx := context.Background()

	for _, name := range []string{"", "   ", "\t\n"} {
		if _, _, err := mcp.CreateToken(ctx, pool, name, userID); err == nil {
			t.Errorf("名称 %q 应被拒绝", name)
		}
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mcp_tokens`).Scan(&count); err != nil {
		t.Fatalf("统计令牌失败：%v", err)
	}
	if count != 0 {
		t.Errorf("非法名称不应落库，实际 %d 行", count)
	}
}

// TestListTokens 验证列表按创建时间倒序且带上前缀与吊销状态。
func TestListTokens(t *testing.T) {
	pool, userID := newTokenDB(t)
	ctx := context.Background()

	empty, err := mcp.ListTokens(ctx, pool)
	if err != nil {
		t.Fatalf("列出令牌失败：%v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("初始应为空，实际 %d 条", len(empty))
	}

	first, firstID, err := mcp.CreateToken(ctx, pool, "first", userID)
	if err != nil {
		t.Fatalf("创建令牌失败：%v", err)
	}
	second, _, err := mcp.CreateToken(ctx, pool, "second", userID)
	if err != nil {
		t.Fatalf("创建令牌失败：%v", err)
	}
	_ = second

	// 吊销第一条，验证状态字段。
	if _, err := pool.Exec(ctx,
		`UPDATE mcp_tokens SET revoked_at = NOW() WHERE id = $1`, firstID); err != nil {
		t.Fatalf("吊销令牌失败：%v", err)
	}

	tokens, err := mcp.ListTokens(ctx, pool)
	if err != nil {
		t.Fatalf("列出令牌失败：%v", err)
	}
	if len(tokens) != 2 {
		t.Fatalf("期望 2 条，实际 %d", len(tokens))
	}
	if tokens[0].Name != "second" || tokens[1].Name != "first" {
		t.Errorf("应按创建时间倒序，实际顺序 %q、%q", tokens[0].Name, tokens[1].Name)
	}
	if tokens[1].RevokedAt == nil {
		t.Error("已吊销的令牌应带 RevokedAt")
	}
	if tokens[0].RevokedAt != nil {
		t.Error("未吊销的令牌不应带 RevokedAt")
	}
	if tokens[1].Prefix == "" || !strings.HasPrefix(first, tokens[1].Prefix) {
		t.Errorf("列表前缀异常：%q", tokens[1].Prefix)
	}
	if tokens[1].CreatedBy != userID {
		t.Errorf("创建人 = %s，期望 %s", tokens[1].CreatedBy, userID)
	}
}
