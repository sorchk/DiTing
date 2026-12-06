package main

import (
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// setupCLIEnv 把 CLI 子命令依赖的环境变量指向测试 schema，返回测试连接池。
//
// 测试库在远程实例上，所以要加 --allow-remote 才能写。
func setupCLIEnv(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pool, schema := testsupport.NewTestDBWithSchema(t)
	if err := store.Migrate(t.Context(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	dsn := testsupport.DSNForSchema(t, schema)
	t.Setenv("DATABASE_URL", dsn)
	t.Setenv("DITING_TEST_DATABASE_URL", dsn)
	return pool
}

// TestRunAdminResetPassword 覆盖本机破窗：重置密码、置必须改密、撤销会话、写审计。
func TestRunAdminResetPassword(t *testing.T) {
	pool := setupCLIEnv(t)

	hash, err := auth.HashPassword("old-password")
	if err != nil {
		t.Fatalf("密码哈希失败：%v", err)
	}
	// 单用户模式：账号状态存放在 system_settings 的 auth.* 键里，没有 users 表。
	if _, err := pool.Exec(t.Context(),
		`INSERT INTO system_settings (key, value, is_secret, updated_at)
		 VALUES ('auth.password_hash', to_jsonb($1::text), FALSE, NOW()),
		        ('auth.username', to_jsonb('DiTing'::text), FALSE, NOW())
		 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
		hash); err != nil {
		t.Fatalf("写入账号状态失败：%v", err)
	}

	// 建一个会话，重置后应被撤销。
	if _, err := pool.Exec(t.Context(),
		`INSERT INTO sessions (id, token_hash, auth_level, expires_at)
		 VALUES (gen_random_uuid(), 'hash-1', 'password', NOW() + INTERVAL '1 hour')`); err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}

	t.Setenv("DITING_NEW_PASSWORD", "brand-new-password")
	if err := runAdminResetPassword([]string{"--allow-remote"}); err != nil {
		t.Fatalf("重置密码失败：%v", err)
	}

	var storedHash string
	var mustChange bool
	if err := pool.QueryRow(t.Context(),
		`SELECT s.value #>> '{}',
		        COALESCE((SELECT (m.value #>> '{}')::boolean FROM system_settings m WHERE m.key = 'auth.must_change_password'), FALSE)
		   FROM system_settings s WHERE s.key = 'auth.password_hash'`).
		Scan(&storedHash, &mustChange); err != nil {
		t.Fatalf("查询账号状态失败：%v", err)
	}
	if !auth.VerifyPassword(storedHash, "brand-new-password") {
		t.Error("新密码未生效")
	}
	if auth.VerifyPassword(storedHash, "old-password") {
		t.Error("旧密码仍有效")
	}
	if !mustChange {
		t.Error("must_change_password 应为 true")
	}

	var revoked *bool
	if err := pool.QueryRow(t.Context(),
		`SELECT revoked_at IS NOT NULL FROM sessions WHERE token_hash = 'hash-1'`).Scan(&revoked); err != nil {
		t.Fatalf("查询会话失败：%v", err)
	}
	if revoked == nil || !*revoked {
		t.Error("重置密码后会话应被撤销")
	}

	var auditCount int
	if err := pool.QueryRow(t.Context(),
		`SELECT COUNT(*) FROM audit_logs WHERE action = 'user.password_reset_cli'`).Scan(&auditCount); err != nil {
		t.Fatalf("查询审计失败：%v", err)
	}
	if auditCount != 1 {
		t.Errorf("审计记录数 = %d，期望 1", auditCount)
	}
}

// TestRunAdminResetPassword_NotInitialized 系统还没初始化（没有 auth.password_hash）时报错。
func TestRunAdminResetPassword_NotInitialized(t *testing.T) {
	setupCLIEnv(t)

	t.Setenv("DITING_NEW_PASSWORD", "brand-new-password")
	if err := runAdminResetPassword([]string{"--allow-remote"}); err == nil {
		t.Fatal("系统尚未初始化时应返回错误")
	}
}

// TestRunAdminResetPassword_WeakPassword 密码过短时报错。
func TestRunAdminResetPassword_WeakPassword(t *testing.T) {
	pool := setupCLIEnv(t)

	hash, err := auth.HashPassword("old-password")
	if err != nil {
		t.Fatalf("密码哈希失败：%v", err)
	}
	if _, err := pool.Exec(t.Context(),
		`INSERT INTO system_settings (key, value, is_secret, updated_at)
		 VALUES ('auth.password_hash', to_jsonb($1::text), FALSE, NOW())
		 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
		hash); err != nil {
		t.Fatalf("写入账号状态失败：%v", err)
	}

	t.Setenv("DITING_NEW_PASSWORD", "short")
	if err := runAdminResetPassword([]string{"--allow-remote"}); err == nil {
		t.Fatal("密码过短时应返回错误")
	}
}

// TestRunSetupToken_GenerateAndRead 覆盖令牌的生成与读取。
func TestRunSetupToken_GenerateAndRead(t *testing.T) {
	setupCLIEnv(t)

	// 环境变量没有令牌时，不带 --generate 应报错。
	t.Setenv("SETUP_TOKEN", "")
	if err := runSetupToken([]string{"--allow-remote"}); err == nil {
		t.Fatal("库里没有令牌且未指定 --generate 时应返回错误")
	}

	// 生成后应能读回。
	if err := runSetupToken([]string{"--generate", "--allow-remote"}); err != nil {
		t.Fatalf("生成令牌失败：%v", err)
	}
	if err := runSetupToken([]string{"--allow-remote"}); err != nil {
		t.Fatalf("读取令牌失败：%v", err)
	}
}

// TestRunSetupToken_EnvTokenWins 环境变量配置的令牌优先，且不改库。
func TestRunSetupToken_EnvTokenWins(t *testing.T) {
	setupCLIEnv(t)

	t.Setenv("SETUP_TOKEN", "env-token")
	if err := runSetupToken([]string{"--generate"}); err != nil {
		t.Fatalf("读取令牌失败：%v", err)
	}
}

// TestRunSetupToken_RemoteRefused 远程库未显式确认时应拒绝。
func TestRunSetupToken_RemoteRefused(t *testing.T) {
	setupCLIEnv(t)

	t.Setenv("SETUP_TOKEN", "")
	if err := runSetupToken([]string{"--generate"}); err == nil {
		t.Fatal("远程库未加 --allow-remote 时应拒绝")
	}
}

// TestGenerateRandomPassword 随机口令应满足长度与随机性要求。
func TestGenerateRandomPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		pw, err := generateRandomPassword()
		if err != nil {
			t.Fatalf("生成随机口令失败：%v", err)
		}
		if len(pw) < 16 {
			t.Errorf("随机口令长度 = %d，期望至少 16", len(pw))
		}
		if seen[pw] {
			t.Errorf("随机口令重复：%s", pw)
		}
		seen[pw] = true
	}
}

// TestRunAdmin_UnknownTarget 未知的管理目标应报错。
func TestRunAdmin_UnknownTarget(t *testing.T) {
	if err := runAdmin([]string{"unknown"}); err == nil {
		t.Fatal("未知 admin 目标应返回错误")
	}
	if err := runAdmin(nil); err == nil {
		t.Fatal("缺少 admin 目标应返回错误")
	}
}

// TestMain 在测试里确保环境变量不残留。
func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
