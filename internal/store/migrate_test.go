package store

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tianshu/tianshu/internal/testsupport"
)

// TestMigrate_CreatesAuthTables 断言迁移 0001 建出了认证与审计相关的全部表。
func TestMigrate_CreatesAuthTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{
		"users", "sessions", "auth_challenges", "user_passkeys",
		"user_recovery_codes", "mcp_tokens", "audit_logs", "schema_migrations",
	}
	got := tableNames(t, pool)

	for _, name := range want {
		if !got[name] {
			t.Errorf("迁移后缺少表 %s", name)
		}
	}
}

// TestMigrate_AuthTableColumns 断言关键列存在（设计文档 §6.1 的硬性要求）。
func TestMigrate_AuthTableColumns(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	cases := []struct {
		table string
		cols  []string
	}{
		{"users", []string{"role", "is_active", "failed_login_attempts", "locked_until", "must_change_password", "last_login_at"}},
		{"audit_logs", []string{"user_id", "mcp_token_id", "action", "detail", "ip", "created_at"}},
		{"mcp_tokens", []string{"token_prefix", "token_hash", "created_by", "revoked_at"}},
	}
	for _, c := range cases {
		cols := columnNames(t, pool, c.table)
		for _, col := range c.cols {
			if !cols[col] {
				t.Errorf("表 %s 缺少列 %s", c.table, col)
			}
		}
	}
}

// TestMigrate_AppliesAuditLogIndexes 断言 audit_logs 的三个时间索引都已建立。
func TestMigrate_AppliesAuditLogIndexes(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{"idx_audit_logs_user_time", "idx_audit_logs_token_time", "idx_audit_logs_time"}
	rows, err := pool.Query(ctx, `
		SELECT indexname FROM pg_indexes
		WHERE schemaname = current_schema() AND tablename = 'audit_logs'`)
	if err != nil {
		t.Fatalf("查询索引失败：%v", err)
	}
	defer rows.Close()

	got := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("扫描索引名失败：%v", err)
		}
		got[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历索引失败：%v", err)
	}

	for _, name := range want {
		if !got[name] {
			t.Errorf("audit_logs 缺少索引 %s", name)
		}
	}
}

// TestMigrate_Idempotent 断言重复执行迁移不报错，且不会重复写入迁移记录。
func TestMigrate_Idempotent(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	first, err := MigrateWithCount(ctx, pool)
	if err != nil {
		t.Fatalf("首次 Migrate 返回错误：%v", err)
	}
	if first < 1 {
		t.Errorf("首次迁移应至少应用 1 个迁移，实际 %d", first)
	}

	second, err := MigrateWithCount(ctx, pool)
	if err != nil {
		t.Fatalf("重复 Migrate 返回错误：%v", err)
	}
	if second != 0 {
		t.Errorf("重复迁移应应用 0 个迁移，实际 %d", second)
	}

	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&rows); err != nil {
		t.Fatalf("统计 schema_migrations 失败：%v", err)
	}
	if rows != first {
		t.Errorf("schema_migrations 应有 %d 行，实际 %d", first, rows)
	}
}

// TestMigrate_ChecksumMismatchFails 断言已应用版本的 SQL 被改动后迁移会失败。
func TestMigrate_ChecksumMismatchFails(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	if _, err := pool.Exec(ctx, `UPDATE schema_migrations SET checksum = 'tampered' WHERE version = '0001_auth'`); err != nil {
		t.Fatalf("篡改 checksum 失败：%v", err)
	}

	err := Migrate(ctx, pool)
	if err == nil {
		t.Fatal("checksum 不匹配时应返回错误")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "checksum") {
		t.Errorf("错误信息应包含 checksum，实际：%v", err)
	}
}

// tableNames 返回当前 schema（测试专用 schema）下的全部表名。
func tableNames(t *testing.T, pool *pgxpool.Pool) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()`)
	if err != nil {
		t.Fatalf("查询表名失败：%v", err)
	}
	defer rows.Close()

	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("扫描表名失败：%v", err)
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历表名失败：%v", err)
	}
	return names
}

// columnNames 返回指定表的全部列名。
func columnNames(t *testing.T, pool *pgxpool.Pool, table string) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1`, table)
	if err != nil {
		t.Fatalf("查询列名失败：%v", err)
	}
	defer rows.Close()

	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("扫描列名失败：%v", err)
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历列名失败：%v", err)
	}
	return names
}
