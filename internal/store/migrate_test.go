package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/testsupport"
)

// TestMigrate_CreatesAuthTables 断言认证与审计相关表在迁移全部应用后处于预期状态：
// 单用户模式下 users / user_passkeys / user_recovery_codes 已被收尾迁移 0008 删除，
// 其余表（会话、挑战、MCP 令牌、审计、迁移记录）仍然存在。
func TestMigrate_CreatesAuthTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{
		"sessions", "auth_challenges",
		"mcp_tokens", "audit_logs", "schema_migrations",
	}
	got := tableNames(t, pool)

	for _, name := range want {
		if !got[name] {
			t.Errorf("迁移后缺少表 %s", name)
		}
	}

	// 单用户模式：用户相关三表必须已被删除。
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if got[name] {
			t.Errorf("迁移后仍存在表 %s（单用户模式应收尾迁移 0008 删除）", name)
		}
	}
}

// TestMigrate_AuthTableColumns 断言关键列存在（设计文档 §6.1 的硬性要求），
// 且用户外键列已随收尾迁移 0008 全部删除。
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
		{"audit_logs", []string{"username", "mcp_token_id", "action", "detail", "ip", "created_at"}},
		{"mcp_tokens", []string{"token_prefix", "token_hash", "revoked_at"}},
	}
	for _, c := range cases {
		cols := columnNames(t, pool, c.table)
		for _, col := range c.cols {
			if !cols[col] {
				t.Errorf("表 %s 缺少列 %s", c.table, col)
			}
		}
	}

	// 用户外键列必须已删除。
	// 注意：sessions.user_id 与 audit_logs.user_id **保留**（只摘掉指向 users 的外键约束），
	// 因为历史迁移 0001 在这两列上建了索引，而 0001 已发布、按校验和校验不可修改；
	// 删列会让「先执行升级脚本、再运行 diting migrate」时迁移器重放 0001 失败。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"auth_challenges", "user_id"},
		{"mcp_tokens", "created_by"},
		{"system_settings", "updated_by"},
	} {
		if columnNames(t, pool, c.table)[c.col] {
			t.Errorf("表 %s 仍存在列 %s（收尾迁移 0008 应删除）", c.table, c.col)
		}
	}

	// 保留的两列必须还在，但指向 users 的外键约束必须已经摘掉。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"audit_logs", "user_id"},
	} {
		if !columnNames(t, pool, c.table)[c.col] {
			t.Errorf("表 %s 缺少保留列 %s", c.table, c.col)
		}
	}
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"audit_logs", "user_id"},
	} {
		if hasForeignKey(t, pool, c.table, c.col) {
			t.Errorf("表 %s.%s 仍存在指向 users 的外键约束（收尾迁移 0008 应摘除）", c.table, c.col)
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

	// idx_audit_logs_user_time 建在保留列 user_id 上，因此该索引依然存在；
	// username 列由 0007 建立对应的 idx_audit_logs_username_time。
	want := []string{"idx_audit_logs_user_time", "idx_audit_logs_username_time", "idx_audit_logs_token_time", "idx_audit_logs_time"}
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

// TestMigrate_CreatesVulnerabilityTables 断言迁移 0002 建出了漏洞侧四张表，
// 并带上 primary_id 唯一约束与 (source, source_id) 唯一约束（设计文档 §6.2）。
func TestMigrate_CreatesVulnerabilityTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{"vulnerabilities", "vulnerability_sources", "affected_products", "product_aliases"}
	got := tableNames(t, pool)
	for _, name := range want {
		if !got[name] {
			t.Errorf("迁移后缺少表 %s", name)
		}
	}

	cols := columnNames(t, pool, "vulnerabilities")
	for _, c := range []string{"primary_id", "status", "is_domestic_only", "cvss_v3_score"} {
		if !cols[c] {
			t.Errorf("vulnerabilities 缺少列 %s", c)
		}
	}

	// primary_id 必须唯一：规范 ID 是漏洞的唯一标识（§6.2）。
	if !hasUniqueConstraint(t, pool, "vulnerabilities", "primary_id") {
		t.Error("vulnerabilities 缺少 primary_id 唯一约束")
	}

	// (source, source_id) 唯一：幂等 upsert 与记录合并的硬约束（§6.4）。
	if !hasUniqueConstraint(t, pool, "vulnerability_sources", "source", "source_id") {
		t.Error("vulnerability_sources 缺少 (source, source_id) 唯一约束")
	}

	// 受影响产品的去重键：同一漏洞 + 同一来源 + 同一厂商 + 同一生态 + 同一产品 +
	// 同一版本区间只留一条。ecosystem 必须进键（迁移 0005）：OSV 的一条 advisory
	// 可能同时影响多个生态下的同名产品，不含 ecosystem 时会互相覆盖。
	if !hasUniqueConstraint(t, pool, "affected_products",
		"vulnerability_id", "source", "vendor", "ecosystem", "product", "version_range_raw") {
		t.Error("affected_products 缺少 (vulnerability_id, source, vendor, ecosystem, product, version_range_raw) 唯一约束")
	}

	// 别名去重键：同一归一化别名在同一厂商产品下只留一条。
	if !hasUniqueConstraint(t, pool, "product_aliases", "alias_norm", "vendor", "product") {
		t.Error("product_aliases 缺少 (alias_norm, vendor, product) 唯一约束")
	}

	// 模糊检索与产品名检索依赖的两个 GIN 索引（§6.2）。
	for _, name := range []string{"idx_vuln_text_trgm", "idx_affected_product_trgm"} {
		if !hasIndex(t, pool, name) {
			t.Errorf("缺少索引 %s", name)
		}
	}

	// 来源过滤索引（迁移 0010）：「来源 × 漏洞」等值对必须能一次索引探针命中，
	// 否则按数据来源检索会退化成全表扫描。
	if !hasIndex(t, pool, "idx_vuln_sources_source_vuln") {
		t.Error("缺少索引 idx_vuln_sources_source_vuln")
	}
}

// TestMigrate_RecordsVulnSourcesNormalizedMigration 断言迁移记录表里
// 明确包含 0004_vuln_sources_normalized 这一行（M-4）。
//
// 此前对 schema_migrations 的断言只统计总行数：迁移文件与其 docs 脚本
// 同时被删掉时，行数断言会空转通过。这里锁定具体版本号，
// 防止"迁移文件与 docs 脚本成对消失"这类回归被漏掉。
func TestMigrate_RecordsVulnSourcesNormalizedMigration(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	const version = "0004_vuln_sources_normalized"
	var rows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM schema_migrations WHERE version=$1`, version).Scan(&rows); err != nil {
		t.Fatalf("查询 schema_migrations 失败：%v", err)
	}
	if rows != 1 {
		t.Fatalf("schema_migrations 中 %s 应恰好有 1 行，实际 %d 行", version, rows)
	}

	var complete int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM schema_migrations
		WHERE version=$1 AND checksum <> '' AND applied_at IS NOT NULL`, version).Scan(&complete); err != nil {
		t.Fatalf("查询 schema_migrations 失败：%v", err)
	}
	if complete != 1 {
		t.Errorf("%s 的 checksum/applied_at 不完整", version)
	}
}

// TestMigrate_CreatesEtlAndSettingsTables 断言迁移 0003 建出了 ETL 状态、
// 向量队列与系统设置表（设计文档 §6.3 / §6.8）。
func TestMigrate_CreatesEtlAndSettingsTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{"sync_state", "sync_runs", "embedding_jobs", "system_settings"}
	got := tableNames(t, pool)
	for _, name := range want {
		if !got[name] {
			t.Errorf("迁移后缺少表 %s", name)
		}
	}

	// 同一漏洞只保留一个待办任务（§6.3）。
	if !hasUniqueConstraint(t, pool, "embedding_jobs", "vulnerability_id") {
		t.Error("embedding_jobs 缺少 vulnerability_id 唯一约束")
	}
}

// TestMigrate_DropsExportTemplatesTable 断言合规导出功能下线后，
// 导出模板表 export_templates 已被迁移 0011 删除。
//
// 背景：v0.8.0 移除「合规导出」整个功能（导出接口 + 导出界面 +
// 字段映射模板管理），export_templates 随之失去读写方，必须删表，
// 否则库里会留下无人读写的遗留结构。
func TestMigrate_DropsExportTemplatesTable(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	if tableNames(t, pool)["export_templates"] {
		t.Error("迁移后仍存在 export_templates 表（迁移 0011 应删除）")
	}
}

// TestMigrate_CheckConstraints 断言枚举型字段的 CHECK 约束都已建立，
// 且**允许值集合完全一致**（不是只看约束里是否出现列名）。
//
// 允许值取自设计文档与迁移 DDL：
//   - users.role（迁移 0001）：admin / user
//   - vulnerabilities.severity（§6.2）：critical / high / medium / low / unknown
//   - vulnerabilities.status（§6.2）：active / withdrawn / rejected
//   - affected_products.range_kind（§6.2）：semver / cpe / unknown
//   - embedding_jobs.status（§6.3）：pending / processing / done / failed
func TestMigrate_CheckConstraints(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	schema := currentSchema(t, pool)
	cases := []struct {
		table  string
		column string
		want   []string
	}{
		{"vulnerabilities", "severity", []string{"critical", "high", "medium", "low", "unknown"}},
		{"vulnerabilities", "status", []string{"active", "withdrawn", "rejected"}},
		{"affected_products", "range_kind", []string{"semver", "cpe", "unknown"}},
		{"embedding_jobs", "status", []string{"pending", "processing", "done", "failed"}},
	}
	for _, c := range cases {
		if !hasCheckValues(t, pool, schema, c.table, c.column, c.want) {
			t.Errorf("表 %s 的列 %s 缺少允许值集合为 %v 的 CHECK 约束（实际：%v）",
				c.table, c.column, c.want, checkValueSets(t, pool, schema, c.table, c.column))
		}
	}
}

// TestMigrate_VectorColumns 断言 M2 迁移（0007）建出了向量三列与维度记录（§6.6）。
//
// 这三列在 M1 里刻意不建（维度由 EMBEDDING_DIM 决定，M1 定不下来），
// 由 0007_embedding_vectors 补齐；维度 1024 与部署所用 bge-m3 一致。
func TestMigrate_VectorColumns(t *testing.T) {
	testsupport.RequireVector(t)

	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	cols := columnNames(t, pool, "vulnerabilities")
	for _, c := range []string{"embedding", "embedding_model", "embedded_at"} {
		if !cols[c] {
			t.Errorf("vulnerabilities 缺少 M2 向量列 %s", c)
		}
	}

	var typ string
	if err := pool.QueryRow(ctx, `
		SELECT format_type(a.atttypid, a.atttypmod)
		  FROM pg_attribute a
		  JOIN pg_class c ON c.oid = a.attrelid
		 WHERE c.relname = 'vulnerabilities' AND a.attname = 'embedding'`).Scan(&typ); err != nil {
		t.Fatalf("查询 embedding 列类型失败：%v", err)
	}
	if typ != "vector(1024)" {
		t.Errorf("embedding 列类型应为 vector(1024)，实际 %s", typ)
	}

	// HNSW 索引必须存在，否则语义检索退化成全表扫描（§6.6）。
	var indexDef string
	if err := pool.QueryRow(ctx,
		`SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_vuln_embedding'`).Scan(&indexDef); err != nil {
		t.Fatalf("查询 idx_vuln_embedding 失败：%v", err)
	}
	if !strings.Contains(indexDef, "hnsw") || !strings.Contains(indexDef, "vector_cosine_ops") {
		t.Errorf("idx_vuln_embedding 不是 HNSW 余弦索引：%s", indexDef)
	}

	// 维度记录：启动校验（§6.6）与换维度操作（M2-09）都依赖它。
	var dim string
	if err := pool.QueryRow(ctx, `SELECT value FROM embedding_meta WHERE key = 'dim'`).Scan(&dim); err != nil {
		t.Fatalf("读取 embedding_meta.dim 失败：%v", err)
	}
	if dim != "1024" {
		t.Errorf("embedding_meta.dim 应为 1024，实际 %s", dim)
	}
}

// TestMigrate_SingleUserSettingsColumns 断言迁移 0006 的扩容结果：
// system_settings 新增 7 个元数据列、audit_logs 新增 username 列，
// 两个新索引都已建立，且 users 表仍然存在（0006 只做加法，删表留给 0007）。
// TestMigrate_SingleUserRelaxesUserForeignKeyNotNull 断言 0006 把
// sessions.user_id 与 mcp_tokens.created_by 的 NOT NULL 约束放宽为可空。
//
// 背景：这两列在 0001 里是 `NOT NULL REFERENCES users(id)`。单用户模式下
// 应用不再往这两列写值（用户维度被去掉），但列本身要到收尾迁移 0008 才删。
// 若 0006 不先放宽约束，改造后的应用插入 session / mcp_token 会直接撞
// NOT NULL 违例——这是一个「库结构没删干净就崩」的空档期故障。
//
// 本用例只应用到 0007（收尾迁移 0008 之前），因为它断言的正是「列还在、
// 但约束已放宽」这个中间态；全部迁移应用后这两列已被删除。
func TestMigrate_SingleUserRelaxesUserForeignKeyNotNull(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}
	applyMigrationsUpTo(t, conn, "0008_drop_users")

	for _, c := range []struct {
		table  string
		column string
	}{
		{"sessions", "user_id"},
		{"mcp_tokens", "created_by"},
	} {
		var nullable string
		err := pool.QueryRow(ctx, `
			SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = $1 AND column_name = $2`,
			c.table, c.column).Scan(&nullable)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("%s 表缺少列 %s", c.table, c.column)
			}
			t.Fatalf("查询 %s.%s 定义失败：%v", c.table, c.column, err)
		}
		if nullable != "YES" {
			t.Errorf("%s.%s 应为可空（单用户模式不再写该列），实际 is_nullable = %s",
				c.table, c.column, nullable)
		}
	}

	// 约束放宽不等于删列：外键与列都要留到 0008 再处理。
	if !tableNames(t, pool)["users"] {
		t.Error("users 表不应被 0007 删除（删表属于收尾迁移 0008）")
	}
	if !columnNames(t, pool, "sessions")["user_id"] {
		t.Error("sessions.user_id 不应被 0007 删除（删列属于收尾迁移 0008）")
	}

	// 关键行为：单用户模式下不写这两列也能插入。
	if _, err := pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, auth_level, ip, user_agent, created_at,
		                      last_seen_at, expires_at)
		VALUES ('hash-no-user', 'password', '127.0.0.1', 'ua', now(), now(), now() + interval '1 hour')`); err != nil {
		t.Errorf("不写 sessions.user_id 插入应成功，实际失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO mcp_tokens (name, token_prefix, token_hash, expires_at, created_at)
		VALUES ('t', 'pre', 'h', now() + interval '1 hour', now())`); err != nil {
		t.Errorf("不写 mcp_tokens.created_by 插入应成功，实际失败：%v", err)
	}
}

// TestMigrate_SingleUserSettingsColumns 断言迁移 0007 的扩容结果：
// system_settings 新增 7 个元数据列、audit_logs 新增 username 列，
// 两个新索引都已建立，且 users 表仍然存在（0007 只做加法，删表留给 0008）。
//
// 本用例只应用到 0007（收尾迁移 0008 之前），因为它断言的正是「users 表还在」
// 这个中间态；全部迁移应用后 users 表已被删除。
func TestMigrate_SingleUserSettingsColumns(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}
	applyMigrationsUpTo(t, conn, "0008_drop_users")

	// system_settings 扩出的 7 个元数据列。
	cols := columnNames(t, pool, "system_settings")
	for _, c := range []string{
		"name", "value_type", "default_value", "description",
		"group_name", "is_readonly", "sort_order",
	} {
		if !cols[c] {
			t.Errorf("system_settings 缺少列 %s", c)
		}
	}

	// audit_logs 新增 username 列，且必须 NOT NULL（不留空）。
	var nullable string
	if err := pool.QueryRow(ctx, `
		SELECT is_nullable FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'audit_logs' AND column_name = 'username'`).Scan(&nullable); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("audit_logs 缺少列 username")
		}
		t.Fatalf("查询 audit_logs.username 定义失败：%v", err)
	}
	if nullable != "NO" {
		t.Errorf("audit_logs.username 应为 NOT NULL，实际 is_nullable = %s", nullable)
	}

	// 0007 只做加法：users 表必须仍然存在（删表在 0008）。
	if !tableNames(t, pool)["users"] {
		t.Error("users 表不应被 0007 删除（删表属于收尾迁移 0008）")
	}

	// 两个新索引。
	for _, name := range []string{"idx_system_settings_group", "idx_audit_logs_username_time"} {
		if !hasIndex(t, pool, name) {
			t.Errorf("缺少索引 %s", name)
		}
	}

	// auth.* 键是「从用户搬迁」来的，库里没有用户时不会产生。
	// 这里造一个用户并重放 0007，得到 auth.* 键后再断言 sort_order。
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active)
		VALUES ('sortorder-user', '排序用户', 'hash', 'admin', TRUE)`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("加载迁移文件失败：%v", err)
	}
	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	// 先摘掉迁移记录，才能重放同一个迁移（迁移器本身不会重跑已记录的迁移）。
	if _, err := conn.Exec(ctx,
		`DELETE FROM schema_migrations WHERE version = '0007_single_user_settings'`); err != nil {
		t.Fatalf("清理迁移记录失败：%v", err)
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("重放迁移 0007 失败：%v", err)
	}

	// auth.* 键的 sort_order 必须与 Task 2 的 catalog 表一致：
	// auth.otp_secret = 100、auth.otp_confirmed_at = 110（不能写反）。
	for key, want := range map[string]int{
		"auth.username":         10,
		"auth.otp_secret":       100,
		"auth.otp_confirmed_at": 110,
		"auth.passkeys":         120,
		"auth.recovery_codes":   130,
	} {
		var got int
		if err := pool.QueryRow(ctx,
			`SELECT sort_order FROM system_settings WHERE key = $1`, key).Scan(&got); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("system_settings 缺少键 %s", key)
				continue
			}
			t.Fatalf("查询 %s 的 sort_order 失败：%v", key, err)
		}
		if got != want {
			t.Errorf("%s 的 sort_order = %d，期望 %d", key, got, want)
		}
	}
}

// TestMigrate_SingleUserMovesUserData 断言迁移 0006 把 users 里的认证数据
// 搬进了 system_settings 的 auth.* 键。
//
// 步骤：先只应用 0001–0005，插入一个用户，再应用 0006，然后逐项核对搬迁结果。
// 重点口径：
//   - 密码哈希逐字符相等（不能被重新编码）；
//   - user_handle base64 解码后恰好 16 字节；
//   - 未设置的时间项是 JSON null（不是空字符串）；
//   - passkeys / recovery_codes 是 JSON 数组（空集合也应是 [] 而不是 null）。
func TestMigrate_SingleUserMovesUserData(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("加载迁移文件失败：%v", err)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	// 先应用 0001–0005（不含 0006），再准备数据。
	target := -1
	for i, m := range migrations {
		if m.version == "0007_single_user_settings" {
			target = i
			break
		}
		if err := applyMigration(ctx, conn, m, checksum(m.body)); err != nil {
			t.Fatalf("应用迁移 %s 失败：%v", m.version, err)
		}
	}
	if target < 0 {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}

	const passwordHash = `$argon2id$v=19$m=65536,t=3,p=4$xxx$yyy`
	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active,
		                   must_change_password, failed_login_attempts, otp_enabled)
		VALUES ('admin', '运维管理员', $1, 'admin', TRUE, TRUE, 3, FALSE)`,
		passwordHash); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}

	// 应用 0006。
	m := migrations[target]
	if err := applyMigration(ctx, conn, m, checksum(m.body)); err != nil {
		t.Fatalf("应用迁移 0006 失败：%v", err)
	}

	// 字符串类：显示名与密码哈希逐字符相等。
	var username, hash string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.username'`).Scan(&username); err != nil {
		t.Fatalf("读取 auth.username 失败：%v", err)
	}
	if username != "运维管理员" {
		t.Errorf("auth.username = %q，期望 %q", username, "运维管理员")
	}
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.password_hash'`).Scan(&hash); err != nil {
		t.Fatalf("读取 auth.password_hash 失败：%v", err)
	}
	if hash != passwordHash {
		t.Errorf("auth.password_hash = %q，期望逐字符等于 %q", hash, passwordHash)
	}

	// 布尔与数值类。
	var mustChange, otpEnabled bool
	if err := pool.QueryRow(ctx,
		`SELECT (value #>> '{}')::boolean FROM system_settings WHERE key = 'auth.must_change_password'`).Scan(&mustChange); err != nil {
		t.Fatalf("读取 auth.must_change_password 失败：%v", err)
	}
	if !mustChange {
		t.Error("auth.must_change_password 应为 true")
	}
	if err := pool.QueryRow(ctx,
		`SELECT (value #>> '{}')::boolean FROM system_settings WHERE key = 'auth.otp_enabled'`).Scan(&otpEnabled); err != nil {
		t.Fatalf("读取 auth.otp_enabled 失败：%v", err)
	}
	if otpEnabled {
		t.Error("auth.otp_enabled 应为 false")
	}
	var failedAttempts int
	if err := pool.QueryRow(ctx,
		`SELECT (value #>> '{}')::int FROM system_settings WHERE key = 'auth.failed_login_attempts'`).Scan(&failedAttempts); err != nil {
		t.Fatalf("读取 auth.failed_login_attempts 失败：%v", err)
	}
	if failedAttempts != 3 {
		t.Errorf("auth.failed_login_attempts = %d，期望 3", failedAttempts)
	}

	// user_handle：base64 解码后恰好 16 字节。
	var handle string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.user_handle'`).Scan(&handle); err != nil {
		t.Fatalf("读取 auth.user_handle 失败：%v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(handle)
	if err != nil {
		t.Fatalf("auth.user_handle 不是合法 base64：%v", err)
	}
	if len(decoded) != 16 {
		t.Errorf("auth.user_handle 解码后 %d 字节，期望恰好 16 字节", len(decoded))
	}

	// 未设置的时间项必须是 JSON null，而不是空字符串。
	for _, key := range []string{"auth.locked_until", "auth.last_login_at", "auth.otp_confirmed_at"} {
		typ := settingJSONType(t, pool, key)
		if typ != "null" {
			t.Errorf("%s 的 jsonb_typeof = %q，期望 \"null\"", key, typ)
		}
	}

	// 凭据数组：空集合也应是 JSON 数组。
	for _, key := range []string{"auth.passkeys", "auth.recovery_codes"} {
		typ := settingJSONType(t, pool, key)
		if typ != "array" {
			t.Errorf("%s 的 jsonb_typeof = %q，期望 \"array\"", key, typ)
		}
	}
}

// settingJSONType 返回某个设置项 value 的 JSON 类型名（string/number/boolean/null/array/object）。
func settingJSONType(t *testing.T, pool *pgxpool.Pool, key string) string {
	t.Helper()
	var typ string
	err := pool.QueryRow(context.Background(),
		`SELECT jsonb_typeof(value) FROM system_settings WHERE key = $1`, key).Scan(&typ)
	if errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("system_settings 缺少键 %s", key)
	}
	if err != nil {
		t.Fatalf("查询 %s 的 JSON 类型失败：%v", key, err)
	}
	return typ
}

// settingJSON 读取某个设置项的原始 JSON 值。
func settingJSON(t *testing.T, pool *pgxpool.Pool, key string) []byte {
	t.Helper()
	var raw []byte
	err := pool.QueryRow(context.Background(),
		`SELECT value FROM system_settings WHERE key = $1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("system_settings 缺少键 %s", key)
	}
	if err != nil {
		t.Fatalf("查询 %s 失败：%v", key, err)
	}
	return raw
}

// applyMigrationsUpTo 应用编号小于 upto 的全部迁移（版本号形如 "0007_single_user_settings"）。
// 返回已应用的迁移与被跳过的目标迁移下标，便于调用方随后单独应用目标迁移。
func applyMigrationsUpTo(t *testing.T, conn *pgxpool.Conn, targetVersion string) []migration {
	t.Helper()
	ctx := context.Background()
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("加载迁移文件失败：%v", err)
	}
	for _, m := range migrations {
		if m.version == targetVersion {
			break
		}
		if err := applyMigration(ctx, conn, m, checksum(m.body)); err != nil {
			t.Fatalf("应用迁移 %s 失败：%v", m.version, err)
		}
	}
	return migrations
}

// TestMigrate_SingleUserPrefersAdmin 断言「第一个 admin 优先」的选取规则，
// 且 passkey / 恢复码**只搬选中用户自己的**——别的用户的凭据不能挂到系统账号下。
func TestMigrate_SingleUserPrefersAdmin(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	migrations := applyMigrationsUpTo(t, conn, "0007_single_user_settings")

	// bob 是普通用户且**先创建**；admin 是管理员但**后创建**。
	// 选取规则是「admin 优先」，所以必须选 admin 而不是最早创建的 bob。
	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active, created_at, updated_at)
		VALUES ('bob', '普通用户', 'hash-bob', 'user', TRUE, '2026-01-01 00:00:00+00', '2026-01-01 00:00:00+00'),
		       ('admin', '管理员', 'hash-admin', 'admin', TRUE, '2026-06-01 00:00:00+00', '2026-06-01 00:00:00+00')`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}
	// 两人各有一条 passkey 与一条恢复码；bob 的凭据用可辨识的字节。
	if _, err := conn.Exec(ctx, `
		INSERT INTO user_passkeys (user_id, credential_id, user_handle, public_key, algorithm, transports, name)
		SELECT u.id,
		       convert_to(u.username, 'UTF8'),
		       decode(replace(u.id::text, '-', ''), 'hex'),
		       decode(md5(u.username || '-pk'), 'hex'),
		       -7, ARRAY['usb'], u.username
		FROM users u`); err != nil {
		t.Fatalf("插入测试 passkey 失败：%v", err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO user_recovery_codes (user_id, code_hash)
		SELECT u.id, 'hash-' || u.username FROM users u`); err != nil {
		t.Fatalf("插入测试恢复码失败：%v", err)
	}

	// 应用 0006。
	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("应用迁移 0006 失败：%v", err)
	}

	// 选中的必须是 admin（display_name '管理员'），而不是更早创建的 bob。
	var username string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.username'`).Scan(&username); err != nil {
		t.Fatalf("读取 auth.username 失败：%v", err)
	}
	if username != "管理员" {
		t.Errorf("auth.username = %q，期望 %q（admin 优先于更早创建的普通用户）", username, "管理员")
	}
	var hash string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.password_hash'`).Scan(&hash); err != nil {
		t.Fatalf("读取 auth.password_hash 失败：%v", err)
	}
	if hash != "hash-admin" {
		t.Errorf("auth.password_hash = %q，期望 %q（必须是 admin 的哈希）", hash, "hash-admin")
	}

	// 凭据归属：auth.passkeys 里只能有 admin 那条，bob 的 credential_id 不能出现。
	passkeys := settingJSON(t, pool, "auth.passkeys")
	var pkArr []struct {
		ID           string `json:"id"`
		CredentialID string `json:"credential_id"`
		Name         string `json:"name"`
		UserHandle   string `json:"user_handle"`
	}
	if err := json.Unmarshal(passkeys, &pkArr); err != nil {
		t.Fatalf("解析 auth.passkeys 失败：%v（内容 %s）", err, passkeys)
	}
	if len(pkArr) != 1 {
		t.Fatalf("auth.passkeys 有 %d 条，期望恰好 1 条（只搬选中用户的凭据）：%s", len(pkArr), passkeys)
	}
	if pkArr[0].Name != "admin" {
		t.Errorf("auth.passkeys[0].name = %q，期望 \"admin\"", pkArr[0].Name)
	}
	// bob 的 credential_id 是 base64("bob")，admin 的是 base64("admin")。
	if strings.Contains(string(passkeys), base64.StdEncoding.EncodeToString([]byte("bob"))) {
		t.Errorf("auth.passkeys 不应包含 bob 的凭据：%s", passkeys)
	}
	if !strings.Contains(string(passkeys), base64.StdEncoding.EncodeToString([]byte("admin"))) {
		t.Errorf("auth.passkeys 应包含 admin 的凭据：%s", passkeys)
	}

	// 恢复码归属：同理，只能有 admin 那条。
	codes := settingJSON(t, pool, "auth.recovery_codes")
	var rcArr []struct {
		CodeHash string `json:"code_hash"`
	}
	if err := json.Unmarshal(codes, &rcArr); err != nil {
		t.Fatalf("解析 auth.recovery_codes 失败：%v（内容 %s）", err, codes)
	}
	if len(rcArr) != 1 {
		t.Fatalf("auth.recovery_codes 有 %d 条，期望恰好 1 条（只搬选中用户的恢复码）：%s", len(rcArr), codes)
	}
	if rcArr[0].CodeHash != "hash-admin" {
		t.Errorf("auth.recovery_codes[0].code_hash = %q，期望 %q", rcArr[0].CodeHash, "hash-admin")
	}
	if strings.Contains(string(codes), "hash-bob") {
		t.Errorf("auth.recovery_codes 不应包含 bob 的恢复码：%s", codes)
	}
}

// TestMigrate_SingleUserFallsBackToEarliestUser 断言退化分支：
// 一个 admin 都没有时，取**最早创建**的用户。
func TestMigrate_SingleUserFallsBackToEarliestUser(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	migrations := applyMigrationsUpTo(t, conn, "0007_single_user_settings")

	// 只有两个普通用户，zoe 更早创建。
	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active, created_at, updated_at)
		VALUES ('zoe', '早期用户', 'hash-zoe', 'user', TRUE, '2026-01-01 00:00:00+00', '2026-01-01 00:00:00+00'),
		       ('yan', '晚期用户', 'hash-yan', 'user', TRUE, '2026-06-01 00:00:00+00', '2026-06-01 00:00:00+00')`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}

	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("应用迁移 0006 失败：%v", err)
	}

	var username, hash string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.username'`).Scan(&username); err != nil {
		t.Fatalf("读取 auth.username 失败：%v", err)
	}
	if username != "早期用户" {
		t.Errorf("auth.username = %q，期望 %q（无 admin 时取最早创建的用户）", username, "早期用户")
	}
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.password_hash'`).Scan(&hash); err != nil {
		t.Fatalf("读取 auth.password_hash 失败：%v", err)
	}
	if hash != "hash-zoe" {
		t.Errorf("auth.password_hash = %q，期望 %q（必须是更早创建的 zoe）", hash, "hash-zoe")
	}
}

// TestMigrate_SingleUserTimeValuesAreRFC3339 断言搬迁出的时间值是
// RFC3339 UTC 文本，下游可以直接 time.Parse(time.RFC3339, s) 解析。
// 若写成 `timestamp::text`（空格分隔、带时区偏移），解析会失败，
// 表现为「已锁定账号」在迁移后变成未锁定。
func TestMigrate_SingleUserTimeValuesAreRFC3339(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	migrations := applyMigrationsUpTo(t, conn, "0007_single_user_settings")

	// 三个可空时间列都填上非空值，验证「有值」路径也能被解析。
	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active,
		                   locked_until, last_login_at, otp_confirmed_at, updated_at)
		VALUES ('admin', '管理员', 'hash-admin', 'admin', TRUE,
		        '2026-03-01 10:00:00+08', '2026-03-02 11:00:00+08', '2026-03-03 12:00:00+08',
		        '2026-03-04 13:00:00+08')`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}

	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("应用迁移 0006 失败：%v", err)
	}

	for _, key := range []string{
		"auth.password_updated_at", "auth.locked_until",
		"auth.last_login_at", "auth.otp_confirmed_at",
	} {
		var s string
		if err := pool.QueryRow(ctx,
			`SELECT value #>> '{}' FROM system_settings WHERE key = $1`, key).Scan(&s); err != nil {
			t.Fatalf("读取 %s 失败：%v", key, err)
		}
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			t.Errorf("%s = %q，不能按 RFC3339 解析：%v", key, s, err)
		}
	}
}

// TestMigrate_SingleUserRerunDoesNotOverwriteNewValues 断言重跑迁移不会
// 覆盖升级后写入的新值：迁移 → 用户改了密码 → 重跑迁移 → 新哈希必须保留。
//
// 覆盖规则（见设计文档 §5.5 第 4 步）：
//   - 源值是 JSON null 时不覆盖（不从 legacy 空值回灌）；
//   - 目标已有值且与源值不同时不覆盖（保护升级后的新值）。
func TestMigrate_SingleUserRerunDoesNotOverwriteNewValues(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	migrations := applyMigrationsUpTo(t, conn, "0007_single_user_settings")

	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active)
		VALUES ('admin', '管理员', 'legacy-hash', 'admin', TRUE)`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}

	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("首次应用迁移 0006 失败：%v", err)
	}

	// 模拟用户改了密码：应用侧写入新哈希。
	if _, err := pool.Exec(ctx,
		`UPDATE system_settings SET value = to_jsonb('new-hash'::text) WHERE key = 'auth.password_hash'`); err != nil {
		t.Fatalf("写入新密码哈希失败：%v", err)
	}

	// 重跑迁移（迁移体直接再执行一次，模拟手工重放 docs 脚本）。
	if _, err := conn.Exec(ctx, string(target.body)); err != nil {
		t.Fatalf("重跑迁移 0006 失败：%v", err)
	}

	var hash string
	if err := pool.QueryRow(ctx,
		`SELECT value #>> '{}' FROM system_settings WHERE key = 'auth.password_hash'`).Scan(&hash); err != nil {
		t.Fatalf("读取 auth.password_hash 失败：%v", err)
	}
	if hash != "new-hash" {
		t.Errorf("重跑迁移后 auth.password_hash = %q，期望保留新值 %q", hash, "new-hash")
	}
}

// TestMigrate_AuditLogSystemRowsMarkedSystem 断言系统触发的审计行
// （user_id IS NULL）标记为 'system'，用户操作行保留历史用户名。
func TestMigrate_AuditLogSystemRowsMarkedSystem(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	migrations := applyMigrationsUpTo(t, conn, "0007_single_user_settings")

	if _, err := conn.Exec(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, is_active)
		VALUES ('admin', '管理员', 'hash-admin', 'admin', TRUE)`); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}
	// 一条用户操作行 + 一条系统触发行（user_id 为 NULL）。
	if _, err := conn.Exec(ctx, `
		INSERT INTO audit_logs (user_id, action)
		SELECT id, 'login' FROM users;
		INSERT INTO audit_logs (user_id, action) VALUES (NULL, 'etl.sync')`); err != nil {
		t.Fatalf("插入测试审计行失败：%v", err)
	}

	var target *migration
	for i := range migrations {
		if migrations[i].version == "0007_single_user_settings" {
			target = &migrations[i]
			break
		}
	}
	if target == nil {
		t.Fatal("未找到迁移 0007_single_user_settings")
	}
	if err := applyMigration(ctx, conn, *target, checksum(target.body)); err != nil {
		t.Fatalf("应用迁移 0006 失败：%v", err)
	}

	rows, err := pool.Query(ctx, `SELECT action, username FROM audit_logs ORDER BY action`)
	if err != nil {
		t.Fatalf("查询 audit_logs 失败：%v", err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var action, username string
		if err := rows.Scan(&action, &username); err != nil {
			t.Fatalf("扫描 audit_logs 失败：%v", err)
		}
		got[action] = username
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历 audit_logs 失败：%v", err)
	}
	if got["login"] != "admin" {
		t.Errorf("用户操作行的 username = %q，期望 %q", got["login"], "admin")
	}
	if got["etl.sync"] != "system" {
		t.Errorf("系统触发行（user_id IS NULL）的 username = %q，期望 %q", got["etl.sync"], "system")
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

// TestParseMigrationName 断言迁移文件名必须是 NNNN_名称.sql 形式。
func TestParseMigrationName(t *testing.T) {
	cases := []struct {
		name    string
		want    string
		wantErr bool
	}{
		{name: "0001_auth.sql", want: "0001_auth"},
		{name: "0002_vuln_data.sql", want: "0002_vuln_data"},
		{name: "1_auth.sql", wantErr: true},
		{name: "00001_auth.sql", wantErr: true},
		{name: "0001.sql", wantErr: true},
		{name: "auth.sql", wantErr: true},
		{name: "0001_auth.txt", wantErr: true},
		{name: "0001_auth", wantErr: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseMigrationName(c.name)
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望 %q 报错，实际返回 %q", c.name, got)
				}
				if !strings.Contains(err.Error(), c.name) {
					t.Errorf("错误信息应包含文件名 %q，实际：%v", c.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望 %q 合法，实际：%v", c.name, err)
			}
			if got != c.want {
				t.Errorf("版本 = %q，期望 %q", got, c.want)
			}
		})
	}
}

// TestApplyMigration_RollsBackOnError 断言迁移 SQL 出错时事务整体回滚：
// 不留下表，也不留下迁移记录。
func TestApplyMigration_RollsBackOnError(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取连接失败：%v", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("创建 schema_migrations 表失败：%v", err)
	}

	bad := migration{
		version: "9999_broken",
		body:    []byte("CREATE TABLE should_not_exist (id INT);\nTHIS IS NOT VALID SQL;"),
	}
	if err := applyMigration(ctx, conn, bad, checksum(bad.body)); err == nil {
		t.Fatal("非法 SQL 应导致 applyMigration 返回错误")
	}

	var exists bool
	if err := conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = current_schema() AND table_name = 'should_not_exist'
		)`).Scan(&exists); err != nil {
		t.Fatalf("查询表是否存在失败：%v", err)
	}
	if exists {
		t.Error("事务回滚后 should_not_exist 表不应存在")
	}

	var rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&rows); err != nil {
		t.Fatalf("统计 schema_migrations 失败：%v", err)
	}
	if rows != 0 {
		t.Errorf("事务回滚后 schema_migrations 应仍为 0 行，实际 %d", rows)
	}
}

// hasUniqueConstraint 判断指定表上是否存在覆盖给定列的唯一约束。
//
// 表名不带 schema 前缀，由 search_path 解析到测试 schema；
// 约束定义从 pg_constraint 的 pg_get_constraintdef 取，形如 UNIQUE (a, b)。
func hasUniqueConstraint(t *testing.T, pool *pgxpool.Pool, table string, cols ...string) bool {
	t.Helper()
	ctx := context.Background()

	rows, err := pool.Query(ctx, `
		SELECT pg_get_constraintdef(c.oid)
		FROM pg_constraint c
		WHERE c.conrelid = to_regclass($1) AND c.contype = 'u'`, table)
	if err != nil {
		t.Fatalf("查询唯一约束失败：%v", err)
	}
	defer rows.Close()

	for rows.Next() {
		var def string
		if err := rows.Scan(&def); err != nil {
			t.Fatalf("扫描唯一约束定义失败：%v", err)
		}
		if uniqueConstraintCols(def) == strings.Join(cols, ",") {
			return true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历唯一约束失败：%v", err)
	}
	return false
}

// uniqueConstraintCols 从约束定义里取出列名序列。
//
// 输入形如 `UNIQUE (source, source_id)`，输出为 `source,source_id`；
// 不符合该格式时返回空串。
func uniqueConstraintCols(def string) string {
	open := strings.Index(def, "(")
	closeIdx := strings.LastIndex(def, ")")
	if open < 0 || closeIdx <= open {
		return ""
	}
	inner := strings.TrimSpace(def[open+1 : closeIdx])
	parts := strings.Split(inner, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return strings.Join(parts, ",")
}

// hasIndex 判断当前 schema 下是否存在指定名称的索引。
func hasIndex(t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	ctx := context.Background()

	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE schemaname = current_schema() AND indexname = $1
		)`, name).Scan(&exists); err != nil {
		t.Fatalf("查询索引 %s 失败：%v", name, err)
	}
	return exists
}

// currentSchema 返回测试连接池当前使用的 schema 名。
func currentSchema(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var schema string
	if err := pool.QueryRow(context.Background(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatalf("查询当前 schema 失败：%v", err)
	}
	return schema
}

// hasForeignKey 判断当前 schema 下，指定表的指定列上是否还有外键约束。
//
// 用于验证收尾迁移 0008 摘掉了 sessions.user_id / audit_logs.user_id
// 指向 users 的外键约束（列本身保留）。
func hasForeignKey(t *testing.T, pool *pgxpool.Pool, table, column string) bool {
	t.Helper()
	ctx := context.Background()

	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_constraint c
			JOIN pg_class r ON r.oid = c.conrelid
			JOIN pg_namespace n ON n.oid = r.relnamespace
			WHERE c.contype = 'f'
			  AND n.nspname = current_schema()
			  AND r.relname = $1
			  AND pg_get_constraintdef(c.oid) LIKE '%' || $2 || '%'
		)`, table, column).Scan(&exists); err != nil {
		t.Fatalf("查询表 %s 列 %s 的外键约束失败：%v", table, column, err)
	}
	return exists
}

// hasCheckValues 判断指定 schema 的指定表上，是否存在一条针对 column 的 CHECK 约束，
// 且它的允许值集合**恰好**等于 want（集合相等，顺序无关）。
//
// 之所以比对完整允许值集合而不是「约束定义里是否出现列名」：
// 后者会把 `role IS NOT NULL` 这类完全不同的约束误判为通过。
// 允许值从 pg_get_constraintdef 里解析（支持 ANY (ARRAY[…]) 与 IN (…) 两种写法）。
func hasCheckValues(t *testing.T, pool *pgxpool.Pool, schema, table, column string, want []string) bool {
	t.Helper()

	for _, values := range checkValueSets(t, pool, schema, table, column) {
		if sameStringSet(values, want) {
			return true
		}
	}
	return false
}

// checkValueSets 返回指定表上所有引用了 column 的 CHECK 约束的允许值集合。
//
// 约束定义里没有可解析的值（例如 `role IS NOT NULL`）时，返回空集合——
// 空集合不会等于任何非空的期望集合，因此这种约束会被判为不满足要求。
func checkValueSets(t *testing.T, pool *pgxpool.Pool, schema, table, column string) [][]string {
	t.Helper()
	ctx := context.Background()

	rows, err := pool.Query(ctx, `
		SELECT pg_get_constraintdef(c.oid)
		FROM pg_constraint c
		JOIN pg_class r ON r.oid = c.conrelid
		JOIN pg_namespace n ON n.oid = r.relnamespace
		WHERE c.contype = 'c' AND n.nspname = $1 AND r.relname = $2`, schema, table)
	if err != nil {
		t.Fatalf("查询 CHECK 约束失败：%v", err)
	}
	defer rows.Close()

	colRef := regexp.MustCompile(`\b` + regexp.QuoteMeta(column) + `\b`)
	var sets [][]string
	for rows.Next() {
		var def string
		if err := rows.Scan(&def); err != nil {
			t.Fatalf("扫描 CHECK 约束定义失败：%v", err)
		}
		if !colRef.MatchString(def) {
			continue
		}
		sets = append(sets, extractCheckValues(def))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历 CHECK 约束失败：%v", err)
	}
	return sets
}

// extractCheckValues 从 CHECK 约束定义里提取允许值集合。
//
// 支持两种写法：ANY (ARRAY['a', 'b']) 与 IN ('a', 'b')；
// 识别不出时返回空集合。
func extractCheckValues(def string) []string {
	normalized := castNoisePattern.ReplaceAllString(def, "")
	if i := strings.Index(normalized, "ARRAY["); i >= 0 {
		if j := strings.Index(normalized[i:], "]"); j > 0 {
			return quotedStrings(normalized[i+len("ARRAY[") : i+j])
		}
	}
	if i := strings.Index(normalized, "IN ("); i >= 0 {
		if j := strings.Index(normalized[i:], ")"); j > 0 {
			return quotedStrings(normalized[i+len("IN (") : i+j])
		}
	}
	return nil
}

// quotedStrings 取出字符串里所有单引号包裹的内容。
func quotedStrings(s string) []string {
	matches := regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(s, -1)
	values := make([]string, 0, len(matches))
	for _, m := range matches {
		values = append(values, m[1])
	}
	return values
}

// sameStringSet 判断两个字符串集合是否相等（忽略顺序，忽略重复）。
func sameStringSet(a, b []string) bool {
	set := func(items []string) map[string]bool {
		out := map[string]bool{}
		for _, item := range items {
			out[item] = true
		}
		return out
	}
	left, right := set(a), set(b)
	if len(left) != len(right) {
		return false
	}
	for item := range left {
		if !right[item] {
			return false
		}
	}
	return true
}

// 结构比对时的噪音：强制转换类型（::text、::regclass、::jsonb 等）。
var castNoisePattern = regexp.MustCompile(`::[a-zA-Z_][a-zA-Z0-9_ ]*(\[\])?`)

// 测试 schema 名归一化：diting_test_<pid>_<nano> → <schema>。
var testSchemaPattern = regexp.MustCompile(`diting_test_[0-9]+_[0-9]+`)

// normalizeSchemaSQL 把 schema 限定名与强制转换类型去掉，使两个不同 schema
// 采集到的结构可以直接逐字比较。
func normalizeSchemaSQL(s, schema string) string {
	out := strings.ReplaceAll(s, schema, "<schema>")
	out = testSchemaPattern.ReplaceAllString(out, "<schema>")
	out = castNoisePattern.ReplaceAllString(out, "")
	return out
}

// schemaStructure 是一个 schema 的结构快照。
type schemaStructure struct {
	// columns：键为 表名.列名，值为归一化后的列定义。
	columns map[string]string
	// constraints：键为 表名|contype|归一化约束定义，值为归一化约束定义。
	constraints map[string]string
	// indexes：键为索引名，值为归一化后的索引定义。
	indexes map[string]string
}

// collectStructure 采集指定 schema 的列定义、约束定义与索引定义，并做归一化。
func collectStructure(t *testing.T, pool *pgxpool.Pool, schema string) schemaStructure {
	t.Helper()
	ctx := context.Background()

	st := schemaStructure{
		columns:     map[string]string{},
		constraints: map[string]string{},
		indexes:     map[string]string{},
	}

	// 列类型取 pg_catalog.format_type(atttypid, atttypmod)：它连同长度、精度、
	// 数组元素类型一起输出（character varying(20) / numeric(3,1) / text[]），
	// 而 information_schema.columns.data_type 只给基类型名，三类差异都看不出来。
	rows, err := pool.Query(ctx, `
		SELECT c.table_name, c.column_name, c.ordinal_position,
		       pg_catalog.format_type(a.atttypid, a.atttypmod),
		       c.is_nullable, c.column_default
		FROM information_schema.columns c
		JOIN pg_catalog.pg_namespace n ON n.nspname = c.table_schema
		JOIN pg_catalog.pg_class r ON r.relnamespace = n.oid AND r.relname = c.table_name
		JOIN pg_catalog.pg_attribute a ON a.attrelid = r.oid AND a.attname = c.column_name
		WHERE c.table_schema = $1 AND a.attnum > 0 AND NOT a.attisdropped
		ORDER BY c.table_name, c.ordinal_position`, schema)
	if err != nil {
		t.Fatalf("查询列定义失败：%v", err)
	}
	for rows.Next() {
		var table, column, dataType, nullable string
		var position int
		var def *string
		if err := rows.Scan(&table, &column, &position, &dataType, &nullable, &def); err != nil {
			rows.Close()
			t.Fatalf("扫描列定义失败：%v", err)
		}
		defaultText := ""
		if def != nil {
			defaultText = *def
		}
		key := table + "." + column
		st.columns[key] = fmt.Sprintf("pos=%d type=%s nullable=%s default=%s",
			position, dataType, nullable, normalizeSchemaSQL(defaultText, schema))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历列定义失败：%v", err)
	}

	rows, err = pool.Query(ctx, `
		SELECT r.relname, c.contype::text, pg_get_constraintdef(c.oid)
		FROM pg_constraint c
		JOIN pg_class r ON r.oid = c.conrelid
		JOIN pg_namespace n ON n.oid = r.relnamespace
		WHERE n.nspname = $1
		ORDER BY r.relname, c.contype`, schema)
	if err != nil {
		t.Fatalf("查询约束定义失败：%v", err)
	}
	for rows.Next() {
		var table, contype, def string
		if err := rows.Scan(&table, &contype, &def); err != nil {
			rows.Close()
			t.Fatalf("扫描约束定义失败：%v", err)
		}
		normalized := normalizeSchemaSQL(def, schema)
		key := table + "|" + contype + "|" + normalized
		st.constraints[key] = normalized
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历约束定义失败：%v", err)
	}

	rows, err = pool.Query(ctx, `
		SELECT indexname, indexdef FROM pg_indexes
		WHERE schemaname = $1 ORDER BY indexname`, schema)
	if err != nil {
		t.Fatalf("查询索引定义失败：%v", err)
	}
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			rows.Close()
			t.Fatalf("扫描索引定义失败：%v", err)
		}
		st.indexes[name] = normalizeSchemaSQL(def, schema)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历索引定义失败：%v", err)
	}

	return st
}

// compareStructures 双向比对两组结构定义：任一侧多出或缺失都报错。
func compareStructures(t *testing.T, label string, mig, docs map[string]string) {
	t.Helper()
	for key, want := range mig {
		got, ok := docs[key]
		if !ok {
			t.Errorf("%s不一致：升级脚本缺少 %s", label, key)
			continue
		}
		if got != want {
			t.Errorf("%s不一致：%s\n  迁移：%s\n  脚本：%s", label, key, want, got)
		}
	}
	for key := range docs {
		if _, ok := mig[key]; !ok {
			t.Errorf("%s不一致：升级脚本多出 %s", label, key)
		}
	}
}

// TestDocsDbScripts_MatchMigrations 断言 docs/db 下的升级脚本与 Go 迁移
// 建出的**结构完全一致**（AGENTS.md §4 要求两处 DDL 保持一致）。
//
// 比对方式：在两个独立测试 schema 里分别建结构（一套跑 Go 迁移，一套跑
// docs/db 脚本），然后双向比对三类结构定义：
//  1. 列定义：column_name / ordinal_position / 列类型（format_type，含长度、
//     精度与数组元素类型）/ is_nullable / column_default；
//  2. 约束定义：contype + pg_get_constraintdef；
//  3. 索引定义：pg_indexes.indexdef。
//
// 比对前会去掉 schema 限定名与 ::text 之类的强制转换噪音，
// 因为两侧本就位于不同 schema（默认值里的序列名带 schema 前缀）。
// 断言是双向的：任一侧多出或缺失都报错。
//
// 脚本在测试 schema 内执行（测试连接池的 search_path 指向测试 schema），
// 不会触碰应用库的 public schema：脚本首行的 SET search_path 语句会被剥离。
func TestDocsDbScripts_MatchMigrations(t *testing.T) {
	ctx := context.Background()

	// 一套库走 Go 迁移。
	migPool := testsupport.NewTestDB(t)
	if err := Migrate(ctx, migPool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	// 另一套库走 docs/db 升级脚本。
	docsPool := testsupport.NewTestDB(t)
	scripts := []string{
		"../../docs/db/2026-12-04-v0.1.0-init-schema.sql",
		"../../docs/db/2026-12-04-v0.1.0-vulnerabilities.sql",
		"../../docs/db/2026-12-04-v0.1.0-etl-settings.sql",
		"../../docs/db/2026-12-04-v0.1.0-vuln-sources-normalized.sql",
		"../../docs/db/2026-12-05-v0.2.0-affected-products-ecosystem.sql",
		"../../docs/db/2026-12-05-v0.3.1-search-covering-indexes.sql",
		"../../docs/db/2026-12-05-v0.4.0-embedding-vectors.sql",
		"../../docs/db/2026-12-05-v0.4.0-single-user-settings.sql",
		"../../docs/db/2026-12-05-v0.4.0-drop-users.sql",
		"../../docs/db/2026-12-06-v0.4.0-embedding-retry-backoff.sql",
		"../../docs/db/2026-12-06-v0.6.3-table-comments.sql",
		"../../docs/db/2026-12-06-v0.6.4-vuln-sources-source-index.sql",
		"../../docs/db/2026-12-06-v0.8.0-drop-export-templates.sql",
	}
	for _, path := range scripts {
		body := docsScriptBody(t, path)
		if _, err := docsPool.Exec(ctx, body); err != nil {
			t.Fatalf("执行升级脚本 %s 失败：%v", path, err)
		}
		// 幂等：重复执行同一脚本不应报错。
		if _, err := docsPool.Exec(ctx, body); err != nil {
			t.Fatalf("重复执行升级脚本 %s 失败：%v", path, err)
		}
	}

	mig := collectStructure(t, migPool, currentSchema(t, migPool))
	docs := collectStructure(t, docsPool, currentSchema(t, docsPool))

	// 非空基准：两侧都必须真的建出了结构，避免「两边都空」造成假通过。
	if len(mig.columns) == 0 {
		t.Fatal("迁移侧未采集到任何列定义，比对无效")
	}
	if len(docs.columns) == 0 {
		t.Fatal("升级脚本侧未采集到任何列定义，比对无效")
	}
	if len(mig.constraints) == 0 || len(docs.constraints) == 0 {
		t.Fatal("两侧都应采集到约束定义，比对无效")
	}
	if len(mig.indexes) == 0 || len(docs.indexes) == 0 {
		t.Fatal("两侧都应采集到索引定义，比对无效")
	}

	compareStructures(t, "列定义", mig.columns, docs.columns)
	compareStructures(t, "约束定义", mig.constraints, docs.constraints)
	compareStructures(t, "索引定义", mig.indexes, docs.indexes)
}

// TestCollectStructure_DetectsTypeModifierDiff 断言列类型的**修饰符**差异
// 会被采集出来。
//
// information_schema.columns.data_type 只给基类型名，VARCHAR(20) 与 VARCHAR(10)、
// NUMERIC(3,1) 与 NUMERIC(5,2)、TEXT[] 与 INTEGER[] 的基类型完全相同；
// 只有 pg_catalog.format_type 会连同长度、精度、数组元素类型一起输出，
// 否则这些真实差异在结构漂移比对里会漏检。
//
// 本用例只在隔离的测试 schema 里建临时表（测试结束随 schema 一起删除），
// 不会触碰应用库的 public schema。
func TestCollectStructure_DetectsTypeModifierDiff(t *testing.T) {
	ctx := context.Background()
	pool := testsupport.NewTestDB(t)
	schema := currentSchema(t, pool)

	if _, err := pool.Exec(ctx, `
		CREATE TABLE t_varchar_short (a VARCHAR(10));
		CREATE TABLE t_varchar_long (a VARCHAR(20));
		CREATE TABLE t_numeric_low (a NUMERIC(3,1));
		CREATE TABLE t_numeric_high (a NUMERIC(5,2));
		CREATE TABLE t_array_text (a TEXT[]);
		CREATE TABLE t_array_int (a INTEGER[]);
	`); err != nil {
		t.Fatalf("建表失败：%v", err)
	}

	st := collectStructure(t, pool, schema)
	pairs := []struct {
		name string
		a, b string
	}{
		{"VARCHAR 长度", "t_varchar_short.a", "t_varchar_long.a"},
		{"NUMERIC 精度", "t_numeric_low.a", "t_numeric_high.a"},
		{"数组元素类型", "t_array_text.a", "t_array_int.a"},
	}
	for _, p := range pairs {
		x, okx := st.columns[p.a]
		y, oky := st.columns[p.b]
		if !okx || !oky {
			t.Fatalf("未采集到列定义：%s=%v %s=%v", p.a, okx, p.b, oky)
		}
		if x == y {
			t.Errorf("%s差异未被采集到：%s 与 %s 采集值相同：%s", p.name, p.a, p.b, x)
		}
	}
}

// TestMigrate_CoexistsWithDocsScripts 断言「先手工执行 docs/db 升级脚本，
// 再运行 diting migrate」这条路径不会报错。
//
// 这是两条路径共存的前提：升级脚本可能被 DBA 手工执行过，
// 此时 schema_migrations 里没有记录，迁移器会重放同一份 DDL；
// 因为迁移文件里的建表/建索引都是 IF NOT EXISTS，重放不会撞上
// relation already exists，迁移器随后补记 schema_migrations。
func TestMigrate_CoexistsWithDocsScripts(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	scripts := []string{
		"../../docs/db/2026-12-04-v0.1.0-init-schema.sql",
		"../../docs/db/2026-12-04-v0.1.0-vulnerabilities.sql",
		"../../docs/db/2026-12-04-v0.1.0-etl-settings.sql",
		"../../docs/db/2026-12-04-v0.1.0-vuln-sources-normalized.sql",
		"../../docs/db/2026-12-05-v0.2.0-affected-products-ecosystem.sql",
		"../../docs/db/2026-12-05-v0.3.1-search-covering-indexes.sql",
		"../../docs/db/2026-12-05-v0.4.0-embedding-vectors.sql",
		"../../docs/db/2026-12-05-v0.4.0-single-user-settings.sql",
		"../../docs/db/2026-12-05-v0.4.0-drop-users.sql",
		"../../docs/db/2026-12-06-v0.4.0-embedding-retry-backoff.sql",
		"../../docs/db/2026-12-06-v0.6.3-table-comments.sql",
		"../../docs/db/2026-12-06-v0.6.4-vuln-sources-source-index.sql",
		"../../docs/db/2026-12-06-v0.8.0-drop-export-templates.sql",
	}
	for _, path := range scripts {
		if _, err := pool.Exec(ctx, docsScriptBody(t, path)); err != nil {
			t.Fatalf("执行升级脚本 %s 失败：%v", path, err)
		}
	}

	// 手工执行后迁移器重放 DDL，必须成功。
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("升级脚本执行后再运行 Migrate 应成功，实际：%v", err)
	}

	// 重放之后表结构依旧完整。
	for _, name := range []string{
		"vulnerabilities", "vulnerability_sources", "affected_products", "product_aliases",
		"sync_state", "sync_runs", "embedding_jobs", "system_settings",
	} {
		if !tableNames(t, pool)[name] {
			t.Errorf("升级脚本 + 迁移之后缺少表 %s", name)
		}
	}

	// 合规导出功能下线：导出模板表已被迁移 0011 删除。
	if tableNames(t, pool)["export_templates"] {
		t.Error("升级脚本 + 迁移之后仍存在表 export_templates（迁移 0011 应删除）")
	}

	// 单用户模式：用户三表已被收尾迁移删除。
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if tableNames(t, pool)[name] {
			t.Errorf("升级脚本 + 迁移之后仍存在表 %s（收尾迁移 0008 应删除）", name)
		}
	}

	// 迁移记录应已被补记（数量与迁移文件数一致）。
	var applied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatalf("统计 schema_migrations 失败：%v", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("加载迁移文件失败：%v", err)
	}
	if applied != len(migrations) {
		t.Errorf("schema_migrations 应有 %d 条记录，实际 %d", len(migrations), applied)
	}
}

// docsScriptBody 读取升级脚本并剥掉首行的 SET search_path 语句。
//
// 脚本首行的 SET search_path = public; 是给手工执行场景用的，
// 在测试里必须剥掉，否则会在应用库的 public schema 建表。
func docsScriptBody(t *testing.T, path string) string {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取升级脚本 %s 失败：%v", path, err)
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "SET search_path") {
		t.Fatalf("升级脚本 %s 的首行应为 SET search_path = public;", path)
	}
	return strings.Join(lines[1:], "\n")
}

// stripSQLCommentsAndBlanks 去掉 SQL 里的空行与整行注释，只保留可执行语句，
// 用于比较两个 SQL 文件的「实际内容」是否一致。
func stripSQLCommentsAndBlanks(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, "\n")
}

// TestDocsScript_MatchesMigrationVerbatim 断言 docs/db 升级脚本与 Go 迁移文件
// **逐字一致**（去掉空行与整行注释后比较）。
//
// 背景：TestDocsDbScripts_MatchMigrations 只比对列 / 约束 / 索引这类**结构**，
// 看不出数据搬迁逻辑的漂移（例：把 docs 脚本里的 sign_count 改成 sign_count + 0
// 结构不变，但搬迁出来的值就错了）。AGENTS.md §4 要求两处 DDL 一致，这里补上
// 内容级看守。
func TestDocsScript_MatchesMigrationVerbatim(t *testing.T) {
	cases := []struct {
		migrationPath string
		docsPath      string
	}{
		{"migrations/0007_single_user_settings.sql", "../../docs/db/2026-12-05-v0.4.0-single-user-settings.sql"},
		{"migrations/0008_drop_users.sql", "../../docs/db/2026-12-05-v0.4.0-drop-users.sql"},
		{"migrations/0009_table_comments.sql", "../../docs/db/2026-12-06-v0.6.3-table-comments.sql"},
		{"migrations/0010_vuln_sources_source_index.sql", "../../docs/db/2026-12-06-v0.6.4-vuln-sources-source-index.sql"},
	}
	for _, c := range cases {
		migrationRaw, err := os.ReadFile(c.migrationPath)
		if err != nil {
			t.Fatalf("读取迁移文件 %s 失败：%v", c.migrationPath, err)
		}

		// docsScriptBody 会校验首行是 SET search_path 并去掉首行。
		docsBody := docsScriptBody(t, c.docsPath)

		got := stripSQLCommentsAndBlanks(docsBody)
		want := stripSQLCommentsAndBlanks(string(migrationRaw))
		if got != want {
			t.Errorf("升级脚本 %s 与迁移 %s 内容不一致（去掉空行与注释后）\n--- 迁移 ---\n%s\n--- 升级脚本 ---\n%s",
				c.docsPath, c.migrationPath, want, got)
		}
	}
}

// TestMigrate_DropUsersRemovesUserTablesAndColumns 断言收尾迁移 0008
// 删除了用户三表与全部用户外键列，且其余表未受影响。
func TestMigrate_DropUsersRemovesUserTablesAndColumns(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	// 用户三表必须消失。
	got := tableNames(t, pool)
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if got[name] {
			t.Errorf("收尾迁移后仍存在表 %s", name)
		}
	}

	// 用户外键列必须消失（sessions.user_id 与 audit_logs.user_id 保留，见下）。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"auth_challenges", "user_id"},
		{"mcp_tokens", "created_by"},
		{"system_settings", "updated_by"},
	} {
		if columnNames(t, pool, c.table)[c.col] {
			t.Errorf("收尾迁移后 %s.%s 仍存在", c.table, c.col)
		}
	}

	// 保留的两列必须还在，但指向 users 的外键约束必须已摘除。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"audit_logs", "user_id"},
	} {
		if !columnNames(t, pool, c.table)[c.col] {
			t.Errorf("收尾迁移后缺少保留列 %s.%s", c.table, c.col)
		}
		if hasForeignKey(t, pool, c.table, c.col) {
			t.Errorf("收尾迁移后 %s.%s 仍存在指向 users 的外键约束", c.table, c.col)
		}
	}

	// 与用户无关的表与列必须保留。
	for _, name := range []string{
		"sessions", "auth_challenges", "mcp_tokens", "audit_logs",
		"system_settings", "vulnerabilities",
	} {
		if !got[name] {
			t.Errorf("收尾迁移后缺少表 %s", name)
		}
	}
	if !columnNames(t, pool, "audit_logs")["username"] {
		t.Error("audit_logs.username 不应被收尾迁移删除")
	}
	if !columnNames(t, pool, "system_settings")["value"] {
		t.Error("system_settings.value 不应被收尾迁移删除")
	}

	// 删列后不写用户字段也能插入会话与 MCP 令牌。
	if _, err := pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, auth_level, ip, user_agent, created_at,
		                      last_seen_at, expires_at)
		VALUES ('hash-after-drop', 'password', '127.0.0.1', 'ua', now(), now(), now() + interval '1 hour')`); err != nil {
		t.Errorf("收尾迁移后插入 session 应成功，实际失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO mcp_tokens (name, token_prefix, token_hash, expires_at, created_at)
		VALUES ('t', 'pre', 'h', now() + interval '1 hour', now())`); err != nil {
		t.Errorf("收尾迁移后插入 mcp_token 应成功，实际失败：%v", err)
	}
}

// TestMigration_NoPublicQualifiedNames 断言迁移文件里不出现 public. 限定名。
//
// 背景：守卫写成 to_regclass('public.users') 而搬迁语句写 FROM users 时，
// 两者口径不一致 —— 测试 schema 的 search_path 含 public，限定名会与搬迁语句
// 指向不同的表。testsupport 的约定也是「一律用不带 schema 前缀的表名」。
func TestMigration_NoPublicQualifiedNames(t *testing.T) {
	const migrationPath = "migrations/0007_single_user_settings.sql"

	raw, err := os.ReadFile(migrationPath)
	if err != nil {
		t.Fatalf("读取迁移文件 %s 失败：%v", migrationPath, err)
	}
	if body := stripSQLCommentsAndBlanks(string(raw)); strings.Contains(body, "public.") {
		t.Errorf("迁移 %s 不应使用 public. 限定名（守卫与搬迁语句必须同口径）", migrationPath)
	}
}

// TestMigrate_AddsChineseTableAndColumnComments 断言迁移 0009 给全部表与字段
// 补上了中文注释：表注释说清表的职责，字段注释说清语义、取值范围与关键约定。
//
// 背景：表结构从 0001 演进到 0008 之后，DDL 里只有零散的行内注释，
// 数据库自身（obj_description / col_description）没有任何说明。
// 看库时只能看到字段名，不知道这一列是什么口径，只能回仓库读 DDL 与 Go 代码。
// 本用例锁住「注释必须存在且必须是中文」，防止后续加列时漏注释。
func TestMigrate_AddsChineseTableAndColumnComments(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}
	schema := currentSchema(t, pool)

	// 中文判定：注释里至少要有一个汉字。
	hasHan := regexp.MustCompile(`\p{Han}`)

	// 1) 表注释：业务表都要有。
	tables := []string{
		"schema_migrations", "sessions", "auth_challenges", "mcp_tokens", "audit_logs",
		"vulnerabilities", "vulnerability_sources", "affected_products", "product_aliases",
		"sync_state", "sync_runs", "embedding_jobs", "embedding_meta",
		"system_settings",
	}
	for _, tbl := range tables {
		var comment string
		if err := pool.QueryRow(ctx, `
			SELECT COALESCE(obj_description(c.oid, 'pg_class'), '')
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2`, schema, tbl).Scan(&comment); err != nil {
			t.Fatalf("读取表 %s 的注释失败：%v", tbl, err)
		}
		if comment == "" {
			t.Errorf("表 %s 缺少表注释", tbl)
			continue
		}
		if !hasHan.MatchString(comment) {
			t.Errorf("表 %s 的注释不是中文：%q", tbl, comment)
		}
	}

	// 2) 字段注释：每个列都要有，且必须是中文。
	rows, err := pool.Query(ctx, `
		SELECT c.relname, a.attname, COALESCE(col_description(c.oid, a.attnum), '')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		WHERE n.nspname = $1 AND c.relkind = 'r'
		ORDER BY c.relname, a.attnum`, schema)
	if err != nil {
		t.Fatalf("查询列注释失败：%v", err)
	}
	defer rows.Close()

	total := 0
	for rows.Next() {
		var tbl, col, comment string
		if err := rows.Scan(&tbl, &col, &comment); err != nil {
			t.Fatalf("扫描列注释失败：%v", err)
		}
		total++
		if comment == "" {
			t.Errorf("字段 %s.%s 缺少字段注释", tbl, col)
			continue
		}
		if !hasHan.MatchString(comment) {
			t.Errorf("字段 %s.%s 的注释不是中文：%q", tbl, col, comment)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历列注释失败：%v", err)
	}
	if total == 0 {
		t.Fatal("未采集到任何列注释，用例无效")
	}
}
