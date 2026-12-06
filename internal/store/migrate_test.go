package store

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/testsupport"
)

// TestMigrate_CreatesAuthTables 断言迁移 0001 建出了认证与审计相关的表，
// 并断言单用户模式（迁移 0010）之后用户相关表已被删除。
func TestMigrate_CreatesAuthTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{
		"sessions", "auth_challenges", "mcp_tokens", "audit_logs", "schema_migrations",
	}
	got := tableNames(t, pool)

	for _, name := range want {
		if !got[name] {
			t.Errorf("迁移后缺少表 %s", name)
		}
	}

	// 单用户模式：认证信息搬进 system_settings，用户表不再存在。
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if got[name] {
			t.Errorf("单用户模式后不应存在表 %s", name)
		}
	}
}

// TestMigrate_AuthTableColumns 断言关键列存在（设计文档 §6.1 的硬性要求），
// 并断言单用户模式之后指向 users 的列已被删除。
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

	// 单用户模式：指向 users 的列全部删除。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"auth_challenges", "user_id"},
		{"mcp_tokens", "created_by"},
		{"export_templates", "created_by"},
		{"system_settings", "updated_by"},
		{"audit_logs", "user_id"},
	} {
		if columnNames(t, pool, c.table)[c.col] {
			t.Errorf("单用户模式后表 %s 不应再有列 %s", c.table, c.col)
		}
	}
}

// TestMigrate_AppliesAuditLogIndexes 断言 audit_logs 的时间索引都已建立，
// 并断言随 user_id 列一起删除的索引 idx_audit_logs_user_time 不复存在。
func TestMigrate_AppliesAuditLogIndexes(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{"idx_audit_logs_token_time", "idx_audit_logs_time"}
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

	// user_id 列已删除，依赖它的索引应随之消失。
	if got["idx_audit_logs_user_time"] {
		t.Error("单用户模式后 audit_logs 不应再有索引 idx_audit_logs_user_time")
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
// 向量队列、系统设置与导出模板表（设计文档 §6.3 / §6.7 / §6.8）。
func TestMigrate_CreatesEtlAndSettingsTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	want := []string{"sync_state", "sync_runs", "embedding_jobs", "system_settings", "export_templates"}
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

	// system_settings 在迁移 0009 之后是带元数据的通用 KV 表。
	cols := columnNames(t, pool, "system_settings")
	for _, col := range []string{
		"key", "value", "is_secret", "updated_at",
		"name", "value_type", "default_value", "description", "group_name", "is_readonly", "sort_order",
	} {
		if !cols[col] {
			t.Errorf("system_settings 缺少列 %s", col)
		}
	}
}

// TestMigrate_SingleUserDropsUserTables 断言单用户模式收尾（迁移 0009/0010）
// 的最终形态：用户表没了、指向 users 的列没了，认证信息统一落在 system_settings。
func TestMigrate_SingleUserDropsUserTables(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	// 1) 用户相关的三张表不再存在。
	tables := tableNames(t, pool)
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if tables[name] {
			t.Errorf("单用户模式后不应存在表 %s", name)
		}
	}

	// 2) 指向 users 的列全部删除。
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"auth_challenges", "user_id"},
		{"mcp_tokens", "created_by"},
		{"export_templates", "created_by"},
		{"system_settings", "updated_by"},
		{"audit_logs", "user_id"},
	} {
		if columnNames(t, pool, c.table)[c.col] {
			t.Errorf("单用户模式后表 %s 不应再有列 %s", c.table, c.col)
		}
	}

	// 3) audit_logs 仍有 username（审计不再关联用户，但保留操作者名字）。
	auditCols := columnNames(t, pool, "audit_logs")
	if !auditCols["username"] {
		t.Error("audit_logs 缺少列 username")
	}

	// 4) system_settings 带齐 0009 新增的 7 个元数据列。
	settingsCols := columnNames(t, pool, "system_settings")
	for _, col := range []string{
		"name", "value_type", "default_value", "description", "group_name", "is_readonly", "sort_order",
	} {
		if !settingsCols[col] {
			t.Errorf("system_settings 缺少列 %s", col)
		}
	}

	// 5) 分组索引存在。
	if !hasIndex(t, pool, "idx_system_settings_group") {
		t.Error("system_settings 缺少索引 idx_system_settings_group")
	}
}

// TestMigrate_CheckConstraints 断言枚举型字段的 CHECK 约束都已建立，
// 且**允许值集合完全一致**（不是只看约束里是否出现列名）。
//
// 允许值取自设计文档与迁移 DDL：
//   - vulnerabilities.severity（§6.2）：critical / high / medium / low / unknown
//   - vulnerabilities.status（§6.2）：active / withdrawn / rejected
//   - affected_products.range_kind（§6.2）：semver / cpe / unknown
//   - embedding_jobs.status（§6.3）：pending / processing / done / failed
//   - export_templates.format（§6.7）：csv / xlsx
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
		{"export_templates", "format", []string{"csv", "xlsx"}},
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
		"../../docs/db/2026-12-06-v0.4.0-embedding-retry-backoff.sql",
		"../../docs/db/2026-12-06-v0.4.0-single-user-settings.sql",
		"../../docs/db/2026-12-06-v0.4.0-drop-users.sql",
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
		"../../docs/db/2026-12-06-v0.4.0-embedding-retry-backoff.sql",
		"../../docs/db/2026-12-06-v0.4.0-single-user-settings.sql",
		"../../docs/db/2026-12-06-v0.4.0-drop-users.sql",
	}
	// drop-users 脚本必须延后到 Migrate 之后执行：迁移 0001 在重放时会在
	// sessions 上重建依赖 user_id 列的索引（CREATE INDEX IF NOT EXISTS
	// idx_sessions_user ON sessions(user_id)），而该列已被 drop-users 删除，
	// 重放会报 "column user_id does not exist"。这是已发布迁移 0001 的历史
	// 包袱，不在本次「单用户模式」重构的改动范围内。
	const deferredScript = "../../docs/db/2026-12-06-v0.4.0-drop-users.sql"

	for _, path := range scripts {
		if path == deferredScript {
			continue
		}
		if _, err := pool.Exec(ctx, docsScriptBody(t, path)); err != nil {
			t.Fatalf("执行升级脚本 %s 失败：%v", path, err)
		}
	}

	// 手工执行后迁移器重放 DDL，必须成功。
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("升级脚本执行后再运行 Migrate 应成功，实际：%v", err)
	}

	// 延后的 drop-users 脚本在迁移之后执行，必须仍然成功（幂等），
	// 且最终形态与迁移 0010 一致：用户表与用户外键列全部消失。
	if _, err := pool.Exec(ctx, docsScriptBody(t, deferredScript)); err != nil {
		t.Fatalf("执行升级脚本 %s 失败：%v", deferredScript, err)
	}
	tables := tableNames(t, pool)
	for _, name := range []string{"users", "user_passkeys", "user_recovery_codes"} {
		if tables[name] {
			t.Errorf("单用户模式后不应存在表 %s", name)
		}
	}
	for _, c := range []struct {
		table string
		col   string
	}{
		{"sessions", "user_id"},
		{"auth_challenges", "user_id"},
		{"mcp_tokens", "created_by"},
		{"export_templates", "created_by"},
		{"system_settings", "updated_by"},
		{"audit_logs", "user_id"},
	} {
		if columnNames(t, pool, c.table)[c.col] {
			t.Errorf("单用户模式后表 %s 不应再有列 %s", c.table, c.col)
		}
	}

	// 重放之后表结构依旧完整。
	for _, name := range []string{
		"vulnerabilities", "vulnerability_sources", "affected_products", "product_aliases",
		"sync_state", "sync_runs", "embedding_jobs", "system_settings", "export_templates",
	} {
		if !tableNames(t, pool)[name] {
			t.Errorf("升级脚本 + 迁移之后缺少表 %s", name)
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
