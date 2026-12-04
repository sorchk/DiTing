package store

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/testsupport"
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

	// 受影响产品的去重键：同一漏洞 + 同一来源 + 同一产品 + 同一版本区间只留一条。
	if !hasUniqueConstraint(t, pool, "affected_products",
		"vulnerability_id", "source", "vendor", "product", "version_range_raw") {
		t.Error("affected_products 缺少 (vulnerability_id, source, vendor, product, version_range_raw) 唯一约束")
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
}

// TestMigrate_CheckConstraints 断言枚举型字段的 CHECK 约束都已建立。
//
// 覆盖的 6 条 CHECK：users.role、vulnerabilities.severity、vulnerabilities.status、
// affected_products.range_kind、embedding_jobs.status、export_templates.format。
// 约束定义里会带上被约束的列名与允许值，因此按列名关键字匹配即可定位到对应约束。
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
	}{
		{"users", "role"},
		{"vulnerabilities", "severity"},
		{"vulnerabilities", "status"},
		{"affected_products", "range_kind"},
		{"embedding_jobs", "status"},
		{"export_templates", "format"},
	}
	for _, c := range cases {
		if !hasCheckConstraint(t, pool, schema, c.table, c.column) {
			t.Errorf("表 %s 缺少针对列 %s 的 CHECK 约束", c.table, c.column)
		}
	}
}

// TestMigrate_NoVectorColumnYet 断言 M1 尚未建向量三列：
// embedding / embedding_model / embedded_at 由 M2 迁移按 EMBEDDING_DIM 建立（§6.6）。
func TestMigrate_NoVectorColumnYet(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate 返回错误：%v", err)
	}

	cols := columnNames(t, pool, "vulnerabilities")
	for _, c := range []string{"embedding", "embedding_model", "embedded_at"} {
		if cols[c] {
			t.Errorf("vulnerabilities 不应存在列 %s（该列属于 M2 迁移）", c)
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

// indexNames 返回当前 schema 下的全部索引名（含唯一约束与主键自动生成的索引）。
func indexNames(t *testing.T, pool *pgxpool.Pool) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()`)
	if err != nil {
		t.Fatalf("查询索引名失败：%v", err)
	}
	defer rows.Close()

	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("扫描索引名失败：%v", err)
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历索引名失败：%v", err)
	}
	return names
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

// hasCheckConstraint 判断指定 schema 的指定表上，是否存在定义中包含关键字的 CHECK 约束。
//
// 约束定义取自 pg_get_constraintdef，形如
// CHECK ((status = ANY (ARRAY['pending'::text, ...])))，因此按被约束的列名匹配即可定位。
func hasCheckConstraint(t *testing.T, pool *pgxpool.Pool, schema, table, contains string) bool {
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

	for rows.Next() {
		var def string
		if err := rows.Scan(&def); err != nil {
			t.Fatalf("扫描 CHECK 约束定义失败：%v", err)
		}
		if strings.Contains(def, contains) {
			return true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历 CHECK 约束失败：%v", err)
	}
	return false
}

// TestDocsDbScripts_MatchMigrations 断言 docs/db 下的升级脚本与 Go 迁移
// 建出的对象集合完全一致（AGENTS.md §4 要求两处 DDL 保持一致）。
//
// 比对方式是「对象集合」：分别用两套独立测试 schema，一套跑 Go 迁移，
// 一套跑 docs/db 脚本，然后比对两边的表名集合与索引名集合。
// 覆盖面：全部 17 张表 + 全部显式/隐式索引，而不是抽样几列。
// 抽样断言（4 列 + 2 个唯一约束）见本文件其它用例。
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

	migTables := tableNames(t, migPool)
	docsTables := tableNames(t, docsPool)
	for name := range migTables {
		if !docsTables[name] {
			t.Errorf("升级脚本缺少 Go 迁移中的表 %s", name)
		}
	}
	for name := range docsTables {
		if !migTables[name] {
			t.Errorf("升级脚本多出 Go 迁移中没有的表 %s", name)
		}
	}

	migIndexes := indexNames(t, migPool)
	docsIndexes := indexNames(t, docsPool)
	for name := range migIndexes {
		if !docsIndexes[name] {
			t.Errorf("升级脚本缺少 Go 迁移中的索引 %s", name)
		}
	}
	for name := range docsIndexes {
		if !migIndexes[name] {
			t.Errorf("升级脚本多出 Go 迁移中没有的索引 %s", name)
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
		"users", "vulnerabilities", "vulnerability_sources", "affected_products", "product_aliases",
		"sync_state", "sync_runs", "embedding_jobs", "system_settings", "export_templates",
	} {
		if !tableNames(t, pool)[name] {
			t.Errorf("升级脚本 + 迁移之后缺少表 %s", name)
		}
	}

	// 迁移记录应已被补记。
	var applied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatalf("统计 schema_migrations 失败：%v", err)
	}
	if applied != 3 {
		t.Errorf("schema_migrations 应有 3 条记录，实际 %d", applied)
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
