// Package testsupport 提供测试用的公共夹具。
//
// 目前只有 PostgreSQL 夹具：NewTestDB 为每个测试在应用库「diting」内建立一个
// 独立的 schema（diting_test_<pid>_<unixnano>），测试结束后自动删除该 schema。
//
// 为什么用独立 schema 而不是独立数据库：
// 本项目使用项目自有的 PostgreSQL 实例（地址写在部署环境的 .env 里，不在仓库中固定），
// 账号 diting 没有 CREATEDB 权限，无法创建/删除独立数据库，
// 因此改为在同一个库里用独立 schema 做隔离。
//
// 已知风险（务必遵守）：
// 测试连接的 search_path 是 "<测试 schema>, public"。public 必须在 search_path 里，
// 否则解析不到 pg_trgm / vector 这类安装在 public 的扩展对象与函数。
// 但这也意味着：测试代码里如果把表名拼错或写全限定名落到了 public，
// 就会静默命中 public 里的真实表，测试「通过」却读写了应用数据。
// 因此约定：
//   - 测试代码一律使用不带 schema 前缀的表名，让它落在测试 schema 里；
//   - 测试代码禁止硬编码 "public." 这样的前缀；
//   - 测试禁止使用 public 中存在的表。
//
// 扩展处理：
//   - pg_trgm 是 trusted 扩展且一个数据库只能装一份，因此统一装在 public；
//     夹具里用 CREATE EXTENSION IF NOT EXISTS 幂等安装（用户已批准）。
//   - vector 扩展需要超级用户安装，diting 账号装不了；
//     需要用到它的测试应先调用 RequireVector(t)，扩展缺失时跳过而不是失败。
package testsupport

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// testDatabaseURLEnv 是测试专用的连接串环境变量名，优先级最高。
	testDatabaseURLEnv = "DITING_TEST_DATABASE_URL"

	// databaseURLEnv 是通用连接串环境变量名。
	databaseURLEnv = "DATABASE_URL"
)

// trigramExtension 是装在 public 的模糊匹配扩展名。
const trigramExtension = "pg_trgm"

// vectorExtension 是向量检索扩展名，需要超级用户安装。
const vectorExtension = "vector"

// testDatabaseURL 按优先级解析测试用的数据库连接串。
//
// DITING_TEST_DATABASE_URL 优先，其次 DATABASE_URL。两者都没有时返回空串，
// 由调用方跳过测试——连接串（含口令）只从环境变量读取，代码与仓库里不留明文口令。
func testDatabaseURL() string {
	for _, key := range []string{testDatabaseURLEnv, databaseURLEnv} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

// skipWithoutDatabaseURL 在没有配置数据库连接串时跳过测试。
func skipWithoutDatabaseURL(t *testing.T) {
	t.Helper()
	t.Skip("需要 PostgreSQL：请设置 DATABASE_URL 或 DITING_TEST_DATABASE_URL（仓库本地 .env 已提供，make test 会自动加载）")
}

// NewTestDBWithSchema 建立测试连接池，并返回测试 schema 名。
//
// 供需要「按连接串」打开连接的测试使用（例如 CLI 子命令从环境变量读连接串）：
// 调用方可以把 schema 拼进连接串的 search_path 参数，得到指向同一测试 schema 的连接串。
func NewTestDBWithSchema(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	return newTestDB(t, true)
}

// NewTestDB 建立一个只属于本次测试的 PostgreSQL 连接池（独立 schema）。
//
// 行为：
//   - 连接串取 DITING_TEST_DATABASE_URL / DATABASE_URL，两者都没有则跳过测试；
//   - 在目标库里创建独立 schema `diting_test_<pid>_<unixnano>`；
//   - 连接池的 search_path 设为 "<测试 schema>, public"；
//   - 在 public 幂等安装 pg_trgm（trusted 扩展，用户已批准）；
//   - 测试结束后先关闭连接池，再 DROP SCHEMA IF EXISTS <schema> CASCADE；
//   - 连不上数据库或建 schema 失败时跳过测试（t.Skip），而不是让整个测试包失败。
//
// 返回的连接池指向测试 schema：迁移与测试代码里不带前缀的表名都落在这里。
func NewTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, _ := newTestDB(t, false)
	return pool
}

// newTestDB 是 NewTestDB 与 NewTestDBWithSchema 的共同实现。
func newTestDB(t *testing.T, withSchema bool) (*pgxpool.Pool, string) {
	t.Helper()

	ctx := context.Background()
	dsn := testDatabaseURL()
	if dsn == "" {
		skipWithoutDatabaseURL(t)
	}

	base, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Skipf("需要 PostgreSQL：解析连接串失败：%v", err)
	}
	if base.ConnConfig.Database == "" {
		t.Skip("需要 PostgreSQL：连接串中没有数据库名")
	}

	schema := testSchemaName()

	// 管理连接：只用于建/删 schema 与安装扩展，不带 search_path 改写。
	adminConn, err := pgx.ConnectConfig(ctx, base.ConnConfig)
	if err != nil {
		t.Skipf("需要 PostgreSQL：连接数据库失败：%v", err)
	}

	createStmt := "CREATE SCHEMA IF NOT EXISTS " + pgx.Identifier{schema}.Sanitize()
	if _, err := adminConn.Exec(ctx, createStmt); err != nil {
		_ = adminConn.Close(ctx)
		t.Skipf("需要 PostgreSQL：创建测试 schema %s 失败：%v", schema, err)
	}

	// pg_trgm 是 trusted 扩展且一个库只能装一份，统一装在 public。
	// 用 IF NOT EXISTS 保证幂等：已装过则直接跳过。
	extStmt := "CREATE EXTENSION IF NOT EXISTS " + pgx.Identifier{trigramExtension}.Sanitize() + " WITH SCHEMA public"
	if _, err := adminConn.Exec(ctx, extStmt); err != nil {
		dropTestSchema(t, ctx, adminConn, schema)
		_ = adminConn.Close(ctx)
		t.Skipf("需要 PostgreSQL：创建扩展 %s 失败：%v", trigramExtension, err)
	}

	// 测试连接池：search_path 指向测试 schema，public 排在其后。
	testCfg := base.Copy()
	testCfg.ConnConfig.RuntimeParams["search_path"] = pgx.Identifier{schema}.Sanitize() + ", public"
	pool, err := pgxpool.NewWithConfig(ctx, testCfg)
	if err != nil {
		dropTestSchema(t, ctx, adminConn, schema)
		_ = adminConn.Close(ctx)
		t.Skipf("需要 PostgreSQL：创建测试连接池失败：%v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		dropTestSchema(t, ctx, adminConn, schema)
		_ = adminConn.Close(ctx)
		t.Skipf("需要 PostgreSQL：连接测试 schema %s 失败：%v", schema, err)
	}

	t.Cleanup(func() {
		// 先关闭连接池，再删 schema：库内有活动连接时 DROP SCHEMA CASCADE 会失败。
		pool.Close()
		dropTestSchema(t, ctx, adminConn, schema)
		_ = adminConn.Close(ctx)
	})

	if withSchema {
		return pool, schema
	}
	return pool, schema
}

// DSNForSchema 返回指向指定测试 schema 的连接串。
//
// 用于「按连接串打开连接」的测试（例如 CLI 子命令从环境变量读 DATABASE_URL）：
// 在原连接串上追加 search_path 参数，语义与 NewTestDB 的连接池一致。
func DSNForSchema(t *testing.T, schema string) string {
	t.Helper()

	dsn := testDatabaseURL()
	if dsn == "" {
		skipWithoutDatabaseURL(t)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Skipf("需要 PostgreSQL：解析连接串失败：%v", err)
	}
	q := u.Query()
	q.Set("search_path", schema+",public")
	u.RawQuery = q.Encode()
	return u.String()
}

// RequireVector 检查目标库里是否已安装 vector 扩展。
//
// vector 需要超级用户才能安装，diting 账号装不了；由用户在 M2 之前手动安装。
// 扩展不存在时跳过当前测试（t.Skip），而不是让测试失败。
func RequireVector(t *testing.T) {
	t.Helper()

	ctx := context.Background()
	dsn := testDatabaseURL()
	if dsn == "" {
		skipWithoutDatabaseURL(t)
	}

	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Skipf("需要 PostgreSQL：解析连接串失败：%v", err)
	}

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Skipf("需要 PostgreSQL：连接数据库失败：%v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	var exists bool
	const q = `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = $1)`
	if err := conn.QueryRow(ctx, q, vectorExtension).Scan(&exists); err != nil {
		t.Skipf("需要 PostgreSQL：查询扩展 %s 失败：%v", vectorExtension, err)
	}
	if !exists {
		t.Skipf("需要 %s 扩展：请由超级用户执行 CREATE EXTENSION %s", vectorExtension, vectorExtension)
	}
}

// dropTestSchema 删除测试 schema。
//
// 失败只记录日志不中断测试：清理失败不应把测试结果从 PASS 变成 FAIL。
func dropTestSchema(t *testing.T, ctx context.Context, conn *pgx.Conn, schema string) {
	t.Helper()
	stmt := "DROP SCHEMA IF EXISTS " + pgx.Identifier{schema}.Sanitize() + " CASCADE"
	if _, err := conn.Exec(ctx, stmt); err != nil {
		t.Logf("删除测试 schema %s 失败：%v", schema, err)
	}
}

// testSchemaName 生成唯一的测试 schema 名：进程号 + 纳秒时间戳。
func testSchemaName() string {
	return fmt.Sprintf("diting_test_%d_%d", os.Getpid(), time.Now().UnixNano())
}
