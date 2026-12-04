// Package testsupport 提供测试用的公共夹具。
//
// 目前只有 PostgreSQL 夹具：NewTestDB 为每个测试建立独立的 schema，
// 并把该 schema 置于连接的 search_path 首位，测试结束后自动删除，
// 避免测试污染部署库的 public schema。
package testsupport

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// defaultDatabaseURL 是本地开发用 PostgreSQL 的默认连接串。
// 测试可通过环境变量 DATABASE_URL 指向其他实例。
const defaultDatabaseURL = "postgres://tianshu:tianshu@127.0.0.1:5432/tianshu"

// NewTestDB 建立一个只属于本次测试的 PostgreSQL 连接池。
//
// 行为：
//   - 连接串取环境变量 DATABASE_URL，缺省为 defaultDatabaseURL；
//   - 连不上数据库时跳过测试（t.Skip），而不是让整个测试包失败；
//   - 新建独立 schema `tianshu_test_<pid>_<unixnano>`，并把连接的 search_path
//     设置为 `<schema>, public`：扩展（vector、pg_trgm）安装在 public，
//     必须保留在 search_path 中；
//   - 测试结束后 DROP SCHEMA ... CASCADE 并关闭连接池。
//
// 返回的连接池已可直接用于查询：连接上的 search_path 已指向测试 schema，
// 不会读写部署库的 public schema 中的表。
func NewTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = defaultDatabaseURL
	}
	schema := testSchemaName()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Skipf("需要 PostgreSQL：解析连接串失败：%v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		// search_path 首位是测试 schema，public 保留以使用已安装的扩展。
		_, err := conn.Exec(ctx, "SET search_path TO "+pgx.Identifier{schema}.Sanitize()+", public")
		return err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Skipf("需要 PostgreSQL：创建连接池失败：%v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skipf("需要 PostgreSQL：连接失败：%v", err)
	}

	if _, err := pool.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		pool.Close()
		t.Skipf("需要 PostgreSQL：创建测试 schema 失败：%v", err)
	}

	t.Cleanup(func() {
		// 删除 schema 时用 CASCADE 一并清掉其中的表与索引。
		if _, err := pool.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Logf("删除测试 schema %s 失败：%v", schema, err)
		}
		pool.Close()
	})

	return pool
}

// testSchemaName 生成唯一的测试 schema 名：进程号 + 纳秒时间戳。
func testSchemaName() string {
	return fmt.Sprintf("tianshu_test_%d_%d", os.Getpid(), time.Now().UnixNano())
}
