// Package testsupport 提供测试用的公共夹具。
//
// 目前只有 PostgreSQL 夹具：NewTestDB 为每个测试建立一个独立的数据库，
// 测试结束后自动删除，绝不读写部署库（public schema）中的表。
//
// 为什么用独立数据库而不是独立 schema：
// 扩展（vector、pg_trgm）安装在 public schema 里，若测试 schema 的
// search_path 必须包含 public 才能解析扩展类型，那么拼错的表名会静默落到
// 部署库的真实表上——测试通过但污染了生产数据。独立数据库彻底切断了这种可能。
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

const (
	// defaultDatabaseURL 是本地开发用 PostgreSQL 的默认连接串。
	// 测试可通过环境变量 DATABASE_URL 指向其他实例。
	defaultDatabaseURL = "postgres://tianshu:tianshu@127.0.0.1:5432/tianshu"

	// maintenanceDatabase 是维护库名：创建/删除测试数据库必须在库里执行，
	// 不能在被删除的库本身里执行。
	maintenanceDatabase = "postgres"
)

// testExtensions 是测试库需要安装的扩展。vector 与 pg_trgm 的对象都建在
// public schema 中（与部署库保持一致）。
var testExtensions = []string{"vector", "pg_trgm"}

// NewTestDB 建立一个只属于本次测试的 PostgreSQL 连接池（独立数据库）。
//
// 行为：
//   - 连接串取环境变量 DATABASE_URL，缺省为 defaultDatabaseURL；
//   - 用维护库（postgres）连接执行 `DROP DATABASE IF EXISTS` + `CREATE DATABASE`，
//     数据库名为 `tianshu_test_<pid>_<unixnano>`；
//   - 在测试库中安装 vector、pg_trgm 扩展；
//   - 测试结束后关闭连接池并删除测试数据库；
//   - 连不上数据库或建库失败时跳过测试（t.Skip），而不是让整个测试包失败。
//
// 返回的连接池指向测试库，测试库的 search_path 是默认的 public，
// 其中只有本次迁移建的表。
func NewTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = defaultDatabaseURL
	}

	base, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Skipf("需要 PostgreSQL：解析连接串失败：%v", err)
	}
	if base.ConnConfig.Database == "" {
		t.Skip("需要 PostgreSQL：连接串中没有数据库名")
	}

	dbName := testDatabaseName()

	// 维护库连接：用于创建与删除测试数据库。
	maintCfg := base.Copy()
	maintCfg.ConnConfig.Database = maintenanceDatabase
	maintPool, err := pgxpool.NewWithConfig(ctx, maintCfg)
	if err != nil {
		t.Skipf("需要 PostgreSQL：创建维护库连接池失败：%v", err)
	}
	if err := maintPool.Ping(ctx); err != nil {
		maintPool.Close()
		t.Skipf("需要 PostgreSQL：连接维护库失败：%v", err)
	}

	dropTestDatabase(t, maintPool, dbName)
	if _, err := maintPool.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		maintPool.Close()
		t.Skipf("需要 PostgreSQL：创建测试数据库 %s 失败：%v", dbName, err)
	}

	// 测试库连接池：search_path 保持默认的 public。
	testCfg := base.Copy()
	testCfg.ConnConfig.Database = dbName
	pool, err := pgxpool.NewWithConfig(ctx, testCfg)
	if err != nil {
		dropTestDatabase(t, maintPool, dbName)
		maintPool.Close()
		t.Skipf("需要 PostgreSQL：创建测试库连接池失败：%v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		dropTestDatabase(t, maintPool, dbName)
		maintPool.Close()
		t.Skipf("需要 PostgreSQL：连接测试数据库 %s 失败：%v", dbName, err)
	}

	for _, ext := range testExtensions {
		stmt := "CREATE EXTENSION IF NOT EXISTS " + pgx.Identifier{ext}.Sanitize() + " WITH SCHEMA public"
		if _, err := pool.Exec(ctx, stmt); err != nil {
			pool.Close()
			dropTestDatabase(t, maintPool, dbName)
			maintPool.Close()
			t.Skipf("需要 PostgreSQL：在测试数据库中创建扩展 %s 失败：%v", ext, err)
		}
	}

	t.Cleanup(func() {
		// 先关闭连接池，再删除数据库：库内有活动连接时 DROP DATABASE 会失败。
		pool.Close()
		if _, err := maintPool.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()); err != nil {
			t.Logf("删除测试数据库 %s 失败：%v", dbName, err)
		}
		maintPool.Close()
	})

	return pool
}

// dropTestDatabase 删除可能残留的同名测试数据库。
//
// 测试库名含进程号与纳秒时间戳，正常不会重名；但上一次运行若异常退出，
// 可能留下同名库，这里先删再建，避免 CREATE DATABASE 失败。
func dropTestDatabase(t *testing.T, maintPool *pgxpool.Pool, dbName string) {
	t.Helper()
	if _, err := maintPool.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		t.Skipf("需要 PostgreSQL：清理测试数据库 %s 失败：%v", dbName, err)
	}
}

// testDatabaseName 生成唯一的测试数据库名：进程号 + 纳秒时间戳。
func testDatabaseName() string {
	return fmt.Sprintf("tianshu_test_%d_%d", os.Getpid(), time.Now().UnixNano())
}
