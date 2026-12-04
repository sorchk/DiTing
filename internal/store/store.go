// Package store 负责天枢的数据库连接与迁移执行。
//
// 本包只提供两件事：建立 pgxpool 连接（Open）与执行顺序 SQL 迁移（Migrate）。
// 业务查询与事务辅助在后续任务中补充。
package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// defaultMaxConns 是连接池的最大连接数。
//
// 设计文档 §5 的规模基线是十几人并发，10 条连接足够且不会压垮本地 PostgreSQL。
const defaultMaxConns = 10

// Open 建立 PostgreSQL 连接池，并 ping 一次确认确实连通。
//
// 连接失败时返回 nil 与错误，已建立的连接池会被关闭，避免泄漏连接。
func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("解析数据库连接串失败：%w", err)
	}
	cfg.MaxConns = defaultMaxConns

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("创建数据库连接池失败：%w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("连接数据库失败：%w", err)
	}
	return pool, nil
}
