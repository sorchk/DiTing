package etl

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// advisoryLockNamespace 是 advisory lock 的键前缀。
//
// 加上前缀是为了避免与库里其它用途的 advisory lock（例如迁移执行器的锁）撞键。
const advisoryLockNamespace = "diting:etl:"

// advisoryLockKey 返回某个来源的 advisory lock 键。
//
// 键里带来源名，因此不同来源互不干扰；同一个来源在所有实例上是同一个键，
// 这正是多实例部署时"同一时刻只有一个进程在同步这个源"的基础。
func advisoryLockKey(source string) string {
	return advisoryLockNamespace + strings.ToLower(strings.TrimSpace(source))
}

// tryAdvisoryLock 尝试获取某个键的会话级 advisory lock。
//
// 锁是会话级的，因此必须固定在同一条连接上：拿到连接 → 上锁 → 用完后在同一条
// 连接上解锁，最后才把连接还给池子。解锁失败时直接销毁该连接，避免一条仍持有
// 锁的连接回到池里，把后续所有同步都堵死。
//
// 返回值：
//   - release：解锁并归还连接的函数；拿到锁时必须调用，拿不到锁时是个空函数；
//   - locked：是否真的拿到了锁；
//   - err：申请锁过程中的错误（此时锁的状态未定义，调用方不应继续使用）。
func tryAdvisoryLock(ctx context.Context, pool *pgxpool.Pool, key string) (release func(), locked bool, err error) {
	if pool == nil {
		return nil, false, fmt.Errorf("未配置数据库连接池")
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("获取数据库连接失败：%w", err)
	}

	var got bool
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, key).Scan(&got); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("申请同步锁失败：%w", err)
	}
	if !got {
		conn.Release()
		return func() {}, false, nil
	}

	return func() {
		// 用独立上下文解锁：ctx 已取消时也必须把锁还回去。
		unlockCtx := context.WithoutCancel(ctx)
		if _, unlockErr := conn.Exec(unlockCtx,
			`SELECT pg_advisory_unlock(hashtext($1)::bigint)`, key); unlockErr != nil {
			// 解锁失败就把连接直接销毁（底层会话关闭时锁自然释放），
			// 绝不能让它带着锁回到池子里。
			_ = conn.Conn().Close(unlockCtx)
			return
		}
		conn.Release()
	}, true, nil
}
