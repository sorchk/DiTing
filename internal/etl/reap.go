package etl

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// interruptedRunError 是「同步被中断」时写进库里的统一说明。
//
// 触发场景：进程被 kill / 断电 / 容器被杀。一轮同步的收尾逻辑
// （finishRun / failRun）来不及执行，sync_runs 里那行会永远停在 'running'，
// sync_state.last_status 也会永远停在 'running'——运维界面于是显示「同步中」，
// 手动触发还会被 409 挡住。
const interruptedRunError = "同步被中断（进程退出），未正常收尾"

// lockProbeTimeout 是探测「某来源是否正在被同步」的等待上限。
//
// 探测要向数据库要一条连接。连接池满时不该无限期阻塞界面请求，
// 超时后按「可能正在跑」处理（保守：宁可显示运行中，也不误判为空闲导致重复同步）。
const lockProbeTimeout = 3 * time.Second

// SourceLockHeld 报告某个来源当前是否有活跃会话持有同步锁。
//
// 判定口径是「锁」而不是「数据库里的 running 行」：
//   - 锁是跨实例的，多实例部署时另一个进程正在同步 → 它的会话持锁 → 这里返回 true；
//   - 上一个进程被杀后锁随会话释放，但 sync_runs 里的 running 行还在（僵尸行）→
//     这里返回 false，调用方据此知道「没有人在跑，只是残留记录」。
//
// 这正是区分「真的在同步」与「卡在状态值」的依据。
func SourceLockHeld(ctx context.Context, pool *pgxpool.Pool, source string) (bool, error) {
	if pool == nil {
		return false, fmt.Errorf("未配置数据库连接池")
	}

	probeCtx, cancel := context.WithTimeout(ctx, lockProbeTimeout)
	defer cancel()

	release, locked, err := tryAdvisoryLock(probeCtx, pool, advisoryLockKey(source))
	if err != nil {
		return false, err
	}
	if locked {
		// 我们自己拿到了锁 → 探测之前没有任何会话持有它 → 没人正在同步。
		release()
		return false, nil
	}
	// 拿不到锁：锁被别的会话持有 → 有人在同步。
	return true, nil
}

// ReapInterruptedRuns 收尾被中断的同步运行（启动自愈）。
//
// before 是「判定陈旧」的截止时刻：只有 started_at 早于它的 running 行才会被收尾。
// 启动时传入进程启动时刻即可——本次进程自己刚开始的运行不会被误伤，
// 另一个实例正在跑的运行要么 started_at 更晚，要么被锁探测挡下。
//
// 收尾动作：
//   - sync_runs：把残留的 running 行标记为 failed，并补上 finished_at 与原因；
//   - sync_state：把卡在 'running' 的 last_status 改成 'failed'。
//     last_error 保留原有的失败原因（没有才写中断说明），避免覆盖掉
//     真正有用的错误信息（例如 NVD 的超时）。
//
// 跨实例安全：收尾在持有该来源 advisory lock 的同一条连接上完成。
// 拿不到锁说明别的实例正在同步这个源，直接跳过——绝不把别人正在跑的
// 同步误判为中断。
//
// 返回被收尾的来源列表；单个来源失败不影响其它来源，错误汇总返回。
func ReapInterruptedRuns(ctx context.Context, pool *pgxpool.Pool, before time.Time) ([]string, error) {
	if pool == nil {
		return nil, fmt.Errorf("未配置数据库连接池")
	}

	rows, err := pool.Query(ctx, `
		SELECT DISTINCT source
		  FROM sync_runs
		 WHERE status = 'running'
		   AND started_at < $1`, before)
	if err != nil {
		return nil, fmt.Errorf("查询中断的同步记录失败：%w", err)
	}
	var sources []string
	for rows.Next() {
		var source string
		if err := rows.Scan(&source); err != nil {
			rows.Close()
			return nil, fmt.Errorf("查询中断的同步记录失败：%w", err)
		}
		sources = append(sources, source)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("查询中断的同步记录失败：%w", err)
	}
	if len(sources) == 0 {
		return nil, nil
	}

	var reaped []string
	var errs []error
	for _, source := range sources {
		ok, err := reapSource(ctx, pool, source, before)
		if err != nil {
			errs = append(errs, fmt.Errorf("来源 %s 收尾中断记录失败：%w", source, err))
			continue
		}
		if ok {
			reaped = append(reaped, source)
		}
	}
	return reaped, errors.Join(errs...)
}

// reapSource 在持有该来源同步锁的前提下，收尾它的中断记录。
//
// 返回 true 表示确实收尾了（原本有陈旧的 running 行）。
func reapSource(ctx context.Context, pool *pgxpool.Pool, source string, before time.Time) (bool, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("获取数据库连接失败：%w", err)
	}
	defer conn.Release()

	key := advisoryLockKey(source)
	var got bool
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, key).Scan(&got); err != nil {
		return false, fmt.Errorf("申请同步锁失败：%w", err)
	}
	if !got {
		// 别的实例正在同步这个源：它不是僵尸行，不要动。
		return false, nil
	}
	defer func() {
		unlockCtx := context.WithoutCancel(ctx)
		if _, unlockErr := conn.Exec(unlockCtx,
			`SELECT pg_advisory_unlock(hashtext($1)::bigint)`, key); unlockErr != nil {
			// 解锁失败就销毁连接：绝不能让它带着锁回到池里。
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	const markRuns = `
		UPDATE sync_runs
		   SET finished_at = NOW(),
		       status = 'failed',
		       error = $2
		 WHERE source = $1
		   AND status = 'running'
		   AND started_at < $3`
	tag, err := conn.Exec(ctx, markRuns, source, interruptedRunError, before)
	if err != nil {
		return false, fmt.Errorf("收尾中断的同步记录失败：%w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}

	const markState = `
		UPDATE sync_state
		   SET last_status = 'failed',
		       last_error = COALESCE(NULLIF(last_error, ''), $2)
		 WHERE source = $1
		   AND last_status = 'running'`
	if _, err := conn.Exec(ctx, markState, source, interruptedRunError); err != nil {
		return false, fmt.Errorf("更新同步状态失败：%w", err)
	}
	return true, nil
}
