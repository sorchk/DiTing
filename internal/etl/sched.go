package etl

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// AdapterFactory 在每一轮同步开始时按当前运行设置构造适配器集合。
//
// 之所以每轮重建而不是启动时建一次：同步间隔、User-Agent、抓取代理都支持
// 运行时调整（设计 §6.8 / §10），改动应在下一个调度周期生效，不必重启进程。
type AdapterFactory func(ctx context.Context) ([]Adapter, error)

// SchedulerOptions 是调度器参数。
type SchedulerOptions struct {
	// Interval 返回本轮之后应等待的时长。每轮调用一次，因此可以直接读运行时设置。
	// 为空时使用 24 小时。
	Interval func(ctx context.Context) time.Duration
	// Jitter 是启动时与每轮之后的随机抖动上限，用于多实例错峰。<=0 表示不抖动。
	Jitter time.Duration
	// Logf 输出调度日志；为空时丢弃。
	Logf func(format string, args ...any)
}

// defaultSchedulerInterval 是未提供 Interval 时的兜底间隔。
const defaultSchedulerInterval = 24 * time.Hour

// advisoryLockNamespace 是 advisory lock 的键前缀。
//
// 加上前缀是为了避免与库里其它用途的 advisory lock（例如迁移执行器的锁）撞键。
const advisoryLockNamespace = "diting:etl:"

// Scheduler 是进程内 ETL 调度器（设计 §4.8 / §10）。
//
// 用 PostgreSQL advisory lock 保证「同一个源同一时刻只有一个同步在跑」：
// 多实例部署或手动触发与定时触发重叠时，拿不到锁的那一次直接跳过，
// 不会出现两个进程同时写同一个游标。
type Scheduler struct {
	pool    *pgxpool.Pool
	factory AdapterFactory
	opts    SchedulerOptions
	rand    *rand.Rand
}

// NewScheduler 创建调度器。
func NewScheduler(pool *pgxpool.Pool, factory AdapterFactory, opts SchedulerOptions) *Scheduler {
	return &Scheduler{
		pool:    pool,
		factory: factory,
		opts:    opts,
		rand:    rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// SourceOutcome 是单个来源在一轮调度中的结果。
type SourceOutcome struct {
	// Source 是来源标识。
	Source string
	// Result 是本次同步的统计。
	Result Result
	// Err 是本次同步的错误（单条入库失败不计入，只计入 Result.Failed）。
	Err error
	// Skipped 表示该源被其它进程的 advisory lock 挡住，本轮跳过。
	Skipped bool
}

// Run 阻塞直到 ctx 取消：先抖动用，再按 Interval 循环执行。
//
// 启动时不立即同步：全量首次导入量很大（cvelistV5 约 35 万条），
// 立即开跑会让刚部署的实例在启动瞬间打满上游带宽与数据库 IO，
// 因此先按抖动错峰再进第一轮。
func (s *Scheduler) Run(ctx context.Context) {
	for {
		wait := s.interval(ctx) + s.jitter()
		s.logf("ETL 调度：%s 后开始下一轮同步", wait.Round(time.Second))
		if !sleepCtx(ctx, wait) {
			return
		}
		outcomes := s.RunOnce(ctx)
		for _, o := range outcomes {
			switch {
			case o.Skipped:
				s.logf("ETL 调度：%s 被其它进程的同步占用，本轮跳过", o.Source)
			case o.Err != nil:
				s.logf("ETL 调度：%s 同步失败：%v", o.Source, o.Err)
			default:
				s.logf("ETL 调度：%s 同步完成（抓取 %d / 入库 %d / 失败 %d）",
					o.Source, o.Result.Fetched, o.Result.Upserted, o.Result.Failed)
			}
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// RunOnce 执行一轮同步：逐个来源尝试 advisory lock，拿不到就跳过。
//
// 单个来源失败不影响其余来源（设计 §10：任一适配器错误跳过该源，不阻塞其它源）。
func (s *Scheduler) RunOnce(ctx context.Context) []SourceOutcome {
	adapters, err := s.factory(ctx)
	if err != nil {
		s.logf("ETL 调度：构造适配器失败：%v", err)
		return nil
	}
	if len(adapters) == 0 {
		s.logf("ETL 调度：没有启用任何来源")
		return nil
	}

	pipeline := NewPipeline(s.pool, adapters)
	outcomes := make([]SourceOutcome, 0, len(adapters))
	for _, adapter := range adapters {
		source := adapter.Name()
		if ctx.Err() != nil {
			return outcomes
		}

		release, locked, err := s.tryLock(ctx, source)
		if err != nil {
			outcomes = append(outcomes, SourceOutcome{Source: source, Err: err})
			continue
		}
		if !locked {
			outcomes = append(outcomes, SourceOutcome{Source: source, Skipped: true})
			continue
		}

		res, runErr := pipeline.Run(ctx, source)
		release()
		outcomes = append(outcomes, SourceOutcome{Source: source, Result: res, Err: runErr})
	}
	return outcomes
}

// RunSource 立即同步单个来源（运维界面手动触发）。
//
// 与 RunOnce 走同一套路径：同样的适配器工厂、同样的 advisory lock、同样的管线，
// 只是范围限定在一个来源上。这样「手动触发」与「定时同步」不会走出两套行为。
//
// 拿不到锁时返回 Skipped=true 且不报错：说明另一个进程（或另一轮调度）
// 正在同步这个来源，跳过是正确行为，不是失败。
func (s *Scheduler) RunSource(ctx context.Context, source string) SourceOutcome {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return SourceOutcome{Err: fmt.Errorf("来源不能为空")}
	}

	adapters, err := s.factory(ctx)
	if err != nil {
		return SourceOutcome{Source: source, Err: fmt.Errorf("构造适配器失败：%w", err)}
	}

	var target Adapter
	for _, adapter := range adapters {
		if strings.EqualFold(adapter.Name(), source) {
			target = adapter
			break
		}
	}
	if target == nil {
		return SourceOutcome{Source: source, Err: fmt.Errorf("来源 %q 未启用或不受支持", source)}
	}

	release, locked, err := s.tryLock(ctx, source)
	if err != nil {
		return SourceOutcome{Source: source, Err: err}
	}
	if !locked {
		return SourceOutcome{Source: source, Skipped: true}
	}
	defer release()

	pipeline := NewPipeline(s.pool, []Adapter{target})
	res, runErr := pipeline.Run(ctx, source)
	return SourceOutcome{Source: source, Result: res, Err: runErr}
}

// tryLock 尝试获取某个来源的 advisory lock。
//
// 锁是会话级的，因此必须固定在同一条连接上：拿到连接 → 上锁 → 用完后在同一条
// 连接上解锁，最后才把连接还给池子。解锁失败时直接销毁该连接，避免一条仍持有
// 锁的连接回到池里，把后续所有同步都堵死。
func (s *Scheduler) tryLock(ctx context.Context, source string) (release func(), locked bool, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("获取数据库连接失败：%w", err)
	}

	var got bool
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`,
		advisoryLockNamespace+source).Scan(&got); err != nil {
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
			`SELECT pg_advisory_unlock(hashtext($1)::bigint)`,
			advisoryLockNamespace+source); unlockErr != nil {
			// 解锁失败就把连接直接销毁（底层会话关闭时锁自然释放），
			// 绝不能让它带着锁回到池子里。
			_ = conn.Conn().Close(unlockCtx)
			return
		}
		conn.Release()
	}, true, nil
}

// interval 返回本轮之后的等待时长。
func (s *Scheduler) interval(ctx context.Context) time.Duration {
	if s.opts.Interval == nil {
		return defaultSchedulerInterval
	}
	if d := s.opts.Interval(ctx); d > 0 {
		return d
	}
	return defaultSchedulerInterval
}

// jitter 返回本次随机抖动。
func (s *Scheduler) jitter() time.Duration {
	if s.opts.Jitter <= 0 {
		return 0
	}
	return time.Duration(s.rand.Int63n(int64(s.opts.Jitter)))
}

// logf 输出调度日志。
func (s *Scheduler) logf(format string, args ...any) {
	if s.opts.Logf != nil {
		s.opts.Logf(format, args...)
	}
}

// sleepCtx 等待 d 或 ctx 取消；ctx 先取消时返回 false。
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
