// 本文件实现服务进程内的常驻向量消费者（自动回填）。
//
// 背景：回填原本只有 `diting embedding backfill` 一条手工命令，
// ETL 同步入库后新漏洞排在 embedding_jobs 里没人消费——
// 管理员不记得跑命令，向量就一直缺着，语义检索长期处于降级态。
// 这里把同一套 worker 变成服务内的常驻消费者：进程起来就把待办消化掉，
// 队列语义、重试上限与失败处理仍只有 internal/vector 一处口径。
//
// 消费范围只限「已经排在队列里的待办」：
// 服务启动不会把所有还没向量的漏洞批量入队（那是 backfill 命令的职责，
// 全量入队会一次性打爆向量服务），只会接手队列里已有的 pending 任务。
package vector

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 默认参数。
const (
	// defaultConsumerWorkers 是默认并发消费数。
	//
	// 4 是实测的甜点：再往上向量服务（尤其是本地 GPU 部署）吞吐不再线性提升，
	// 却会把请求队列堆得更长。
	defaultConsumerWorkers = 4
	// defaultConsumerIdleInterval 是队列无进展时的轮询间隔。
	//
	// 队列空时不必忙转；但失败的行会带退避时间回到队列，
	// 间隔太短会让服务在空转时反复打库。
	defaultConsumerIdleInterval = 5 * time.Second
	// defaultConsumerBackoff 是失败重试的退避时长（与 backfill 命令默认一致）。
	defaultConsumerBackoff = 10 * time.Second
	// progressLogInterval 是进度日志的最小输出间隔。
	progressLogInterval = 30 * time.Second
	// progressLogStep 是进度日志的输出步长（累计完成多少条就再打一条）。
	progressLogStep = 1000
)

// ConsumerOptions 是常驻消费者的参数。
type ConsumerOptions struct {
	// Workers 是并发消费数，<=0 时取 4。
	Workers int
	// BatchSize 是单个 worker 每轮取任务条数，<=0 时取 32。
	BatchSize int
	// MaxAttempts 是单条失败的重试上限，<=0 时取 3。
	MaxAttempts int
	// RetryBackoff 是失败重试的退避时长，<=0 时取 10s。
	RetryBackoff time.Duration
	// IdleInterval 是本轮无进展时的等待时长，<=0 时取 5s。
	IdleInterval time.Duration
	// Logf 是日志输出，为空时不打日志。
	Logf func(format string, args ...any)
}

// Consumer 是常驻的向量待办消费者。
type Consumer struct {
	pool     *pgxpool.Pool
	embedder Embedder
	opts     ConsumerOptions

	// total 累计统计（只在 Run 的 goroutine 里读写，无需加锁）。
	total Stats
	// lastLogAt 是上一次打进度日志的时刻。
	lastLogAt time.Time
	// nextLogAt 是下次打进度日志的累计完成条数门槛。
	nextLogAt int
}

// NewConsumer 构造常驻消费者。
func NewConsumer(pool *pgxpool.Pool, embedder Embedder, opts ConsumerOptions) *Consumer {
	if opts.Workers <= 0 {
		opts.Workers = defaultConsumerWorkers
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultBatchSize
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	if opts.RetryBackoff <= 0 {
		opts.RetryBackoff = defaultConsumerBackoff
	}
	if opts.IdleInterval <= 0 {
		opts.IdleInterval = defaultConsumerIdleInterval
	}
	return &Consumer{pool: pool, embedder: embedder, opts: opts}
}

// Run 常驻消费待办队列，直到 ctx 被取消。
//
// 循环规则：
//   - 本轮有进展（完成/失败/重试/跳过任一非零）就立刻接着下一轮；
//   - 本轮毫无进展说明队列已空、或剩下的行都在退避等待中：等 IdleInterval 再看；
//   - 出错时同样退避，避免数据库或向量服务故障时把 CPU 和日志打爆。
//
// ctx 取消后立刻返回，正在进行的一批由调用方决定如何收尾
// （已完成批次都已写库，重启后会从剩余队列继续）。
func (c *Consumer) Run(ctx context.Context) {
	if c == nil || c.pool == nil || c.embedder == nil {
		return
	}
	c.logf("向量回填：自动消费已启动（并发 %d / 每批 %d 条）", c.opts.Workers, c.opts.BatchSize)

	for {
		if ctx.Err() != nil {
			return
		}

		stats, err := c.runRound(ctx)
		if err != nil {
			c.logf("向量回填：本轮出错：%v", err)
		}
		if ctx.Err() != nil {
			return
		}

		if stats.Done+stats.Failed+stats.Retried+stats.Skipped > 0 {
			c.reportProgress(ctx, stats)
			continue
		}
		if !sleepCtx(ctx, c.opts.IdleInterval) {
			return
		}
	}
}

// runRound 跑一轮并发消费：每个 worker 独立取一批，返回汇总统计。
func (c *Consumer) runRound(ctx context.Context) (Stats, error) {
	var (
		mu       sync.Mutex
		total    Stats
		firstErr error
		wg       sync.WaitGroup
	)

	for i := 0; i < c.opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := NewWorker(c.pool, c.embedder, Options{
				BatchSize:    c.opts.BatchSize,
				MaxAttempts:  c.opts.MaxAttempts,
				RetryBackoff: c.opts.RetryBackoff,
			})
			st, err := w.RunOnce(ctx)

			mu.Lock()
			defer mu.Unlock()
			total.Done += st.Done
			total.Failed += st.Failed
			total.Retried += st.Retried
			total.Skipped += st.Skipped
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}()
	}
	wg.Wait()
	return total, firstErr
}

// reportProgress 累加统计并按节流输出进度日志。
//
// 全量回填有几十万条，逐轮打印会刷爆日志，因此按时间间隔（30s）
// 或累计条数（1000 条）节流。
func (c *Consumer) reportProgress(ctx context.Context, stats Stats) {
	c.total.Done += stats.Done
	c.total.Failed += stats.Failed
	c.total.Retried += stats.Retried
	c.total.Skipped += stats.Skipped

	now := time.Now()
	if !c.lastLogAt.IsZero() && now.Sub(c.lastLogAt) < progressLogInterval && c.total.Done < c.nextLogAt {
		return
	}
	c.lastLogAt = now
	c.nextLogAt = c.total.Done + progressLogStep

	pending := int64(-1)
	if p, err := Progress(ctx, c.pool); err == nil {
		pending = p.Pending
	}
	if pending >= 0 {
		c.logf("向量回填：累计完成 %d / 失败 %d / 重试 %d / 跳过 %d ｜ 待办 %d",
			c.total.Done, c.total.Failed, c.total.Retried, c.total.Skipped, pending)
		return
	}
	c.logf("向量回填：累计完成 %d / 失败 %d / 重试 %d / 跳过 %d",
		c.total.Done, c.total.Failed, c.total.Retried, c.total.Skipped)
}

// logf 输出日志；未配置 Logf 时丢弃。
func (c *Consumer) logf(format string, args ...any) {
	if c.opts.Logf == nil {
		return
	}
	c.opts.Logf(format, args...)
}

// sleepCtx 等待 d；ctx 先被取消时返回 false。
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

// RequeueStale 把长时间卡在「处理中」的任务重排回待办队列，返回条数。
//
// 与 RequeueFailed 的分工：RequeueFailed 还会把已判 failed 的记录捞回来
// （手工重跑用）；这里只处理「卡住」的行，服务每次启动都会调用它——
// 进程被强杀时任务会永远停在 processing，既不会被消费，
// 又会让「回填是否完成」的判据（pending+processing=0）永远不成立。
//
// 超过 staleProcessing 仍停在 processing 的行，其处理进程早已不存在，
// 重排是安全的。
func RequeueStale(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	if pool == nil {
		return 0, errors.New("vector: 未配置数据库连接池")
	}
	tag, err := pool.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='pending', attempts=0, last_error=NULL,
		       available_at=NULL, updated_at=NOW()
		 WHERE status='processing'
		   AND updated_at < NOW() - $1::interval`,
		staleProcessing.String())
	if err != nil {
		return 0, fmt.Errorf("vector: 重排卡住的任务失败: %w", err)
	}
	return tag.RowsAffected(), nil
}
