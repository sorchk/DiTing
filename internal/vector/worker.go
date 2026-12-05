// Package vector 消费 embedding_jobs 待办队列，为漏洞生成向量并写回 vulnerabilities。
//
// 设计依据：设计文档 §6.3（「向量队列消费用 SELECT ... FOR UPDATE SKIP LOCKED
// 批量取任务，进程内 worker 池执行，不引入外部队列。失败重试上限 3 次，之后标记
// failed 并记录原因，不阻塞其他记录」）与 §14 M2-02。
//
// 队列语义：embedding_jobs 的 UNIQUE (vulnerability_id) 决定了它是「待办表」
// 而不是多任务队列——一条漏洞同时最多一个任务，ETL 内容变化时把它重置成 pending。
package vector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/embedding"
)

// ErrNotConfigured 表示没有可用的向量客户端（未配置向量服务）。
var ErrNotConfigured = errors.New("vector: 向量客户端未配置")

// 任务状态，与 embedding_jobs.status 的 CHECK 集合一致。
const (
	StatusPending    = "pending"
	StatusProcessing = "processing"
	StatusDone       = "done"
	StatusFailed     = "failed"
)

// defaultMaxAttempts 是失败重试上限（§6.3：3 次之后标记 failed）。
const defaultMaxAttempts = 3

// staleProcessing 是「处理中」状态的最长停留时间。
//
// worker 进程被强杀时来不及把任务改回 pending，任务会一直卡在 processing；
// 超过这个时长的行视为僵死，可以安全重排。
const staleProcessing = 10 * time.Minute

// defaultBatchSize 是单轮取任务条数。
//
// 取批量而不是逐条：SKIP LOCKED 的收益来自一次加锁多条；
// 但批量也不宜过大——向量服务是按批计费的 HTTP 调用，
// 一次 32 条既能让请求体保持 KB 级，也能让失败时的影响面有限。
const defaultBatchSize = 32

// Options 是 worker 参数。
type Options struct {
	// MaxAttempts 是失败重试上限，<=0 时取 3（§6.3）。
	MaxAttempts int
	// BatchSize 是单轮取任务条数，<=0 时取 32。
	BatchSize int
	// RetryBackoff 是失败后的退避时长（写进任务的下次可见时间），<=0 时取 0。
	RetryBackoff time.Duration
}

// Embedder 是 worker 需要的向量客户端能力（*embedding.Client 满足它）。
type Embedder interface {
	// Embed 对一批文本求向量，返回顺序与输入一致。
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	// Dim 返回期望的向量维度。
	Dim() int
	// Model 返回向量模型名，写入 vulnerabilities.embedding_model。
	Model() string
}

// Worker 是向量待办消费者。
type Worker struct {
	pool     *pgxpool.Pool
	embedder Embedder
	opts     Options
}

// NewWorker 构造 worker。embedder 为 nil 时 RunOnce 返回 ErrNotConfigured。
func NewWorker(pool *pgxpool.Pool, embedder Embedder, opts Options) *Worker {
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultBatchSize
	}
	return &Worker{pool: pool, embedder: embedder, opts: opts}
}

// Stats 是一轮消费的统计。
type Stats struct {
	// Done 是成功写入向量的条数。
	Done int `json:"done"`
	// Failed 是本轮标记为失败的条数（达到重试上限）。
	Failed int `json:"failed"`
	// Retried 是本轮失败但未达上限、已放回待办的条数。
	Retried int `json:"retried"`
	// Skipped 是 attempts 已达上限、直接标记 failed 的条数。
	Skipped int `json:"skipped"`
}

// job 是一条待办任务的读取视图。
type job struct {
	jobID     int64
	vulnID    string
	attempts  int
	primaryID string
	title     string
	desc      string
}

// RunOnce 取一批待办任务并处理，返回本轮统计。
//
// 单轮只处理一批（BatchSize 条），调用方循环调用即可推进；
// 单条失败不影响同批其他条（§6.3「不阻塞其他记录」）。
func (w *Worker) RunOnce(ctx context.Context) (Stats, error) {
	var stats Stats
	if w == nil || w.pool == nil {
		return stats, errors.New("vector: worker 未初始化")
	}
	if w.embedder == nil {
		return stats, ErrNotConfigured
	}

	jobs, err := w.claim(ctx)
	if err != nil {
		return stats, err
	}
	if len(jobs) == 0 {
		return stats, nil
	}

	// 已达重试上限的任务不再请求向量服务：直接标记 failed 并记录原因。
	// 这一步在取批时就筛掉更省事，但 status='pending' 并且 attempts>=上限 的行
	// 只有「上一次失败后回队」这一种来源，因此在这里统一处理即可。
	batch := make([]job, 0, len(jobs))
	for _, j := range jobs {
		if j.attempts >= w.opts.MaxAttempts {
			if err := w.markFailed(ctx, j, "重试次数已达上限"); err != nil {
				return stats, err
			}
			stats.Skipped++
			continue
		}
		batch = append(batch, j)
	}
	if len(batch) == 0 {
		return stats, nil
	}

	texts := make([]string, len(batch))
	for i, j := range batch {
		texts[i] = buildText(j)
	}

	vectors, err := w.embedder.Embed(ctx, texts)
	if err == nil && len(vectors) != len(texts) {
		err = fmt.Errorf("vector: 向量条数不符（期望 %d，实际 %d）", len(texts), len(vectors))
	}

	// 整批失败：统一记失败并把未达上限的放回待办。
	// 整批一起失败几乎总是服务不可用或超时，逐条重试只会放大故障。
	if err != nil {
		for _, j := range batch {
			if j.attempts+1 >= w.opts.MaxAttempts {
				if ferr := w.markFailed(ctx, j, err.Error()); ferr != nil {
					return stats, ferr
				}
				stats.Failed++
				continue
			}
			if rerr := w.retry(ctx, j, err.Error()); rerr != nil {
				return stats, rerr
			}
			stats.Retried++
		}
		return stats, nil
	}

	for i, j := range batch {
		if werr := w.writeVector(ctx, j, vectors[i]); werr != nil {
			// 写库失败同样按单条处理，不影响同批其余条目。
			if j.attempts+1 >= w.opts.MaxAttempts {
				if ferr := w.markFailed(ctx, j, werr.Error()); ferr != nil {
					return stats, ferr
				}
				stats.Failed++
				continue
			}
			if rerr := w.retry(ctx, j, werr.Error()); rerr != nil {
				return stats, rerr
			}
			stats.Retried++
			continue
		}
		stats.Done++
	}
	return stats, nil
}

// claim 用 SELECT ... FOR UPDATE SKIP LOCKED 取一批待办任务并置为 processing。
//
// 为什么必须 SKIP LOCKED：多个 worker（或手动回填与服务内 worker 同时跑）
// 抢同一批任务时，后到者不能等待，而应跳过已被占用的行继续取下一批，
// 否则并发消费会退化成串行（§6.3）。
func (w *Worker) claim(ctx context.Context) ([]job, error) {
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("vector: 开启取任务事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT j.id, j.vulnerability_id::text, j.attempts,
		       v.primary_id, coalesce(v.title,''), coalesce(v.description,'')
		  FROM embedding_jobs j
		  JOIN vulnerabilities v ON v.id = j.vulnerability_id
		 WHERE j.status = 'pending'
		   AND (j.available_at IS NULL OR j.available_at <= NOW())
		 ORDER BY j.id
		 LIMIT $1
		   FOR UPDATE OF j SKIP LOCKED`, w.opts.BatchSize)
	if err != nil {
		return nil, fmt.Errorf("vector: 取待办任务失败: %w", err)
	}

	jobs := make([]job, 0, w.opts.BatchSize)
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.jobID, &j.vulnID, &j.attempts, &j.primaryID, &j.title, &j.desc); err != nil {
			rows.Close()
			return nil, fmt.Errorf("vector: 读取待办任务失败: %w", err)
		}
		jobs = append(jobs, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vector: 读取待办任务失败: %w", err)
	}
	if len(jobs) == 0 {
		return nil, tx.Commit(ctx)
	}

	ids := make([]int64, len(jobs))
	for i, j := range jobs {
		ids[i] = j.jobID
	}
	if _, err := tx.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='processing', available_at = NULL, updated_at=NOW()
		 WHERE id = ANY($1::bigint[])`, ids); err != nil {
		return nil, fmt.Errorf("vector: 标记任务为处理中失败: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("vector: 提交取任务事务失败: %w", err)
	}
	return jobs, nil
}

// writeVector 把向量写回漏洞表并把任务置为 done。
//
// 向量以 pgvector 的文本字面量写入（`$2::vector`），走参数化而不是拼 SQL：
// 1024 维字面量约 10KB，拼接会带来注入面与难看的转义。
func (w *Worker) writeVector(ctx context.Context, j job, vec []float32) error {
	if len(vec) != w.embedder.Dim() {
		return fmt.Errorf("vector: 维度不匹配（期望 %d，实际 %d）", w.embedder.Dim(), len(vec))
	}

	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("vector: 开启写入事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE vulnerabilities
		   SET embedding = $2::vector,
		       embedding_model = $3,
		       embedded_at = NOW(),
		       updated_at = NOW()
		 WHERE id = $1::uuid`,
		j.vulnID, embedding.FormatVector(vec), w.embedder.Model()); err != nil {
		return fmt.Errorf("vector: 写入向量失败: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='done', attempts = attempts + 1, last_error = NULL, updated_at = NOW()
		 WHERE id = $1`, j.jobID); err != nil {
		return fmt.Errorf("vector: 更新任务状态失败: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("vector: 提交写入事务失败: %w", err)
	}
	return nil
}

// retry 把任务放回待办并记录原因（attempts 自增）。
//
// available_at 写入「下次可见时间」：失败的任务不会立刻被下一轮捞出来，
// 而是要等退避时长到点再试。没有它，一次短暂的上游抖动会在几秒内
// 耗尽三次重试，把整批记录判成 failed（迁移 0008 的背景）。
func (w *Worker) retry(ctx context.Context, j job, reason string) error {
	if _, err := w.pool.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='pending', attempts = attempts + 1, last_error = $2,
		       available_at = NOW() + make_interval(secs => $3), updated_at = NOW()
		 WHERE id = $1`, j.jobID, truncate(reason), w.opts.RetryBackoff.Seconds()); err != nil {
		return fmt.Errorf("vector: 回队失败: %w", err)
	}
	return nil
}

// markFailed 把任务标记为失败（不再重试）。
func (w *Worker) markFailed(ctx context.Context, j job, reason string) error {
	if _, err := w.pool.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='failed', attempts = attempts + 1, last_error = $2, updated_at = NOW()
		 WHERE id = $1`, j.jobID, truncate(reason)); err != nil {
		return fmt.Errorf("vector: 标记失败状态失败: %w", err)
	}
	return nil
}

// buildText 是要送去向量化的文本。
//
// 口径：标题 + 描述（与关键字检索的 trigram 表达式同源），
// 不拼 primary_id —— 编号对语义毫无贡献，反而会稀释标题与描述。
func buildText(j job) string {
	parts := make([]string, 0, 2)
	if s := strings.TrimSpace(j.title); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(j.desc); s != "" {
		parts = append(parts, s)
	}
	text := strings.Join(parts, " ")
	if strings.TrimSpace(text) == "" {
		// 标题与描述都为空时退回规范 ID，至少给模型一个可区分的 token。
		text = j.primaryID
	}
	return text
}

// truncate 限制错误信息长度，避免把整段 HTML/JSON 错误塞进 last_error。
func truncate(s string) string {
	const max = 500
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// BackfillProgress 是回填进度（设计文档 §9 `/etl/backfill`，D19）。
type BackfillProgress struct {
	// Total 是漏洞总数。
	Total int64 `json:"total"`
	// Pending 是尚未完成的待办任务数。
	Pending int64 `json:"pending"`
	// Processing 是正在处理的任务数。
	Processing int64 `json:"processing"`
	// Done 是已完成的任务数。
	Done int64 `json:"done"`
	// Failed 是失败且不再重试的任务数。
	Failed int64 `json:"failed"`
	// Embedded 是已写入向量的漏洞数（与 Done 口径略有差异：
	// 合并漏洞行时任务可能被重置，这里直接看向量列）。
	Embedded int64 `json:"embedded"`
	// Model 是 embedding_meta 记录的模型名（可能为空）。
	Model string `json:"model"`
	// Dim 是 embedding_meta 记录的维度。
	Dim int `json:"dim"`
}

// Ready 判断回填是否完成（D19：pending 与 processing 都为 0 才算交付）。
func (p BackfillProgress) Ready() bool {
	return p.Pending == 0 && p.Processing == 0
}

// Progress 读取当前回填进度。
func Progress(ctx context.Context, pool *pgxpool.Pool) (BackfillProgress, error) {
	var p BackfillProgress
	if pool == nil {
		return p, errors.New("vector: 未配置数据库连接池")
	}

	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vulnerabilities`).Scan(&p.Total); err != nil {
		return p, fmt.Errorf("vector: 统计漏洞总数失败: %w", err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status='pending'),
		       count(*) FILTER (WHERE status='processing'),
		       count(*) FILTER (WHERE status='done'),
		       count(*) FILTER (WHERE status='failed')
		  FROM embedding_jobs`).Scan(&p.Pending, &p.Processing, &p.Done, &p.Failed); err != nil {
		return p, fmt.Errorf("vector: 统计任务状态失败: %w", err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities WHERE embedded_at IS NOT NULL`).Scan(&p.Embedded); err != nil {
		return p, fmt.Errorf("vector: 统计已嵌入漏洞数失败: %w", err)
	}

	rows, err := pool.Query(ctx, `SELECT key, value FROM embedding_meta`)
	if err != nil {
		return p, fmt.Errorf("vector: 读取 embedding_meta 失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return p, fmt.Errorf("vector: 读取 embedding_meta 失败: %w", err)
		}
		switch k {
		case "model":
			p.Model = v
		case "dim":
			_, _ = fmt.Sscanf(strings.TrimSpace(v), "%d", &p.Dim)
		}
	}
	if err := rows.Err(); err != nil {
		return p, fmt.Errorf("vector: 读取 embedding_meta 失败: %w", err)
	}
	return p, nil
}

// Enqueue 把一条漏洞加入待办队列（内容变化时重置状态）。
//
// 与 ETL 侧 enqueueEmbedding 的口径一致：ON CONFLICT 把已有任务重置为 pending。
func Enqueue(ctx context.Context, tx pgx.Tx, vulnID string) error {
	const q = `
		INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		VALUES ($1, 'pending', NOW())
		ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`
	if _, err := tx.Exec(ctx, q, vulnID); err != nil {
		return fmt.Errorf("vector: 写入向量任务失败: %w", err)
	}
	return nil
}

// EnqueueAllMissing 把所有还没有向量的漏洞加入待办队列，返回入队条数。
//
// 首次全量回填的入口（M2-02 / D19）：只补 embedded_at IS NULL 的行，
// 已经算过的不重复排队，因此可以反复执行。
//
// 冲突时只把「已判失败」的任务重新排队，并且把 attempts 清零：
// 失败重试次数已经用完，不清零的话任务会被立刻再次判死（永远出不来）。
func EnqueueAllMissing(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	if pool == nil {
		return 0, errors.New("vector: 未配置数据库连接池")
	}
	tag, err := pool.Exec(ctx, `
		INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		SELECT v.id, 'pending', NOW()
		  FROM vulnerabilities v
		 WHERE v.embedded_at IS NULL
		ON CONFLICT (vulnerability_id) DO UPDATE
		    SET status='pending', attempts=0, last_error=NULL,
		        available_at=NULL, updated_at=NOW()
		  WHERE embedding_jobs.status = 'failed'`)
	if err != nil {
		return 0, fmt.Errorf("vector: 批量入队失败: %w", err)
	}
	return tag.RowsAffected(), nil
}

// RequeueFailed 把已判失败（以及长时间卡在处理中）的任务重新放回待办队列，返回条数。
//
// 用途：向量服务短暂不可用时，任务会被判死并写入 last_error；
// 服务恢复后用这条把记录捞回来重排（配合 --retry-failed）。
//
// 卡在 processing 的行：worker 进程被杀掉时来不及回写状态，
// 超过 staleProcessing 仍停在 processing 的行一并捞回。
func RequeueFailed(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	if pool == nil {
		return 0, errors.New("vector: 未配置数据库连接池")
	}
	tag, err := pool.Exec(ctx, `
		UPDATE embedding_jobs
		   SET status='pending', attempts=0, last_error=NULL,
		       available_at=NULL, updated_at=NOW()
		 WHERE status='failed'
		    OR (status='processing' AND updated_at < NOW() - $1::interval)`,
		staleProcessing.String())
	if err != nil {
		return 0, fmt.Errorf("vector: 重排失败任务失败: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ResetAll 把所有向量与任务重置为空，供换维度重建（M2-09）使用。
func ResetAll(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("vector: 未配置数据库连接池")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("vector: 开启重置事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE vulnerabilities
		   SET embedding = NULL, embedding_model = NULL, embedded_at = NULL`); err != nil {
		return fmt.Errorf("vector: 清空向量失败: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO embedding_jobs (vulnerability_id, status, attempts, updated_at)
		SELECT id, 'pending', 0, NOW() FROM vulnerabilities
		ON CONFLICT (vulnerability_id) DO UPDATE
		    SET status='pending', attempts=0, last_error=NULL, updated_at=NOW()`); err != nil {
		return fmt.Errorf("vector: 重置任务失败: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("vector: 提交重置事务失败: %w", err)
	}
	return nil
}
