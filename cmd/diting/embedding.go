package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/embedding"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/vector"
)

// embeddingUsageText 是 embedding 子命令的用法说明。
//
// 代价提示必须写在这里：首次全量回填要逐条调用向量服务，
// 68 万条漏洞按 §14 M2 的 ≥20 条/秒目标线折算约 9.5 小时起步，
// 实际吞吐取决于向量服务的批处理能力与网络往返。
const embeddingUsageText = `用法：
  diting embedding backfill [--batch <条数>] [--workers <并发>] [--limit <条数>]
                            [--allow-remote]
  diting embedding rebuild [--dim <维度>] [--allow-remote]

为一轮向量回填：把还没有向量的漏洞加入 embedding_jobs 待办队列，
然后按批消费直到队列清空或达到 --limit。

参数：
  --batch <条数>     单批取任务条数，默认 32
  --workers <并发>   消费并发数，默认 1（越大对向量服务压力越大）
  --limit <条数>     本轮最多处理多少条，0 表示不设上限
  --max-attempts <次> 单条失败的最大重试次数，默认 3（§6.3）
  --backoff <时长>   失败重试的退避时长，默认 10s
  --retry-failed     把已判失败的记录重新放回待办队列再跑一遍
  --allow-remote     允许在非本机数据库上回填（必须显式确认目标库）

说明：
  - 向量服务地址/令牌/模型/维度/超时/代理都取自系统设置（缺失时回落到环境变量）；
  - 回填是**可重入**的：只补 embedded_at 为空的漏洞，已算过的不重复排队；
  - 失败重试上限默认 3 次（--max-attempts 可调），之后标记 failed 并记录原因，不阻塞其他记录（§6.3）；
  - 中途 Ctrl-C 不会丢进度：已完成的批次已写库，重新执行会从剩余队列继续；
  - 回填进度可用 GET /api/v1/etl/backfill 查看（D19）。

rebuild 子命令用于「换维度重建」（M2-09 / C8）：
  - 会丢弃全部已有向量并把 embedding_jobs 重置为 pending，需要重新跑一次 backfill；
  - 维度默认取系统设置 embedding.dim（必须与向量服务实际输出维度一致）；
  - 重建期间语义检索会降级为 embedding_rebuilding（由 embedding_jobs 未清空判定）。
`

// runEmbedding 分发 embedding 子命令。
func runEmbedding(args []string) error {
	if len(args) == 0 {
		fmt.Print(embeddingUsageText)
		return errors.New("embedding 缺少子命令（当前支持 backfill）")
	}
	switch args[0] {
	case "backfill":
		return runEmbeddingBackfill(args[1:])
	case "rebuild":
		return runEmbeddingRebuild(args[1:])
	case "help", "-h", "--help":
		fmt.Print(embeddingUsageText)
		return nil
	default:
		fmt.Print(embeddingUsageText)
		return fmt.Errorf("未知的 embedding 子命令 %q", args[0])
	}
}

// runEmbeddingBackfill 执行向量回填。
//
// 与服务进程内的消费共用同一个 worker 实现（internal/vector），
// 因此队列语义、重试上限与失败处理只有一处口径。
func runEmbeddingBackfill(args []string) error {
	fs := flag.NewFlagSet("embedding backfill", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), embeddingUsageText) }
	batch := fs.Int("batch", 32, "单批取任务条数")
	workers := fs.Int("workers", 1, "消费并发数")
	limit := fs.Int("limit", 0, "本轮最多处理多少条（0 表示不设上限）")
	backoff := fs.Duration("backoff", 10*time.Second, "失败重试的退避时长（避免上游抖动时把整批判死）")
	maxAttempts := fs.Int("max-attempts", 3, "单条失败的最大重试次数（§6.3 默认 3 次）")
	retryFailed := fs.Bool("retry-failed", false, "把已判失败的记录重新放回待办队列再跑一遍")
	allowRemote := fs.Bool("allow-remote", false, "允许在非本机数据库上回填（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *workers < 1 {
		*workers = 1
	}
	if *batch < 1 {
		*batch = 32
	}
	if *maxAttempts < 1 {
		*maxAttempts = 3
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}

	target, err := describeDatabaseTarget(cfg.DatabaseURL)
	if err != nil {
		return err
	}
	if !target.local && !*allowRemote {
		return fmt.Errorf("拒绝在远程数据库 %s 上执行回填：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	// 向量客户端：与 serve 完全相同的取值口径（设置优先、env 兜底）。
	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取设置加密密钥失败：%w", err)
	}
	settingsSvc := settings.New(pool, encKey)
	embedder := newEmbedder(ctx, cfg, settingsSvc)
	if embedder == nil {
		return errors.New("未配置向量服务：请先设置 embedding.base_url 与 embedding.model")
	}

	// 第一步：把还没有向量的漏洞加入待办队列。
	enqueued, err := vector.EnqueueAllMissing(ctx, pool)
	if err != nil {
		return err
	}
	fmt.Printf("已入队 %d 条待办任务（只补 embedded_at 为空的漏洞）\n", enqueued)

	// 失败记录重排：上游短暂抖动判死的记录，重新放回队列再试一次。
	if *retryFailed {
		requeued, err := vector.RequeueFailed(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("已把 %d 条失败记录重新放回待办队列\n", requeued)
	}

	progress, err := vector.Progress(ctx, pool)
	if err != nil {
		return err
	}
	fmt.Printf("回填前：总漏洞 %d / 待办 %d / 处理中 %d / 已完成 %d / 失败 %d / 已嵌入 %d\n",
		progress.Total, progress.Pending, progress.Processing, progress.Done, progress.Failed, progress.Embedded)

	// 第二步：按批消费，直到队列清空或达到 --limit。
	processed := 0
	start := time.Now()
	for {
		if ctx.Err() != nil {
			fmt.Println("收到中断信号，停止回填（已完成的批次已写库，重新执行会从剩余队列继续）")
			break
		}

		var (
			total  vector.Stats
			wgErr  error
			batchN = *batch
			stats  = make(chan vector.Stats, *workers)
			errs   = make(chan error, *workers)
		)
		// 并发消费者：每个 worker 独立取批，SKIP LOCKED 保证不重复取到同一行。
		for i := 0; i < *workers; i++ {
			go func() {
				w := vector.NewWorker(pool, embedder, vector.Options{
					BatchSize:    batchN,
					MaxAttempts:  *maxAttempts,
					RetryBackoff: *backoff,
				})
				st, err := w.RunOnce(ctx)
				stats <- st
				errs <- err
			}()
		}
		for i := 0; i < *workers; i++ {
			st := <-stats
			if err := <-errs; err != nil && wgErr == nil {
				wgErr = err
			}
			total.Done += st.Done
			total.Failed += st.Failed
			total.Retried += st.Retried
			total.Skipped += st.Skipped
		}
		if wgErr != nil {
			return fmt.Errorf("回填失败：%w", wgErr)
		}

		if total.Done == 0 && total.Failed == 0 && total.Retried == 0 && total.Skipped == 0 {
			// 本轮没有任何进展：要么队列真的空了，要么剩下的任务都在退避等待中。
			// 用队列里的待办数判断，避免把「退避中」误判成「已清空」。
			p, err := vector.Progress(ctx, pool)
			if err != nil {
				return err
			}
			if p.Pending == 0 {
				fmt.Println("待办队列已清空，回填结束")
				break
			}
			time.Sleep(2 * time.Second)
			continue
		}
		processed += total.Done + total.Failed + total.Skipped

		elapsed := time.Since(start)
		rate := 0.0
		if secs := elapsed.Seconds(); secs > 0 {
			rate = float64(processed) / secs
		}
		p, err := vector.Progress(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("进度：本轮完成 %d / 失败 %d / 重试 %d / 跳过 %d ｜ 累计 %d ｜ 待办 %d ｜ %.1f 条/秒\n",
			total.Done, total.Failed, total.Retried, total.Skipped, processed, p.Pending, rate)

		if *limit > 0 && processed >= *limit {
			fmt.Printf("已达到 --limit %d，本轮回填停止\n", *limit)
			break
		}
	}

	final, err := vector.Progress(ctx, pool)
	if err != nil {
		return err
	}
	fmt.Printf("回填结束：总漏洞 %d / 待办 %d / 已完成 %d / 失败 %d / 已嵌入 %d（耗时 %s）\n",
		final.Total, final.Pending, final.Done, final.Failed, final.Embedded,
		time.Since(start).Round(time.Second))
	if final.Pending > 0 {
		fmt.Printf("仍有 %d 条待办未完成：可再次执行 diting embedding backfill 继续\n", final.Pending)
	}
	return nil
}

// runEmbeddingRebuild 执行换维度重建（M2-09 / C8）。
//
// 语义：丢弃全部已有向量 → 改列类型 → 重建 HNSW 索引 → 重置待办队列。
// 重建后必须重新跑一次 diting embedding backfill 才会重新有向量。
func runEmbeddingRebuild(args []string) error {
	fs := flag.NewFlagSet("embedding rebuild", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), embeddingUsageText) }
	dim := fs.Int("dim", 0, "目标向量维度（0 表示取系统设置 embedding.dim）")
	allowRemote := fs.Bool("allow-remote", false, "允许在非本机数据库上重建（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}

	target, err := describeDatabaseTarget(cfg.DatabaseURL)
	if err != nil {
		return err
	}
	if !target.local && !*allowRemote {
		return fmt.Errorf("拒绝在远程数据库 %s 上重建：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	// 维度优先用命令行，其次系统设置，最后环境变量。
	targetDim := *dim
	model := ""
	if targetDim == 0 {
		encKey, err := config.OTPEncryptionKey(os.Getenv)
		if err != nil {
			return fmt.Errorf("读取设置加密密钥失败：%w", err)
		}
		settingsSvc := settings.New(pool, encKey)
		dimStr := effectiveSetting(ctx, settingsSvc, settings.KeyEmbeddingDim, strconv.Itoa(cfg.EmbeddingDim))
		if model = effectiveSetting(ctx, settingsSvc, settings.KeyEmbeddingModel, cfg.EmbeddingModel); model == "" {
			model = cfg.EmbeddingModel
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(dimStr))
		if err != nil || parsed <= 0 {
			parsed = cfg.EmbeddingDim
		}
		targetDim = parsed
	}

	current, err := vector.CurrentDim(ctx, pool)
	if err != nil {
		return err
	}
	if current == targetDim {
		fmt.Printf("库中维度已经是 %d，无需重建\n", targetDim)
		return nil
	}
	fmt.Printf("维度重建：%d → %d（已有向量将被全部丢弃，需要重新回填）\n", current, targetDim)

	if err := vector.Rebuild(ctx, pool, vector.RebuildOptions{
		Dim:   targetDim,
		Model: model,
		Logf:  func(format string, args ...any) { fmt.Printf(format+"\n", args...) },
	}); err != nil {
		return err
	}

	progress, err := vector.Progress(ctx, pool)
	if err != nil {
		return err
	}
	fmt.Printf("重建完成：维度 %d ｜ 总漏洞 %d / 待办 %d / 已嵌入 %d\n",
		targetDim, progress.Total, progress.Pending, progress.Embedded)
	fmt.Println("请执行 diting embedding backfill --allow-remote 重新生成向量")
	return nil
}

// newEmbedder 按运行时设置构造向量客户端；未配置或配置非法时返回 nil。
//
// 地址/令牌/模型/超时/代理全部优先取系统设置，缺失时回落到环境变量（§6.8）。
// 返回 nil 表示「未配置」——检索侧会把它当成 embedding_not_configured 降级，
// 而不是让服务起不来：向量能力是可选的（PRD 2.1「AI 增强可选」）。
func newEmbedder(ctx context.Context, cfg *config.Config, svc *settings.Service) *embedding.Client {
	baseURL := effectiveSetting(ctx, svc, settings.KeyEmbeddingBaseURL, cfg.EmbeddingBaseURL)
	model := effectiveSetting(ctx, svc, settings.KeyEmbeddingModel, cfg.EmbeddingModel)
	apiKey := effectiveSetting(ctx, svc, settings.KeyEmbeddingAPIKey, cfg.EmbeddingAPIKey)
	timeoutStr := effectiveSetting(ctx, svc, settings.KeyEmbeddingTimeout, cfg.EmbeddingTimeout.String())
	dimStr := effectiveSetting(ctx, svc, settings.KeyEmbeddingDim, strconv.Itoa(cfg.EmbeddingDim))
	proxyURL := effectiveSetting(ctx, svc, settings.KeyAIProxy, cfg.AIProxy)

	if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(model) == "" {
		return nil
	}

	dim, err := strconv.Atoi(strings.TrimSpace(dimStr))
	if err != nil || dim <= 0 {
		dim = cfg.EmbeddingDim
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(timeoutStr))
	if err != nil || timeout <= 0 {
		timeout = cfg.EmbeddingTimeout
	}

	httpClient, err := settings.NewHTTPClient(strings.TrimSpace(proxyURL), timeout)
	if err != nil {
		return nil
	}

	client, err := embedding.New(embedding.Config{
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Model:      model,
		Dim:        dim,
		Timeout:    timeout,
		HTTPClient: httpClient,
	})
	if err != nil {
		return nil
	}
	return client
}

// effectiveSetting 读一项运行时设置，缺失时回落到环境变量默认值。
func effectiveSetting(ctx context.Context, svc *settings.Service, key, fallback string) string {
	if svc == nil {
		return fallback
	}
	v, err := svc.Effective(ctx, key, fallback)
	if err != nil {
		return fallback
	}
	return v
}
