package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/api"
	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/embedding"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/avd"
	"github.com/diting/diting/internal/etl/adapters/cvelistv5"
	"github.com/diting/diting/internal/etl/adapters/nvd"
	"github.com/diting/diting/internal/etl/adapters/osv"
	"github.com/diting/diting/internal/mcp"
	"github.com/diting/diting/internal/search"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/vector"
	"github.com/diting/diting/internal/web"
)

// appVersion 是对外声明的服务版本（MCP serverInfo 与启动横幅共用）。
//
// 用 var 而不是 const：发布流水线在打包时用
// -ldflags "-X main.appVersion=<版本>" 把标签里的版本号注入进来，
// 保证二进制对外声明的版本与发布标签一致。const 无法被 -X 覆盖。
var appVersion = "0.10.0"

// runServe 启动 HTTP 服务：REST + MCP 同一个端口，外加进程内 ETL 调度器。
func runServe(allowRemote bool) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}

	fmt.Println("将使用以下配置启动谛听：")
	printSummary(cfg)
	fmt.Println()

	target, err := describeDatabaseTarget(cfg.DatabaseURL)
	if err != nil {
		return err
	}
	if !target.local && !allowRemote {
		return fmt.Errorf("拒绝在远程数据库 %s 上启动服务：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	// 启动即迁移：服务与表结构版本绑定在同一个二进制里，先迁移再对外提供服务，
	// 避免出现"服务已经接受请求但表还不存在"的窗口。
	applied, err := store.MigrateWithCount(ctx, pool)
	if err != nil {
		return fmt.Errorf("执行迁移失败：%w", err)
	}
	fmt.Printf("已应用 %d 个迁移\n", applied)

	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取设置加密密钥失败：%w", err)
	}
	settingsSvc := settings.New(pool, encKey)

	// 播种 system_settings 的键位元数据：键名、名称、类型、分组等以
	// internal/settings/catalog.go 为唯一来源。播种只写元数据列，
	// 不覆盖已有的值，也不改 is_secret。
	if err := settingsSvc.EnsureCatalog(ctx); err != nil {
		logf("初始化 system_settings 键位元数据失败：%v", err)
		return fmt.Errorf("初始化 system_settings 键位元数据失败：%w", err)
	}

	// 首次启动（库里还没有用户）且未用环境变量配置令牌时，生成一个存进
	// system_settings 并打印到日志：README 承诺的行为，也让 `diting setup-token`
	// 与 /api/v1/setup 用的是同一个令牌来源。
	if err := bootstrapSetupToken(ctx, pool, cfg); err != nil {
		return err
	}

	recorder := audit.New(pool)
	sessions := auth.NewSessionManager(pool, cfg.SessionTTL)

	// 语义检索（M2-03）：按当前设置构造向量客户端。
	// 未配置、构造失败都不拦启动——检索自动降级为纯工程模式并标记 degraded（M2-04）。
	embedClient := newEmbedder(ctx, cfg, settingsSvc)

	// 重排（M3-01）：同样按运行时设置构造，未配置就不装配——
	// 调用方显式开启重排时会降级为 rerank_not_configured。
	rerankClient := newReranker(ctx, cfg, settingsSvc)

	searchSvc := search.NewWithEnhancers(pool, embedClient, rerankClient)

	// 维度一致性检查（M2-09 / C8）：设置里的维度必须与库里的列维度一致，
	// 否则写入会直接被 pgvector 拒掉（expected N dimensions），表现为整批回填失败。
	// 这里只告警不拦启动：向量能力是可选的，不一致时用户仍可用纯工程检索。
	if embedClient != nil {
		dbDim, dimErr := vector.CurrentDim(ctx, pool)
		switch {
		case dimErr != nil:
			fmt.Printf("警告：读取库中向量维度失败（%v），语义检索将降级\n", dimErr)
		case dbDim == 0:
			fmt.Println("警告：库中未记录向量维度（可能未执行 0007 迁移），语义检索将降级")
		case dbDim != embedClient.Dim():
			fmt.Printf("警告：向量维度不一致——设置/向量服务为 %d，数据库列为 %d；"+
				"写入会被 pgvector 拒绝。请执行 diting embedding rebuild --dim %d --allow-remote 后重新回填\n",
				embedClient.Dim(), dbDim, embedClient.Dim())
		}
	}

	mcpHandler := mcp.NewHandler(mcp.Deps{
		Search:         searchSvc,
		Tokens:         mcp.NewDBTokenVerifier(pool),
		Audit:          mcp.NewAuditSink(recorder),
		ServerName:     "diting",
		ServerVersion:  appVersion,
		AllowedOrigins: cfg.MCPAllowedOrigins,
	})

	// ETL 调度器（设计 §4.8）：进程内 ticker + advisory lock 互斥。
	// 手动触发（运维界面 POST /etl/sources/:name/sync）复用同一个调度器，
	// 保证「手动触发」与「定时同步」走同一条路径。
	sched := etl.NewScheduler(pool, newAdapterFactory(cfg, settingsSvc, pool), etl.SchedulerOptions{
		Interval: func(ctx context.Context) time.Duration {
			return etlInterval(ctx, settingsSvc, cfg.ETLSyncInterval)
		},
		Jitter: 30 * time.Second,
		Logf:   logf,
	})

	// 启动自愈：收尾上次进程退出时残留的 running 记录。
	//
	// 进程被 kill / 断电时，一轮同步来不及收尾，sync_runs 里那行会永远停在
	// 'running'：界面显示「同步中」，手动触发还会被 409 挡住，看起来像卡住了。
	// 这里在启动时把「没有实例持有同步锁」的残留行标记为失败。
	//
	// 只收尾 started_at 早于本次启动时刻的行，且收尾在持有该来源 advisory lock
	// 的同一条连接上完成——另一个实例正在同步的源不会被误伤。
	if reaped, reapErr := etl.ReapInterruptedRuns(ctx, pool, time.Now()); reapErr != nil {
		logf("启动自愈：收尾中断的同步记录失败：%v", reapErr)
	} else if len(reaped) > 0 {
		logf("启动自愈：已收尾 %d 个被中断的同步来源：%s", len(reaped), strings.Join(reaped, "、"))
	}

	go sched.Run(ctx)

	// 自动向量回填：服务进程内常驻消费 embedding_jobs 待办队列。
	//
	// 以前回填只有 `diting embedding backfill` 一条手工命令：ETL 同步入库后
	// 新漏洞排在队列里没人消费，向量一直缺着，语义检索长期处于降级态。
	// 这里在启动时把队列交给常驻消费者消化掉。
	startBackfillConsumer(ctx, pool, embedClient, cfg)

	router := api.NewRouter(api.Deps{
		Pool:     pool,
		Cfg:      cfg,
		Sessions: sessions,
		Audit:    recorder,
		// 带向量客户端的检索服务：REST 与 MCP 共用同一个实例（§9「与工具共用 service」）。
		Search: searchSvc,
		// /setup 在 SETUP_TOKEN 未配置时要能读到系统设置里的令牌。
		BootstrapToken: func(ctx context.Context) string {
			token, _ := loadSetupToken(ctx, pool)
			return token
		},
		MCPHandler: mcpHandler,
		// 系统设置服务（M1.5-10）：设置页读写的就是它。
		Settings: settingsSvc,
		// 手动触发同步：立即返回，同步在后台跑（M3-04）。
		SyncTrigger: func(source string, actor string) error {
			go runManualSync(ctx, sched, recorder, source, actor)
			return nil
		},
	})

	// 前端静态产物（设计 §5：单进程单端口，/* 归 embed.FS 托管）。
	// 前端没构建也不拦服务启动，只是根路径给出提示页。
	if web.Built() {
		fmt.Println("前端静态产物已随二进制打包")
	} else {
		fmt.Println("未检测到前端静态产物（执行 make web-build 后重新编译可启用前端界面）")
	}
	router.NoRoute(gin.WrapH(web.Handler()))

	srv := &http.Server{
		Addr:              cfg.BindAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("谛听已启动：http://%s\n", cfg.BindAddr)
		fmt.Printf("MCP 端点：http://%s/mcp\n", cfg.BindAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("HTTP 服务异常退出：%w", err)
		}
		return nil
	case <-ctx.Done():
		fmt.Println("收到退出信号，正在优雅关闭……")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("关闭 HTTP 服务失败：%w", err)
	}
	fmt.Println("已安全退出")
	return nil
}

// startBackfillConsumer 启动服务进程内的向量回填消费者。
//
// 三个前置条件，缺一不启动（都只打日志，不拦服务启动）：
//   - 配置未关闭（EMBEDDING_AUTO_BACKFILL，默认开启）；
//   - 已配置向量服务——没有它就没有可用的 Embedder，语义检索本来就降级；
//   - 数据库可用（连接池已建立）。
//
// 消费范围只限「队列里已有的待办」：服务启动不会把所有还没向量的漏洞批量入队
// （那是 backfill 命令的职责，全量入队会一次性打爆向量服务）。
//
// 启动时还会把上次进程被强杀时卡在「处理中」的任务重排回待办：那些行永远
// 不会被消费，又会让「回填是否完成」的判据（pending+processing=0）永远不成立。
func startBackfillConsumer(ctx context.Context, pool *pgxpool.Pool, embedClient *embedding.Client, cfg *config.Config) {
	if !cfg.EmbeddingAutoBackfill {
		logf("向量回填：自动消费已关闭（EMBEDDING_AUTO_BACKFILL=false）")
		return
	}
	if embedClient == nil {
		logf("向量回填：未配置向量服务，自动消费不启动")
		return
	}
	if n, err := vector.RequeueStale(ctx, pool); err != nil {
		logf("向量回填：重排卡在处理中的任务失败：%v", err)
	} else if n > 0 {
		logf("向量回填：已重排 %d 条卡在处理中的任务", n)
	}
	consumer := vector.NewConsumer(pool, embedClient, vector.ConsumerOptions{
		Workers:      cfg.EmbeddingBackfillWorkers,
		BatchSize:    cfg.EmbeddingBackfillBatch,
		MaxAttempts:  cfg.EmbeddingBackfillMaxAttempts,
		RetryBackoff: cfg.EmbeddingBackfillBackoff,
		IdleInterval: cfg.EmbeddingBackfillIdleInterval,
		Logf:         logf,
	})
	go consumer.Run(ctx)
}

// bootstrapSetupToken 在首次启动时准备好初始化令牌。
//
// 三种情况：
//   - 已经设置过密码：什么都不做（初始化是一次性的）；
//   - SETUP_TOKEN 已配置：以环境变量为准，库里不再生成（避免两个令牌都能用）；
//   - 都没有：生成一个存进 system_settings（AES-GCM 加密）并打印到日志。
func bootstrapSetupToken(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config) error {
	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取 OTP 加密密钥失败：%w", err)
	}
	svc := settings.New(pool, encKey)

	// 单用户模式：初始化判据是「是否已设置密码」，不再看用户表。
	passwordHash, _, err := svc.GetString(ctx, settings.KeyAuthPasswordHash)
	if err != nil {
		return fmt.Errorf("检查初始化状态失败：%w", err)
	}
	if strings.TrimSpace(passwordHash) != "" {
		return nil
	}
	if strings.TrimSpace(cfg.SetupToken) != "" {
		logf("初始化令牌：来自环境变量 SETUP_TOKEN")
		return nil
	}
	if token, err := loadSetupToken(ctx, pool); err == nil && token != "" {
		logf("初始化令牌已存在（用 diting setup-token 打印）")
		return nil
	}
	token, err := generateSetupToken(ctx, pool)
	if err != nil {
		return fmt.Errorf("生成初始化令牌失败：%w", err)
	}
	logf("初始化令牌（只打印这一次，之后用 diting setup-token 打印）：%s", token)
	return nil
}

// newAdapterFactory 构造「每轮按当前设置重建适配器」的工厂。
//
// 同步间隔、User-Agent、抓取代理都可以在运行时调整（设计 §6.8 / §10），
// 因此不能在启动时把适配器定死：设置改了以后下一个周期就该用新值。
// 这里只构造已启用且支持自动抓取的来源；CNNVD 的适配器是桩（Fetch 返回
// ErrNotSupported），不进调度队列——它走 diting import cnnvd 手工通道。
func newAdapterFactory(cfg *config.Config, svc *settings.Service, pool *pgxpool.Pool) etl.AdapterFactory {
	return func(ctx context.Context) ([]etl.Adapter, error) {
		userAgent := cfg.ETLUserAgent
		if v, err := svc.Effective(ctx, settings.KeyETLUserAgent, cfg.ETLUserAgent); err == nil && strings.TrimSpace(v) != "" {
			userAgent = strings.TrimSpace(v)
		}
		proxyURL := cfg.ETLProxy
		if v, err := svc.Effective(ctx, settings.KeyETLProxy, cfg.ETLProxy); err == nil {
			proxyURL = strings.TrimSpace(v)
		}

		// ETL 抓的是大体积包体（NVD 单页 JSON 数十 MB、OSV 生态包最大约 214MB），
		// 不能用"整体超时"一刀切：Client.Timeout 覆盖到读完响应体，慢速下载会被误杀，
		// 表现为"读取 NVD 响应失败：context deadline exceeded"。这里改用
		// 大体积下载客户端（响应头超时 + 空闲读超时 + 宽松整体上限）。
		httpClient, err := settings.NewBulkHTTPClient(proxyURL, cfg.ETLHTTPTimeout)
		if err != nil {
			return nil, fmt.Errorf("构造抓取客户端失败（ETL 代理 %q）：%w", proxyURL, err)
		}

		var adapters []etl.Adapter
		for _, source := range cfg.ETLSources {
			switch strings.ToLower(strings.TrimSpace(source)) {
			case "cvelistv5":
				adapters = append(adapters, cvelistv5.New("", httpClient, userAgent))
			case "nvd":
				adapters = append(adapters, nvd.New("", httpClient, cfg.ETLNVDAPIKey, userAgent))
			case "osv":
				adapters = append(adapters, osv.New("", httpClient, cfg.ETLOsvEcosystems, userAgent))
			case "cnnvd":
				// CNNVD 不做自动抓取（官方接口需前端签名，见 docs/etl/cnnvd.md）：
				// 它走 diting import cnnvd 手工通道，出现在 ETL_SOURCES 里只表示
				// "这是本项目认可的来源"，不进调度队列。
				logf("ETL 调度：cnnvd 为手工导入来源，不参与自动同步")
			case "avd":
				// AVD 由启用开关单独控制（默认关闭），这里不重复加入，
				// 统一在下面按开关与抓取周期处理。
				logf("ETL 调度：avd 由启用开关控制")
			default:
				// 未知来源不静默忽略：拼错来源名会让"看起来同步了"其实什么都没做。
				return nil, fmt.Errorf("未知的 ETL 来源 %q（当前支持 cvelistv5 / nvd / osv / avd）", source)
			}
		}

		// AVD（阿里云漏洞库）：默认关闭的可选源（M3-02）。
		// 它的站点结构不稳定，设计上要求「失败静默跳过」，因此适配器自己
		// 吞掉抓取错误；调度侧只负责按抓取周期决定这一轮要不要打扰它。
		avdEnabled, avdInterval := avdSettings(ctx, cfg, svc)
		if avdEnabled {
			if avdDue(ctx, pool, avdInterval) {
				adapters = append(adapters, avd.New("", httpClient, userAgent))
			} else {
				logf("ETL 调度：avd 未到抓取周期（%s），本轮跳过", avdInterval)
			}
		}
		return adapters, nil
	}
}

// avdSettings 读取 AVD 的启用开关与抓取周期（设置优先，配置兜底）。
func avdSettings(ctx context.Context, cfg *config.Config, svc *settings.Service) (bool, time.Duration) {
	enabled := cfg.ETLAVDEnabled
	if v, err := svc.Effective(ctx, settings.KeyETLAVDEnabled, strconv.FormatBool(cfg.ETLAVDEnabled)); err == nil {
		enabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}
	interval := cfg.ETLAVDCrawlInterval
	if v, err := svc.Effective(ctx, settings.KeyETLAVDCrawlInterval, cfg.ETLAVDCrawlInterval.String()); err == nil {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil && d > 0 {
			interval = d
		}
	}
	return enabled, interval
}

// avdDue 判断这一轮是否该抓 AVD。
//
// 手动触发（运维界面点同步、diting sync --source avd）不受周期限制：
// 那是明确的人为意图，不该被周期挡住。
func avdDue(ctx context.Context, pool *pgxpool.Pool, interval time.Duration) bool {
	if etl.IsManualTrigger(ctx) {
		return true
	}
	last, err := etl.LastSourceStart(ctx, pool, avd.SourceName)
	if err != nil {
		// 没跑过或查不到：第一次，直接抓。
		return true
	}
	return time.Since(last) >= interval
}

// etlInterval 读取运行时同步间隔，设置缺失或非法时用配置值。
func etlInterval(ctx context.Context, svc *settings.Service, fallback time.Duration) time.Duration {
	raw, err := svc.Effective(ctx, settings.KeyETLSyncInterval, fallback.String())
	if err != nil {
		return fallback
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// runManualSync 执行一次管理员手动触发的同步（运维界面 M3-04）。
//
// 与定时同步走同一个调度器，因此互斥（advisory lock）与失败语义完全一致。
// 这里额外写审计：手动同步是人为操作，出问题时需要能查「谁在什么时候触发了哪个源」。
func runManualSync(ctx context.Context, sched *etl.Scheduler, recorder *audit.Recorder, source string, actor string) {
	recorder.Write(ctx, audit.Event{
		Username: actor,
		Action:   audit.ActionETLSyncStart,
		Detail:   map[string]any{"source": source, "trigger": "manual"},
	})

	// 手动触发是明确的人为意图：不受 AVD 这类可选源的抓取周期限制。
	outcome := sched.RunSource(etl.WithManualTrigger(ctx), source)
	switch {
	case outcome.Skipped:
		logf("手动同步：来源 %s 正在被其它进程同步，跳过", outcome.Source)
		recorder.Write(ctx, audit.Event{
			Username: actor,
			Action:   audit.ActionETLSyncEnd,
			Detail:   map[string]any{"source": outcome.Source, "skipped": true, "trigger": "manual"},
		})
	case outcome.Err != nil:
		logf("手动同步：来源 %s 失败：%v", outcome.Source, outcome.Err)
		recorder.Write(ctx, audit.Event{
			Username: actor,
			Action:   audit.ActionETLSyncFailed,
			Detail: map[string]any{
				"source":  outcome.Source,
				"error":   outcome.Err.Error(),
				"trigger": "manual",
			},
		})
	default:
		logf("手动同步：来源 %s 完成（抓取 %d / 入库 %d / 失败 %d）",
			outcome.Source, outcome.Result.Fetched, outcome.Result.Upserted, outcome.Result.Failed)
		recorder.Write(ctx, audit.Event{
			Username: actor,
			Action:   audit.ActionETLSyncEnd,
			Detail: map[string]any{
				"source":   outcome.Source,
				"fetched":  outcome.Result.Fetched,
				"upserted": outcome.Result.Upserted,
				"failed":   outcome.Result.Failed,
				"trigger":  "manual",
			},
		})
	}
}

// logf 是服务端日志输出（带时间戳，避免依赖日志级别）。
func logf(format string, args ...any) {
	fmt.Printf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}
