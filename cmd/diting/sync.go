package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
)

// syncUsageText 是 sync 子命令的用法说明。
const syncUsageText = `用法：
  diting sync [--source <来源>] [--ecosystems <列表>] [--allow-remote]

立即执行一轮漏洞来源同步（与定时调度走同一套适配器与入库通道）。

参数：
  --source <来源>       只同步指定来源（cvelistv5 / nvd / osv / avd）；
                         不给时同步 ETL_SOURCES 里的全部来源
  --ecosystems <列表>   覆盖 ETL_OSV_ECOSYSTEMS（只影响 osv 来源），逗号分隔，
                         例如 --ecosystems npm,pypi
  --allow-remote        允许在非本机数据库上同步（必须显式确认目标库）

说明：
  - 与服务进程内的定时调度共用同一套适配器、游标与 advisory lock，
    所以同步期间服务端的调度轮次会自动跳过被占用的来源，不会并发写同一来源；
  - 游标逐窗口落库，中途 Ctrl-C 不会丢掉已入库窗口的进度，
    下次执行会从断点继续；
  - 首次全量同步数据量很大（OSV 六生态约 37 万条 advisory，
    cvelistV5 约 35 万条），耗时取决于机器与数据库写入速度。
`

// runSync 立即执行一轮同步。
//
// 刻意复用服务进程内的同一套入口：
//   - 适配器构造走 newAdapterFactory（运行时设置里的 User-Agent、代理同样生效）；
//   - 执行走 etl.Scheduler.RunOnce（拿 advisory lock、逐来源独立成败、
//     失败来源不阻塞其它来源）。
//
// 这样"手动触发"与"定时同步"不会走出两套行为：手动跑的路径就是
// 定时任务跑的路径，只是触发方式不同。
func runSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), syncUsageText) }
	source := fs.String("source", "", "只同步指定来源（cvelistv5 / nvd / osv / avd）")
	ecosystems := fs.String("ecosystems", "", "覆盖 ETL_OSV_ECOSYSTEMS（只影响 osv 来源）")
	allowRemote := fs.Bool("allow-remote", false, "允许在非本机数据库上同步（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}

	// 覆盖配置：来源与生态。
	// 这里改的是本进程内的副本，不写回任何配置文件。
	effCfg := *cfg
	if s := strings.TrimSpace(*source); s != "" {
		effCfg.ETLSources = []string{strings.ToLower(s)}
	}
	// 来源名先在这里校验：拼错来源名如果拖到适配器工厂里报错，
	// 用户只会看到"没有可同步的来源"这种绕远的提示。
	for _, s := range effCfg.ETLSources {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "cvelistv5", "nvd", "osv", "avd":
		case "cnnvd":
			return fmt.Errorf("来源 %q 不参与自动同步（官方接口需前端签名，见 docs/etl/cnnvd.md），请用 diting import cnnvd 手工导入", s)
		default:
			return fmt.Errorf("未知的 ETL 来源 %q（当前支持 cvelistv5 / nvd / osv / avd）", s)
		}
	}
	if e := strings.TrimSpace(*ecosystems); e != "" {
		list := make([]string, 0, 4)
		for _, item := range strings.Split(e, ",") {
			item = strings.TrimSpace(item)
			if item != "" {
				list = append(list, item)
			}
		}
		if len(list) == 0 {
			return errors.New("--ecosystems 解析后为空")
		}
		effCfg.ETLOsvEcosystems = list
	}

	target, err := describeDatabaseTarget(effCfg.DatabaseURL)
	if err != nil {
		return err
	}
	if !target.local && !*allowRemote {
		return fmt.Errorf("拒绝在远程数据库 %s 上执行同步：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, effCfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	settingsSvc := settings.New(pool, effCfg.OTPEncryptionKey)

	// 与服务端调度同一条路径：同样的适配器、同样的 advisory lock、
	// 同样的"单来源失败不阻塞其它来源"的语义。
	sched := etl.NewScheduler(pool, newAdapterFactory(&effCfg, settingsSvc, pool), etl.SchedulerOptions{
		Logf: logf,
	})

	// 命令行触发是明确的人为意图：不受 AVD 这类可选源的抓取周期限制。
	ctx = etl.WithManualTrigger(ctx)

	fmt.Printf("开始同步（来源：%s）…\n", strings.Join(effCfg.ETLSources, ", "))
	outcomes := sched.RunOnce(ctx)
	if len(outcomes) == 0 {
		return errors.New("没有可同步的来源（检查 ETL_SOURCES 与 --source）")
	}

	var failed []string
	for _, o := range outcomes {
		switch {
		case o.Skipped:
			fmt.Printf("来源 %s：被其它进程的同步占用，本轮跳过\n", o.Source)
			failed = append(failed, o.Source+"：被其它进程占用")
		case o.Err != nil:
			fmt.Printf("来源 %s：失败：%v\n", o.Source, o.Err)
			failed = append(failed, o.Source+"："+o.Err.Error())
		default:
			fmt.Printf("来源 %s：完成（抓取 %d / 入库 %d / 失败 %d）\n",
				o.Source, o.Result.Fetched, o.Result.Upserted, o.Result.Failed)
			if o.Result.Failed > 0 {
				failed = append(failed, fmt.Sprintf("%s：有 %d 条记录入库失败", o.Source, o.Result.Failed))
			}
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("同步未全部成功：%s", strings.Join(failed, "；"))
	}
	fmt.Println("同步完成")
	return nil
}
