// Command diting 是谛听本地漏洞情报站的服务端可执行文件。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/store"
)

const usageText = `谛听 diting —— 本地漏洞情报站

用法：
  diting serve [--allow-remote]
                    启动 HTTP 服务（REST + MCP 同端口，含 ETL 调度）
                    目标为远程数据库时必须显式加 --allow-remote
  diting migrate   执行数据库迁移
                   目标为远程数据库时必须显式加 --allow-remote
  diting import cvelistv5 [--archive <路径> | --url <资产地址>]
                    从 cvelistV5 全量归档导入 CVE 记录
  diting import cnnvd <文件或目录>
                    从 CNNVD 官方 XML 包导入漏洞记录（手工通道）
  diting sync [--source <来源>] [--ecosystems <列表>]
                    立即执行一轮来源同步（与定时调度同一套入口与游标）
  diting embedding backfill [--batch <条数>] [--workers <并发>] [--limit <条数>]
                    为一轮向量回填（把没有向量的漏洞加入待办队列并消费）
  diting embedding rebuild [--dim <维度>]
                    换维度重建（丢弃已有向量并重置待办队列，需重新回填）
  diting seed aliases
                    写入内置的人工产品别名种子
  diting mcp-token create --name <名称> [--user <用户名>]
                    创建 MCP 访问令牌（明文只显示这一次）
  diting mcp-token list
                    列出 MCP 令牌（只显示前缀）
  diting setup-token [--generate]
                    打印初始化令牌（首次初始化用；留空时 serve 首启会自动生成）
                    目标为远程数据库时必须显式加 --allow-remote
  diting admin reset-password <用户名>
                    本机破窗：重置指定用户密码并撤销其全部会话

配置全部来自环境变量，参见 .env.example 与设计文档 §13。
`

// importUsageText 是 import 子命令的用法说明。
//
// 代价提示必须写在这里：全量资产约 685 MB（双层 zip），解开后约 1.4 GB、
// 约 35 万条 CVE 记录；导入耗时取决于机器与数据库写入速度。
const importUsageText = `用法：
  diting import cvelistv5 [--archive <路径> | --url <资产地址>]
  diting import cnnvd <文件或目录>

从 cvelistV5（CVEProject/cvelistV5）全量归档导入 CVE 记录。

参数：
  --archive <路径>   本地归档文件路径（上游资产是双层 zip：*.zip.zip）
  --url <资产地址>   直接指定全量资产地址（GitHub Releases 的 browser_download_url）
  --timeout <时长>   元数据请求超时，默认 60s

两个参数都不给时，程序会调用 GitHub Releases API
(GET /repos/CVEProject/cvelistV5/releases?per_page=1) 找到最新的
「全量」资产（名字形如 YYYY-MM-DD_all_CVEs_at_midnight.zip.zip）并下载。

代价提示：全量资产约 685 MB（下载解压后约 1.4 GB，约 35 万条 CVE 记录），
导入是**可重入**的（重复导入不会产生重复行），可以随时 Ctrl-C 中断，
中断后重新执行会跳过已入库的记录。

从 CNNVD 官方 XML 包导入漏洞记录（手工通道）。

参数：
  <文件或目录>       XML 包文件路径；给目录时按目录内的 *.xml 逐个导入

说明：CNNVD 的数据接口需要前端签名，项目不做逆向抓取，
XML 包由管理员从官方渠道获取后手工导入（见 docs/etl/cnnvd.md）。
导入是**可重入**的：重复导入同一份 XML 包不会产生重复行。

注意：本命令不会执行数据库迁移，请先运行 diting migrate。
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

// run 解析子命令并分发；返回错误时进程以非零码退出。
func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usageText)
		return errors.New("缺少子命令")
	}

	switch args[0] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), usageText) }
		allowRemote := fs.Bool("allow-remote", false, "允许在非本机数据库上启动服务（必须显式确认目标库）")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runServe(*allowRemote)
	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), usageText) }
		allowRemote := fs.Bool("allow-remote", false, "允许对非本机数据库执行迁移（必须显式确认目标库）")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runMigrate(*allowRemote)
	case "import":
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), usageText) }
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runImport(fs.Args())
	case "sync":
		// sync 自带 flag（--source / --ecosystems / --allow-remote），
		// 参数解析交给 runSync 内部的 FlagSet，这里不再建外层 FlagSet。
		return runSync(args[1:])
	case "embedding":
		// embedding 同样自带 flag 解析，直接把剩余参数交给它。
		return runEmbedding(args[1:])
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), seedUsageText) }
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runSeed(fs.Args())
	case "mcp-token":
		fs := flag.NewFlagSet("mcp-token", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), mcpTokenUsageText) }
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runMCPToken(fs.Args())
	// setup-token 与 admin 都自带 flag 解析，直接把剩余参数交给它们；
	// 外层再建一个不定义任何 flag 的 FlagSet 会把 --allow-remote 当成未定义参数报错。
	case "setup-token":
		return runSetupToken(args[1:])
	case "admin":
		return runAdmin(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	default:
		fmt.Print(usageText)
		return fmt.Errorf("未知子命令 %q", args[0])
	}
}

// runMigrate 连接数据库并执行全部未应用的迁移。
//
// 迁移只需要数据库连接串，因此不经过完整配置校验：
// 首次部署时可能还没有配置 OTP 密钥，不应因此无法建表。
//
// 目标不是本机数据库时必须显式传 --allow-remote：
// 迁移会改动目标库的表结构，误连远程库会造成难以回退的副作用，
// 因此默认拒绝，只有确认过目标库才能放行。
func runMigrate(allowRemote bool) error {
	dsn, err := config.DatabaseURL(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取数据库连接串失败：%w", err)
	}

	target, err := describeDatabaseTarget(dsn)
	if err != nil {
		return err
	}
	if !target.local && !allowRemote {
		return fmt.Errorf("拒绝在远程数据库 %s 上执行迁移：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx := context.Background()
	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	applied, err := store.MigrateWithCount(ctx, pool)
	if err != nil {
		return fmt.Errorf("执行迁移失败：%w", err)
	}
	fmt.Printf("已应用 %d 个迁移\n", applied)
	return nil
}

// databaseTarget 描述迁移的目标库。
type databaseTarget struct {
	host   string
	dbName string
	local  bool
}

// display 返回用于日志与报错的目标库描述（不含口令）。
func (t databaseTarget) display() string {
	return t.host + "/" + t.dbName
}

// describeDatabaseTarget 解析连接串，得到目标主机与库名，并判断是否为本机。
func describeDatabaseTarget(dsn string) (databaseTarget, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return databaseTarget{}, fmt.Errorf("解析数据库连接串失败：%w", err)
	}
	host := u.Hostname()
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		dbName = "(默认库)"
	}
	return databaseTarget{
		host:   host,
		dbName: dbName,
		local:  isLocalHost(host),
	}, nil
}

// isLocalHost 判断主机是否为回环地址；空主机按本机处理（本地 socket）。
func isLocalHost(host string) bool {
	switch host {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// runImport 分发 import 子命令。
func runImport(args []string) error {
	if len(args) == 0 {
		fmt.Print(importUsageText)
		return errors.New("import 缺少来源参数（当前支持 cvelistv5、cnnvd）")
	}
	switch args[0] {
	case "cvelistv5":
		return runImportCVElistV5(args[1:])
	case "cnnvd":
		return runImportCNNVD(args[1:])
	case "help", "-h", "--help":
		fmt.Print(importUsageText)
		return nil
	default:
		fmt.Print(importUsageText)
		return fmt.Errorf("未知的 import 来源 %q", args[0])
	}
}

// runImportCNNVD 从 CNNVD 官方 XML 包导入漏洞记录。
//
// CNNVD 的数据接口需要前端签名（POST /cnnvdweb/tourist/sign + X-Appid /
// X-Timestamp 头），官方 XML 包下载入口同属签名 + 权限体系，
// 项目决定不做逆向抓取（见 docs/etl/cnnvd.md）：XML 包由管理员人工获取，
// 通过本命令导入。
//
// 入库通道与增量管线一致（etl.ImportXML → upsertRecord），因此可重入：
// 重复导入同一份 XML 包不会产生重复行。
func runImportCNNVD(args []string) error {
	fs := flag.NewFlagSet("import cnnvd", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), importUsageText) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Print(importUsageText)
		return errors.New("import cnnvd 缺少 XML 包路径")
	}
	if len(rest) > 1 {
		return errors.New("import cnnvd 只接受一个文件或目录")
	}
	if etlImportDisabled() {
		return errors.New("导入已通过 ETL_IMPORT_ENABLED 关闭，命令被拒绝")
	}

	files, err := cnnvdXMLFiles(rest[0])
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("目录 %s 里没有 XML 文件", rest[0])
	}

	dsn, err := config.DatabaseURL(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取数据库连接串失败：%w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	var (
		total    etl.ImportStats
		failures []string
	)
	for _, path := range files {
		// 中断（Ctrl-C）后不再继续下一个文件：用户意图就是停下来。
		if err := ctx.Err(); err != nil {
			failures = append(failures, fmt.Sprintf("%s：导入被中断", path))
			break
		}
		// 单个文件失败不中断整批：年度包之间相互独立，
		// 一个坏包不该让其它年份的数据也导不进来；最后统一以非 0 退出码报告。
		if err := importCNNVDFile(ctx, pool, path, &total); err != nil {
			failures = append(failures, err.Error())
			fmt.Printf("导入失败：%s（原因：%v）\n", path, err)
		}
	}
	fmt.Printf("导入完成：共 %d 条（新增 %d / 更新 %d / 失败 %d）\n",
		total.Total, total.Inserted, total.Updated, total.Failed)
	if len(failures) > 0 {
		return fmt.Errorf("有 %d 个 XML 包导入失败：%s", len(failures), strings.Join(failures, "；"))
	}
	return nil
}

// importCNNVDFile 导入单个 XML 包，并把统计累加进 total。
func importCNNVDFile(ctx context.Context, pool *pgxpool.Pool, path string, total *etl.ImportStats) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开 XML 包失败：%w", err)
	}
	defer func() { _ = f.Close() }()

	stats, err := etl.ImportXML(ctx, pool, cnnvdSource, f)
	if err != nil {
		fmt.Printf("导入中断：%s 已处理 %d 条（新增 %d / 更新 %d / 失败 %d）\n",
			path, stats.Total, stats.Inserted, stats.Updated, stats.Failed)
		return err
	}
	total.Total += stats.Total
	total.Inserted += stats.Inserted
	total.Updated += stats.Updated
	total.Failed += stats.Failed
	fmt.Printf("已导入 %s：共 %d 条（新增 %d / 更新 %d / 失败 %d）\n",
		path, stats.Total, stats.Inserted, stats.Updated, stats.Failed)
	return nil
}

// cnnvdSource 是 CNNVD 的来源标识（与解析器保持一致）。
const cnnvdSource = "cnnvd"

// etlImportDisabled 判断手工导入开关是否显式关闭。
//
// 实现放在 etl 包里，命令行与运维界面共用同一个开关：
// 关掉之后两条通道同时失效。
func etlImportDisabled() bool {
	return etl.ImportDisabled()
}

// cnnvdXMLFiles 列出要导入的 XML 包：给文件时返回它自己，给目录时返回目录下的 *.xml。
func cnnvdXMLFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("读取路径失败：%w", err)
	}
	if !info.IsDir() {
		if !strings.EqualFold(filepath.Ext(path), ".xml") {
			return nil, fmt.Errorf("不是 XML 文件：%s（请给 .xml 文件或包含 .xml 的目录）", path)
		}
		return []string{path}, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("读取目录失败：%w", err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".xml") {
			continue
		}
		files = append(files, filepath.Join(path, e.Name()))
	}
	sort.Strings(files)
	return files, nil
}

// assetDownloadTimeout 是全量资产下载的超时（资产约 685 MB，按需给足时间）。
const assetDownloadTimeout = 2 * time.Hour

// runImportCVElistV5 从 cvelistV5 全量归档导入 CVE 记录。
//
// 走的是与增量管线**同一条入库通道**（etl.ImportCVEArchive → upsertRecord），
// 因此可重入：重复导入不会产生重复行。
func runImportCVElistV5(args []string) error {
	fs := flag.NewFlagSet("import cvelistv5", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), importUsageText) }
	archive := fs.String("archive", "", "本地归档文件路径（双层 zip：*.zip.zip）")
	assetURL := fs.String("url", "", "全量资产地址")
	timeout := fs.Duration("timeout", 60*time.Second, "元数据请求超时")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *archive != "" && *assetURL != "" {
		return errors.New("--archive 与 --url 只能选一个")
	}

	dsn, err := config.DatabaseURL(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取数据库连接串失败：%w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	var (
		source io.ReadCloser
		desc   string
	)
	switch {
	case *archive != "":
		f, err := os.Open(*archive)
		if err != nil {
			return fmt.Errorf("打开归档失败：%w", err)
		}
		defer f.Close()
		source = f
		desc = *archive
	case *assetURL != "":
		body, size, err := downloadAsset(ctx, *assetURL)
		if err != nil {
			return err
		}
		defer body.Close()
		source = body
		desc = fmt.Sprintf("%s（约 %.1f MB）", *assetURL, float64(size)/(1<<20))
	default:
		url, size, err := latestFullArchiveURL(ctx, *timeout)
		if err != nil {
			return err
		}
		fmt.Printf("使用最新全量资产：%s（约 %.1f MB）\n", url, float64(size)/(1<<20))
		body, _, err := downloadAsset(ctx, url)
		if err != nil {
			return err
		}
		defer body.Close()
		source = body
		desc = url
	}

	fmt.Printf("开始导入 %s（解压后约 1.4 GB / 约 35 万条，可随时 Ctrl-C 中断）…\n", desc)
	stats, err := etl.ImportCVEArchive(ctx, pool, source)
	if err != nil {
		fmt.Printf("导入中断：已处理 %d 条（新增 %d / 更新 %d / 失败 %d）\n",
			stats.Total, stats.Inserted, stats.Updated, stats.Failed)
		return fmt.Errorf("导入失败：%w", err)
	}
	fmt.Printf("导入完成：共 %d 条（新增 %d / 更新 %d / 失败 %d）\n",
		stats.Total, stats.Inserted, stats.Updated, stats.Failed)
	return nil
}

// downloadAsset 下载归档资产，返回响应体流（调用方负责关闭）。
func downloadAsset(ctx context.Context, url string) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("构造下载请求失败：%w", err)
	}
	req.Header.Set("User-Agent", "DiTing-ETL/1.0 (+https://github.com/diting/diting)")
	client := &http.Client{Timeout: assetDownloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("下载归档失败：%w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, 0, fmt.Errorf("下载归档失败：HTTP %d", resp.StatusCode)
	}
	return resp.Body, resp.ContentLength, nil
}

// ghRelease 是 GitHub Releases API 的响应片段。
type ghRelease struct {
	// TagName 是发布标签。
	TagName string `json:"tag_name"`
	// Assets 是发布里的资产列表。
	Assets []struct {
		// Name 是资产文件名（如 2024-01-01_all_CVEs_at_midnight.zip.zip）。
		Name string `json:"name"`
		// Size 是资产字节数。
		Size int64 `json:"size"`
		// BrowserDownloadURL 是下载地址。
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// latestFullArchiveURL 查询 GitHub Releases API，返回最新全量资产的地址与大小。
//
// 上游每天发布两个资产：
//   - YYYY-MM-DD_all_CVEs_at_midnight.zip.zip —— 全量（约 685 MB，双层 zip）
//   - YYYY-MM-DD_delta_CVEs_at_0800Z.zip    —— 增量（约 0.7 MB）
//
// 注意：不能用 git/trees?recursive=1 枚举全量（实测 truncated=true，77310 条不完整）。
func latestFullArchiveURL(ctx context.Context, timeout time.Duration) (string, int64, error) {
	const apiURL = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", 0, fmt.Errorf("构造 Releases 请求失败：%w", err)
	}
	req.Header.Set("User-Agent", "DiTing-ETL/1.0 (+https://github.com/diting/diting)")
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("查询 GitHub Releases 失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("查询 GitHub Releases 失败：HTTP %d", resp.StatusCode)
	}

	var releases []ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return "", 0, fmt.Errorf("解析 GitHub Releases 响应失败：%w", err)
	}
	for _, rel := range releases {
		for _, a := range rel.Assets {
			name := strings.ToLower(a.Name)
			if strings.Contains(name, "all_cves_at_midnight") && strings.HasSuffix(name, ".zip") {
				return a.BrowserDownloadURL, a.Size, nil
			}
		}
	}
	names := make([]string, 0)
	for _, rel := range releases {
		for _, a := range rel.Assets {
			names = append(names, a.Name)
		}
	}
	return "", 0, fmt.Errorf("未在最新发布里找到全量资产（可用资产：%s）", strings.Join(names, ", "))
}

// printSummary 打印配置摘要；密钥类项目只打印是否已配置，不打印取值。
func printSummary(cfg *config.Config) {
	fmt.Printf("  监听地址          : %s\n", cfg.BindAddr)
	fmt.Printf("  公开来源          : %s\n", cfg.PublicOrigin)
	fmt.Printf("  日志级别          : %s\n", cfg.LogLevel)
	fmt.Printf("  会话 Cookie 安全  : %t\n", cfg.SessionCookieSecure)
	fmt.Printf("  会话有效期        : %s\n", cfg.SessionTTL)
	fmt.Printf("  WebAuthn RP       : id=%s origin=%s name=%s\n", cfg.WebAuthnRPID, cfg.WebAuthnRPOrigin, cfg.WebAuthnRPName)
	fmt.Printf("  数据库            : %s\n", maskDatabaseURL(cfg.DatabaseURL))
	fmt.Printf("  OTP 加密密钥      : %s\n", configured(cfg.OTPEncryptionKey != nil && len(cfg.OTPEncryptionKey) > 0))
	fmt.Printf("  安装令牌          : %s\n", configured(cfg.SetupToken != ""))
	fmt.Printf("  MCP 允许来源      : %s\n", strings.Join(cfg.MCPAllowedOrigins, ", "))
	fmt.Printf("  Embedding         : base=%s model=%s dim=%d timeout=%s api_key=%s\n",
		cfg.EmbeddingBaseURL, cfg.EmbeddingModel, cfg.EmbeddingDim, cfg.EmbeddingTimeout, configured(cfg.EmbeddingAPIKey != ""))
	fmt.Printf("  Rerank            : base=%s model=%s timeout=%s api_key=%s\n",
		cfg.RerankBaseURL, cfg.RerankModel, cfg.RerankTimeout, configured(cfg.RerankAPIKey != ""))
	fmt.Printf("  AI 代理           : %s\n", maskProxy(cfg.AIProxy))
	fmt.Printf("  ETL 数据源        : %s\n", strings.Join(cfg.ETLSources, ", "))
	fmt.Printf("  ETL OSV 生态      : %s\n", strings.Join(cfg.ETLOsvEcosystems, ", "))
	fmt.Printf("  ETL 同步间隔      : %s\n", cfg.ETLSyncInterval)
	fmt.Printf("  ETL HTTP 空闲超时 : %s\n", cfg.ETLHTTPTimeout)
	fmt.Printf("  ETL User-Agent    : %s\n", cfg.ETLUserAgent)
	fmt.Printf("  ETL 代理          : %s\n", maskProxy(cfg.ETLProxy))
	fmt.Printf("  ETL NVD API Key   : %s\n", configured(cfg.ETLNVDAPIKey != ""))
	fmt.Printf("  ETL AVD           : enabled=%t interval=%s\n", cfg.ETLAVDEnabled, cfg.ETLAVDCrawlInterval)
	fmt.Printf("  向量自动回填      : enabled=%t workers=%d batch=%d max_attempts=%d backoff=%s idle=%s\n",
		cfg.EmbeddingAutoBackfill, cfg.EmbeddingBackfillWorkers, cfg.EmbeddingBackfillBatch,
		cfg.EmbeddingBackfillMaxAttempts, cfg.EmbeddingBackfillBackoff, cfg.EmbeddingBackfillIdleInterval)
}

// configured 返回密钥是否已配置的说明，不泄漏取值。
func configured(ok bool) string {
	if ok {
		return "已配置"
	}
	return "未配置"
}

// maskDatabaseURL 隐藏数据库 URL 中的口令部分。
func maskDatabaseURL(raw string) string {
	at := strings.LastIndex(raw, "@")
	scheme := strings.Index(raw, "://")
	if at < 0 || scheme < 0 || at < scheme {
		return "已配置"
	}
	return raw[:scheme+3] + "***" + raw[at:]
}

// maskProxy 隐藏代理地址中的凭据（userinfo），保留 scheme://host:port。
//
// 代理 URL 可能带 `http://user:pass@host:port` 形式的凭据，直接打印会把口令写进日志；
// 解析失败时不回显原文，只提示已配置。
func maskProxy(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "未配置"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "已配置"
	}
	if u.User == nil {
		return raw
	}
	return u.Scheme + "://***@" + u.Host
}
