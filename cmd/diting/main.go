// Command diting 是谛听本地漏洞情报站的服务端可执行文件。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/store"
)

const usageText = `谛听 diting —— 本地漏洞情报站

用法：
  diting serve     启动 HTTP 服务（尚未实现）
  diting migrate   执行数据库迁移
                   目标为远程数据库时必须显式加 --allow-remote

配置全部来自环境变量，参见 .env.example 与设计文档 §13。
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
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runServe()
	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprint(fs.Output(), usageText) }
		allowRemote := fs.Bool("allow-remote", false, "允许对非本机数据库执行迁移（必须显式确认目标库）")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return runMigrate(*allowRemote)
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	default:
		fmt.Print(usageText)
		return fmt.Errorf("未知子命令 %q", args[0])
	}
}

// runServe 打印将要使用的配置摘要。HTTP 服务在后续任务实现。
func runServe() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}

	fmt.Println("将使用以下配置启动谛听：")
	printSummary(cfg)
	fmt.Println()
	fmt.Println("serve: not implemented yet")
	return nil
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
	fmt.Printf("  ETL HTTP 超时     : %s\n", cfg.ETLHTTPTimeout)
	fmt.Printf("  ETL User-Agent    : %s\n", cfg.ETLUserAgent)
	fmt.Printf("  ETL 代理          : %s\n", maskProxy(cfg.ETLProxy))
	fmt.Printf("  ETL NVD API Key   : %s\n", configured(cfg.ETLNVDAPIKey != ""))
	fmt.Printf("  ETL AVD           : enabled=%t interval=%s\n", cfg.ETLAVDEnabled, cfg.ETLAVDCrawlInterval)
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
