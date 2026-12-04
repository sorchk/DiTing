package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/mcp"
	"github.com/diting/diting/internal/store"
)

// seedUsageText 是 seed 子命令的用法说明。
const seedUsageText = `用法：
  diting seed aliases [--allow-remote]

把内置的人工产品别名种子写入 product_aliases 表。

参数：
  --allow-remote   允许写入非本机数据库（必须显式确认目标库）

幂等：重复执行不会产生重复行（按 (alias_norm, vendor, product) 唯一键）。
`

// mcpTokenUsageText 是 mcp-token 子命令的用法说明。
const mcpTokenUsageText = `用法：
  diting mcp-token create --name <名称> [--user <用户名>] [--allow-remote]
  diting mcp-token list [--allow-remote]

create：创建一条 MCP 访问令牌，明文只显示这一次（库里只存 SHA-256 摘要）。
        --user 省略时用数据库中最早创建的启用管理员。
list：  列出全部令牌（只显示前缀、创建时间与最后使用时间）。

参数：
  --allow-remote   允许读写非本机数据库（必须显式确认目标库）
`

// runSeed 分发 seed 子命令。
func runSeed(args []string) error {
	if len(args) == 0 {
		fmt.Print(seedUsageText)
		return errors.New("seed 缺少目标参数（当前支持 aliases）")
	}
	switch args[0] {
	case "aliases":
		return runSeedAliases(args[1:])
	case "help", "-h", "--help":
		fmt.Print(seedUsageText)
		return nil
	default:
		fmt.Print(seedUsageText)
		return fmt.Errorf("未知的 seed 目标 %q", args[0])
	}
}

// runSeedAliases 写入内置的产品别名种子。
func runSeedAliases(args []string) error {
	fs := flag.NewFlagSet("seed aliases", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), seedUsageText) }
	allowRemote := fs.Bool("allow-remote", false, "允许写入非本机数据库（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dsn, err := config.DatabaseURL(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取数据库连接串失败：%w", err)
	}
	target, err := describeDatabaseTarget(dsn)
	if err != nil {
		return err
	}
	if !target.local && !*allowRemote {
		return fmt.Errorf("拒绝写入远程数据库 %s：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	aliases, err := etl.SeedAliases()
	if err != nil {
		return fmt.Errorf("读取内置别名种子失败：%w", err)
	}

	ctx := context.Background()
	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	var inserted, skipped int
	for _, alias := range aliases {
		tag, err := pool.Exec(ctx,
			`INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (alias_norm, vendor, product) DO NOTHING`,
			alias.AliasNorm, alias.Vendor, alias.Product, alias.AliasDisplay, alias.Source)
		if err != nil {
			return fmt.Errorf("写入别名 %q 失败：%w", alias.AliasNorm, err)
		}
		if tag.RowsAffected() > 0 {
			inserted++
		} else {
			skipped++
		}
	}
	fmt.Printf("别名种子写入完成：新增 %d 条，已存在 %d 条（共 %d 条）\n", inserted, skipped, len(aliases))
	return nil
}

// runMCPToken 分发 mcp-token 子命令。
func runMCPToken(args []string) error {
	if len(args) == 0 {
		fmt.Print(mcpTokenUsageText)
		return errors.New("mcp-token 缺少操作（当前支持 create、list）")
	}
	switch args[0] {
	case "create":
		return runMCPTokenCreate(args[1:])
	case "list":
		return runMCPTokenList(args[1:])
	case "help", "-h", "--help":
		fmt.Print(mcpTokenUsageText)
		return nil
	default:
		fmt.Print(mcpTokenUsageText)
		return fmt.Errorf("未知的 mcp-token 操作 %q", args[0])
	}
}

// runMCPTokenCreate 创建一条 MCP 访问令牌。
//
// M1 没有管理界面（前端在 M2），而 MCP 端点的验收必须有一个真实令牌，
// 因此这里提供命令行入口；M2 起同一能力会以 REST 接口暴露给管理界面。
func runMCPTokenCreate(args []string) error {
	fs := flag.NewFlagSet("mcp-token create", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), mcpTokenUsageText) }
	name := fs.String("name", "", "令牌名称（用于识别用途，例如 claude-desktop）")
	username := fs.String("user", "", "令牌归属的用户名（省略则用最早创建的启用管理员）")
	allowRemote := fs.Bool("allow-remote", false, "允许写入非本机数据库（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("必须用 --name 指定令牌名称（用于日后识别用途）")
	}

	ctx, pool, target, err := openCLIPool(*allowRemote, "写入令牌")
	if err != nil {
		return err
	}
	defer pool.Close()
	_ = target

	owner, err := resolveTokenOwner(ctx, pool, *username)
	if err != nil {
		return err
	}

	plaintext, id, err := mcp.CreateToken(ctx, pool, *name, owner.ID)
	if err != nil {
		return err
	}

	fmt.Printf("令牌已创建（id=%s，归属用户 %s）：\n\n", id, owner.Username)
	fmt.Printf("    %s\n\n", plaintext)
	fmt.Println("注意：明文只显示这一次，请立即保存到客户端配置；库里只存 SHA-256 摘要。")
	return nil
}

// runMCPTokenList 列出全部 MCP 令牌。
func runMCPTokenList(args []string) error {
	fs := flag.NewFlagSet("mcp-token list", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), mcpTokenUsageText) }
	allowRemote := fs.Bool("allow-remote", false, "允许读取非本机数据库（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, pool, _, err := openCLIPool(*allowRemote, "读取令牌")
	if err != nil {
		return err
	}
	defer pool.Close()

	tokens, err := mcp.ListTokens(ctx, pool)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		fmt.Println("当前没有任何 MCP 令牌。用 diting mcp-token create --name <名称> 创建。")
		return nil
	}

	fmt.Printf("%-38s  %-24s  %-14s  %-20s  %-20s  %s\n",
		"ID", "名称", "前缀", "创建时间", "最后使用", "状态")
	for _, t := range tokens {
		status := "有效"
		if t.RevokedAt != nil {
			status = "已吊销 " + *t.RevokedAt
		}
		lastUsed := "-"
		if t.LastUsedAt != nil {
			lastUsed = *t.LastUsedAt
		}
		fmt.Printf("%-38s  %-24s  %-14s  %-20s  %-20s  %s\n",
			t.ID, t.Name, t.Prefix, t.CreatedAt, lastUsed, status)
	}
	return nil
}

// tokenOwner 是令牌归属用户。
type tokenOwner struct {
	ID       uuid.UUID
	Username string
}

// resolveTokenOwner 找到令牌归属用户：指定用户名则按名字查，否则取最早创建的启用管理员。
func resolveTokenOwner(ctx context.Context, pool *pgxpool.Pool, username string) (tokenOwner, error) {
	var owner tokenOwner
	if username != "" {
		err := pool.QueryRow(ctx,
			`SELECT id, username FROM users WHERE username = $1`,
			username).Scan(&owner.ID, &owner.Username)
		if errors.Is(err, pgx.ErrNoRows) {
			return tokenOwner{}, fmt.Errorf("用户 %q 不存在", username)
		}
		if err != nil {
			return tokenOwner{}, fmt.Errorf("查询用户失败：%w", err)
		}
		return owner, nil
	}

	err := pool.QueryRow(ctx,
		`SELECT id, username FROM users
		  WHERE role = 'admin' AND is_active
		  ORDER BY created_at LIMIT 1`).Scan(&owner.ID, &owner.Username)
	if errors.Is(err, pgx.ErrNoRows) {
		return tokenOwner{}, errors.New("数据库里还没有启用的管理员，请先运行 diting setup-token 并完成初始化")
	}
	if err != nil {
		return tokenOwner{}, fmt.Errorf("查询管理员失败：%w", err)
	}
	return owner, nil
}

// openCLIPool 按 --allow-remote 的守卫打开数据库连接池。
func openCLIPool(allowRemote bool, action string) (context.Context, *pgxpool.Pool, databaseTarget, error) {
	dsn, err := config.DatabaseURL(os.Getenv)
	if err != nil {
		return nil, nil, databaseTarget{}, fmt.Errorf("读取数据库连接串失败：%w", err)
	}
	target, err := describeDatabaseTarget(dsn)
	if err != nil {
		return nil, nil, databaseTarget{}, err
	}
	if !target.local && !allowRemote {
		return nil, nil, databaseTarget{}, fmt.Errorf("拒绝在远程数据库 %s 上%s：如确认目标库无误，请显式加 --allow-remote", target.display(), action)
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx := context.Background()
	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, nil, databaseTarget{}, fmt.Errorf("连接数据库失败：%w", err)
	}
	return ctx, pool, target, nil
}
