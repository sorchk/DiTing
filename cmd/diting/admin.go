// 本文件实现谛听的管理子命令：diting setup-token 与 diting admin reset-password。
//
// 设计依据（设计文档 §5:172 CLI 清单、§7:518、§7:520）：
//   - diting setup-token：打印 / 生成初始化令牌（bootstrap token），供首次 /setup 调用使用；
//   - diting admin reset-password：本机破窗，重置系统账号密码并撤销其会话与 challenge。
//
// 单用户模式：系统只有一个账号，账号状态存在 system_settings 的 auth.* 键里，
// 没有 users 表，也没有「重置他人密码」这回事。
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
)

// adminUsageText 是 admin 子命令的用法说明。
const adminUsageText = `用法：
  diting admin reset-password [--allow-remote]

本机破窗：用新密码重置系统账号密码，并撤销其全部会话与未消费的 challenge。
新密码通过环境变量 DITING_NEW_PASSWORD 提供；未提供时生成随机密码并打印一次。

参数：
  --allow-remote   允许写入非本机数据库（必须显式确认目标库）

注意：本命令不执行数据库迁移，请先运行 diting migrate。
`

// setupTokenUsageText 是 setup-token 子命令的用法说明。
const setupTokenUsageText = `用法：
  diting setup-token [--allow-remote] [--generate]

打印初始化令牌（bootstrap token），用于首次调用 POST /api/v1/setup。

参数：
  --generate   若数据库中还没有令牌，则生成一个随机令牌并写入数据库
  --allow-remote   允许写入非本机数据库（必须显式确认目标库）

说明：
  令牌存在 system_settings 表（键 auth.setup_token，按 OTP_ENCRYPTION_KEY AES-GCM 加密）。
  环境变量 SETUP_TOKEN 显式配置时优先使用环境变量，本命令仅打印，不改库。
`

// setupTokenBytes 是生成的初始化令牌长度（字节）。
const setupTokenBytes = 32

// runAdmin 分发 admin 子命令。
func runAdmin(args []string) error {
	if len(args) == 0 {
		fmt.Print(adminUsageText)
		return errors.New("admin 缺少目标参数（当前支持 reset-password）")
	}
	switch args[0] {
	case "reset-password":
		return runAdminResetPassword(args[1:])
	case "help", "-h", "--help":
		fmt.Print(adminUsageText)
		return nil
	default:
		fmt.Print(adminUsageText)
		return fmt.Errorf("未知的 admin 目标 %q", args[0])
	}
}

// splitArgs 把 flag 参数与位置参数分开，返回 flag 参数在前、位置参数在后。
//
// flag 包遇到第一个非 flag 参数就停止解析，
// 而用法是 `diting admin reset-password <用户名> [--allow-remote]`：
// 标志在位置参数之后，直接交给 flag.Parse 会被漏掉。这里先重排再解析。
func splitArgs(args []string) (flagArgs, positional []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			continue
		}
		positional = append(positional, a)
	}
	return flagArgs, positional
}

// runAdminResetPassword 重置系统账号的密码（本机破窗，把自己锁在门外时的兜底）。
//
// 单用户模式下系统只有一个账号，账号状态存在 system_settings 的 auth.* 键里。
// 行为：
//   - 生成新密码（未提供 DITING_NEW_PASSWORD 时随机生成并打印一次）；
//   - 置 auth.must_change_password = TRUE，下次登录后必须自行改密；
//   - 撤销全部会话与未消费的 challenge；
//   - 写审计 user.password_reset_cli（操作者记为 system）。
func runAdminResetPassword(args []string) error {
	fs := flag.NewFlagSet("admin reset-password", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), adminUsageText) }
	allowRemote := fs.Bool("allow-remote", false, "允许写入非本机数据库（必须显式确认目标库）")
	flagArgs, _ := splitArgs(args)
	if err := fs.Parse(flagArgs); err != nil {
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
		return fmt.Errorf("拒绝在远程数据库 %s 上重置密码：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx := context.Background()
	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取 OTP 加密密钥失败：%w", err)
	}
	svc := settings.New(pool, encKey)

	hashValue, ok, err := svc.Get(ctx, settings.KeyAuthPasswordHash)
	if err != nil {
		return fmt.Errorf("读取系统账号状态失败：%w", err)
	}
	if !ok || strings.TrimSpace(fmt.Sprint(hashValue)) == "" {
		return errors.New("系统尚未初始化（没有 auth.password_hash），请先调用 POST /api/v1/setup")
	}
	username, _, err := svc.GetString(ctx, settings.KeyAuthUsername)
	if err != nil {
		return fmt.Errorf("读取系统账号名失败：%w", err)
	}
	if strings.TrimSpace(username) == "" {
		username = "DiTing"
	}

	newPassword := strings.TrimSpace(os.Getenv("DITING_NEW_PASSWORD"))
	generated := false
	if newPassword == "" {
		newPassword, err = generateRandomPassword()
		if err != nil {
			return fmt.Errorf("生成随机密码失败：%w", err)
		}
		generated = true
	}
	if len(newPassword) < 8 {
		return errors.New("新密码至少 8 位")
	}

	hash, err := auth.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("密码哈希失败：%w", err)
	}

	// 账号状态改动要在同一次写里完成：密码哈希、强制改密标记、失败计数清零、解锁。
	if err := svc.Set(ctx, settings.KeyAuthPasswordHash, hash, false); err != nil {
		return fmt.Errorf("重置密码失败：%w", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthMustChangePassword, true, false); err != nil {
		return fmt.Errorf("置强制改密标记失败：%w", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthFailedLoginAttempts, 0, false); err != nil {
		return fmt.Errorf("清零失败计数失败：%w", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthLockedUntil, "", false); err != nil {
		return fmt.Errorf("清除锁定失败：%w", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthPasswordUpdatedAt, time.Now().UTC().Format(time.RFC3339), false); err != nil {
		return fmt.Errorf("记录改密时间失败：%w", err)
	}

	if _, err := pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = NOW() WHERE revoked_at IS NULL`); err != nil {
		return fmt.Errorf("撤销会话失败：%w", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE auth_challenges SET consumed_at = NOW() WHERE consumed_at IS NULL`); err != nil {
		return fmt.Errorf("撤销未消费的 challenge 失败：%w", err)
	}

	recorder := audit.New(pool)
	if err := recorder.Write(ctx, audit.Event{
		Username: "system",
		Action:   audit.ActionUserPasswordResetCLI,
		Detail:   map[string]any{"username": username},
	}); err != nil {
		return fmt.Errorf("写审计失败：%w", err)
	}

	fmt.Printf("已重置系统账号 %s 的密码，并撤销其全部会话与未消费的 challenge。\n", username)
	if generated {
		fmt.Printf("新密码（只显示这一次）：%s\n", newPassword)
	}
	return nil
}

// runSetupToken 打印初始化令牌；带 --generate 时若库里没有则生成一个。
//
// 环境变量 SETUP_TOKEN 显式配置时优先使用它，本命令只打印、不改库。
func runSetupToken(args []string) error {
	fs := flag.NewFlagSet("setup-token", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), setupTokenUsageText) }
	generate := fs.Bool("generate", false, "库里没有令牌时生成一个")
	allowRemote := fs.Bool("allow-remote", false, "允许写入非本机数据库（必须显式确认目标库）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if envToken := strings.TrimSpace(os.Getenv("SETUP_TOKEN")); envToken != "" {
		fmt.Printf("初始化令牌（来自环境变量 SETUP_TOKEN）：%s\n", envToken)
		return nil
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
		return fmt.Errorf("拒绝在远程数据库 %s 上读写令牌：如确认目标库无误，请显式加 --allow-remote", target.display())
	}
	fmt.Printf("目标数据库：%s\n", target.display())

	ctx := context.Background()
	pool, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("连接数据库失败：%w", err)
	}
	defer pool.Close()

	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return fmt.Errorf("读取 OTP 加密密钥失败：%w", err)
	}
	svc := settings.New(pool, encKey)

	val, ok, err := svc.Get(ctx, settings.KeySetupToken)
	if err != nil {
		return fmt.Errorf("读取初始化令牌失败：%w", err)
	}
	if ok {
		token, valid := val.(string)
		if valid && token != "" {
			fmt.Printf("初始化令牌：%s\n", token)
			return nil
		}
	}

	if !*generate {
		fmt.Print("数据库里还没有初始化令牌。加 --generate 可生成一个。\n")
		return errors.New("未找到初始化令牌")
	}

	token, err := generateSetupToken(ctx, pool)
	if err != nil {
		return fmt.Errorf("生成初始化令牌失败：%w", err)
	}
	fmt.Printf("已生成初始化令牌：%s\n", token)
	return nil
}

// loadSetupToken 从系统设置表读取初始化令牌。
//
// 读不到（表里没有该键、密钥缺失、解密失败）时返回空串与 nil 错误：
// 令牌缺失不是致命问题，服务端仍可用环境变量配置的令牌。
func loadSetupToken(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return "", nil
	}
	svc := settings.New(pool, encKey)
	val, ok, err := svc.Get(ctx, settings.KeySetupToken)
	if err != nil {
		return "", nil
	}
	if !ok {
		return "", nil
	}
	token, _ := val.(string)
	return token, nil
}

// generateSetupToken 生成新的初始化令牌并存入系统设置表。
//
// 令牌以 secret 形式落库（AES-GCM 加密），明文只在返回值里出现一次。
func generateSetupToken(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	raw, err := randomToken(setupTokenBytes)
	if err != nil {
		return "", err
	}
	encKey, err := config.OTPEncryptionKey(os.Getenv)
	if err != nil {
		return "", err
	}
	svc := settings.New(pool, encKey)
	if err := svc.Set(ctx, settings.KeySetupToken, raw, true); err != nil {
		return "", err
	}
	return raw, nil
}

// generateRandomPassword 生成随机口令（base64url，无填充）。
func generateRandomPassword() (string, error) {
	return randomToken(setupTokenBytes)
}

// randomToken 生成 n 字节的随机令牌，返回 base64url 编码（无填充）。
func randomToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
