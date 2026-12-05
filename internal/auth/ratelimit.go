package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/settings"
)

// 登录限流参数（设计文档 §7）。
const (
	// MaxAccountFailures 是账号维度连续失败次数上限，超过即锁定。
	MaxAccountFailures = 5
	// AccountLockDuration 是账号锁定时长。
	AccountLockDuration = 15 * time.Minute
	// MaxIPFailuresPerHour 是同 IP 每小时失败次数上限。
	MaxIPFailuresPerHour = 20
	// IPLockDuration 是 IP 维度被拒绝的冷却时长。
	IPLockDuration = 15 * time.Minute
	// ipFailureWindow 是 IP 失败计数的统计窗口。
	ipFailureWindow = time.Hour
)

// Limiter 负责登录失败限流。
//
// 账号维度使用 system_settings 的 auth.failed_login_attempts 与 auth.locked_until；
// IP 维度使用 audit_logs 中 action='auth.login' 且失败标记为 true 的记录。
type Limiter struct {
	pool     *pgxpool.Pool
	settings *settings.Service
}

// NewLimiter 建立限流器。
//
// svc 是设置服务，账号维度的计数与锁定状态都读写它管理的 system_settings。
func NewLimiter(pool *pgxpool.Pool, svc *settings.Service) *Limiter {
	return &Limiter{pool: pool, settings: svc}
}

// AccountLock 查询账号是否处于锁定期。
//
// 返回 locked 为 true 时，until 是解锁时间；未锁定时 locked 为 false 且 until 为零值。
// 锁定截止时间以 RFC3339（UTC）存在 auth.locked_until；空值或无法解析都按未锁定处理。
func (l *Limiter) AccountLock(ctx context.Context) (bool, time.Time, error) {
	if l.settings == nil {
		return false, time.Time{}, errors.New("限流器未配置设置服务")
	}

	raw, _, err := l.settings.GetString(ctx, settings.KeyAuthLockedUntil)
	if err != nil {
		return false, time.Time{}, fmt.Errorf("读取账号锁定状态失败：%w", err)
	}
	if strings.TrimSpace(raw) == "" {
		return false, time.Time{}, nil
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		// 锁定时间损坏时按未锁定处理，避免把人永久挡在门外。
		return false, time.Time{}, nil
	}
	if !until.After(time.Now()) {
		return false, time.Time{}, nil
	}
	return true, until, nil
}

// RecordFailure 记录一次账号维度的登录失败。
//
// 单用户模式下只有一个账号，失败次数记在 auth.failed_login_attempts；
// 达到 MaxAccountFailures 次时把 auth.locked_until 设为 now+AccountLockDuration。
func (l *Limiter) RecordFailure(ctx context.Context) error {
	if l.settings == nil {
		return errors.New("限流器未配置设置服务")
	}

	attempts, _, err := l.settings.GetInt(ctx, settings.KeyAuthFailedLoginAttempts)
	if err != nil {
		return fmt.Errorf("读取登录失败次数失败：%w", err)
	}
	attempts++
	if err := l.settings.Set(ctx, settings.KeyAuthFailedLoginAttempts, attempts, false); err != nil {
		return fmt.Errorf("写入登录失败次数失败：%w", err)
	}

	if attempts >= MaxAccountFailures {
		until := time.Now().Add(AccountLockDuration).UTC().Format(time.RFC3339)
		if err := l.settings.Set(ctx, settings.KeyAuthLockedUntil, until, false); err != nil {
			return fmt.Errorf("写入账号锁定时间失败：%w", err)
		}
	}
	return nil
}

// Reset 清零账号失败计数与锁定标记（登录成功后调用）。
func (l *Limiter) Reset(ctx context.Context) error {
	if l.settings == nil {
		return errors.New("限流器未配置设置服务")
	}
	if err := l.settings.Set(ctx, settings.KeyAuthFailedLoginAttempts, 0, false); err != nil {
		return fmt.Errorf("清零登录失败次数失败：%w", err)
	}
	// 空字符串表示未锁定，与迁移搬迁过来的旧值语义一致。
	if err := l.settings.Set(ctx, settings.KeyAuthLockedUntil, "", false); err != nil {
		return fmt.Errorf("清除账号锁定时间失败：%w", err)
	}
	return nil
}

// IPFailures 统计最近一小时内来自该 IP 的失败登录次数。
//
// 数据来自审计日志（action='auth.login' 且 detail.failed=true）。
func (l *Limiter) IPFailures(ctx context.Context, ip string) (int, error) {
	if l.pool == nil {
		return 0, errors.New("限流器未配置数据库连接池")
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		// 非法 IP 无法统计，直接返回 0。
		return 0, nil
	}

	const q = `SELECT COUNT(*)
	             FROM audit_logs
	            WHERE action = 'auth.login'
	              AND ip = $1
	              AND detail->>'failed' = 'true'
	              AND created_at > NOW() - $2::interval`
	var count int
	if err := l.pool.QueryRow(ctx, q, addr, ipFailureWindow).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计 IP 登录失败次数失败：%w", err)
	}
	return count, nil
}

// IPBlocked 判断失败次数是否已达到 IP 维度阈值。
func (l *Limiter) IPBlocked(_ context.Context, failures int) bool {
	return failures >= MaxIPFailuresPerHour
}

// IPBlock 判断该 IP 是否处于冷却期，并返回冷却结束时间。
//
// 判定规则（设计文档 §7）：最近一小时失败次数达到 MaxIPFailuresPerHour 时，
// 从最近一次失败起冷却 IPLockDuration；冷却期内拒绝该 IP 的登录请求。
// 冷却结束后计数窗口自然滑动，IP 重新可用。
func (l *Limiter) IPBlock(ctx context.Context, ip string) (bool, time.Time, error) {
	if l.pool == nil {
		return false, time.Time{}, errors.New("限流器未配置数据库连接池")
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		// 非法 IP 无法统计，按未封禁处理。
		return false, time.Time{}, nil
	}

	const q = `SELECT COUNT(*), MAX(created_at)
	             FROM audit_logs
	            WHERE action = 'auth.login'
	              AND ip = $1
	              AND detail->>'failed' = 'true'
	              AND created_at > NOW() - $2::interval`
	var (
		count    int
		lastFail *time.Time
	)
	if err := l.pool.QueryRow(ctx, q, addr, ipFailureWindow).Scan(&count, &lastFail); err != nil {
		return false, time.Time{}, fmt.Errorf("统计 IP 登录失败次数失败：%w", err)
	}
	if count < MaxIPFailuresPerHour || lastFail == nil {
		return false, time.Time{}, nil
	}

	until := lastFail.Add(IPLockDuration)
	if !until.After(time.Now()) {
		return false, time.Time{}, nil
	}
	return true, until, nil
}
