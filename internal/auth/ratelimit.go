package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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
// 账号维度使用 users.failed_login_attempts 与 users.locked_until；
// IP 维度使用 audit_logs 中 action='auth.login' 且失败标记为 true 的记录。
type Limiter struct {
	pool *pgxpool.Pool
}

// NewLimiter 建立限流器。
func NewLimiter(pool *pgxpool.Pool) *Limiter {
	return &Limiter{pool: pool}
}

// AccountLock 查询账号是否处于锁定期。
//
// 返回 locked 为 true 时，until 是解锁时间；账号不存在或未锁定时 locked 为 false。
func (l *Limiter) AccountLock(ctx context.Context, username string) (bool, time.Time, error) {
	if l.pool == nil {
		return false, time.Time{}, errors.New("限流器未配置数据库连接池")
	}

	const q = `SELECT locked_until FROM users WHERE username = $1`
	var lockedUntil *time.Time
	err := l.pool.QueryRow(ctx, q, username).Scan(&lockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, fmt.Errorf("查询账号锁定状态失败：%w", err)
	}
	if lockedUntil == nil || !lockedUntil.After(time.Now()) {
		return false, time.Time{}, nil
	}
	return true, *lockedUntil, nil
}

// RecordFailure 记录一次账号维度的登录失败。
//
// userID 为 nil 时按用户名反查；账号不存在则不产生计数，也不返回错误。
// 失败次数达到 MaxAccountFailures 时把 locked_until 设为 now+AccountLockDuration。
func (l *Limiter) RecordFailure(ctx context.Context, userID *uuid.UUID, username string) error {
	if l.pool == nil {
		return errors.New("限流器未配置数据库连接池")
	}

	id := userID
	if id == nil {
		const q = `SELECT id FROM users WHERE username = $1`
		var found uuid.UUID
		err := l.pool.QueryRow(ctx, q, username).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			// 账号不存在，没有可计数的对象。
			return nil
		}
		if err != nil {
			return fmt.Errorf("查询用户失败：%w", err)
		}
		id = &found
	}

	const q = `UPDATE users
	              SET failed_login_attempts = failed_login_attempts + 1,
	                  locked_until = CASE WHEN failed_login_attempts + 1 >= $2 THEN $3 ELSE locked_until END
	            WHERE id = $1`
	if _, err := l.pool.Exec(ctx, q, *id, MaxAccountFailures, time.Now().Add(AccountLockDuration)); err != nil {
		return fmt.Errorf("记录登录失败次数失败：%w", err)
	}
	return nil
}

// Reset 清零账号失败计数与锁定标记（登录成功后调用）。
func (l *Limiter) Reset(ctx context.Context, userID uuid.UUID) error {
	if l.pool == nil {
		return errors.New("限流器未配置数据库连接池")
	}
	const q = `UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1`
	if _, err := l.pool.Exec(ctx, q, userID); err != nil {
		return fmt.Errorf("清零登录失败次数失败：%w", err)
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
