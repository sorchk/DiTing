package auth_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// TestLimiter_AccountFailureLocksAfterFive 断言账号连续失败 5 次后被锁定 15 分钟。
//
// 账号维度的状态存在 system_settings 的 auth.* 键下，不再有用户概念。
func TestLimiter_AccountFailureLocksAfterFive(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	lim := auth.NewLimiter(pool, svc)

	for i := 1; i <= 4; i++ {
		if err := lim.RecordFailure(ctx); err != nil {
			t.Fatalf("第 %d 次记录失败返回错误：%v", i, err)
		}
		locked, _, err := lim.AccountLock(ctx)
		if err != nil {
			t.Fatalf("查询账号锁定状态失败：%v", err)
		}
		if locked {
			t.Fatalf("第 %d 次失败后不应锁定", i)
		}
	}

	if err := lim.RecordFailure(ctx); err != nil {
		t.Fatalf("第 5 次记录失败返回错误：%v", err)
	}
	locked, until, err := lim.AccountLock(ctx)
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if !locked {
		t.Fatal("第 5 次失败后账号应被锁定")
	}
	remain := time.Until(until)
	if remain <= 0 || remain > auth.AccountLockDuration+time.Minute {
		t.Errorf("锁定剩余时长 = %s，期望在 (0, %s] 内", remain, auth.AccountLockDuration)
	}
}

// TestLimiter_AccountFailureCountIsPersisted 断言失败计数写进 system_settings。
func TestLimiter_AccountFailureCountIsPersisted(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	lim := auth.NewLimiter(pool, svc)

	for i := 1; i <= 3; i++ {
		if err := lim.RecordFailure(ctx); err != nil {
			t.Fatalf("第 %d 次记录失败返回错误：%v", i, err)
		}
		attempts, ok, err := svc.GetInt(ctx, settings.KeyAuthFailedLoginAttempts)
		if err != nil {
			t.Fatalf("读取失败计数失败：%v", err)
		}
		if !ok {
			t.Fatalf("第 %d 次失败后 %s 应存在", i, settings.KeyAuthFailedLoginAttempts)
		}
		if attempts != i {
			t.Errorf("失败计数 = %d，期望 %d", attempts, i)
		}
	}
}

// TestLimiter_LockedUntilIsRFC3339UTC 断言锁定时间写成 RFC3339 UTC。
//
// 格式必须与迁移搬迁来的值一致（2026-12-05T14:03:21Z），否则 AccountLock 解析不了。
func TestLimiter_LockedUntilIsRFC3339UTC(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	lim := auth.NewLimiter(pool, svc)
	for i := 0; i < auth.MaxAccountFailures; i++ {
		if err := lim.RecordFailure(ctx); err != nil {
			t.Fatalf("记录失败返回错误：%v", err)
		}
	}

	raw, ok, err := svc.GetString(ctx, settings.KeyAuthLockedUntil)
	if err != nil {
		t.Fatalf("读取锁定时间失败：%v", err)
	}
	if !ok {
		t.Fatalf("%s 应存在", settings.KeyAuthLockedUntil)
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("锁定时间 %q 不是 RFC3339：%v", raw, err)
	}
	if !strings.EqualFold(parsed.Location().String(), "UTC") && parsed.Location() != time.UTC {
		t.Errorf("锁定时间 %q 的时区不是 UTC", raw)
	}
}

// TestLimiter_ResetClearsLock 断言成功登录后失败计数与锁定被清零。
func TestLimiter_ResetClearsLock(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	lim := auth.NewLimiter(pool, svc)
	for i := 0; i < auth.MaxAccountFailures; i++ {
		if err := lim.RecordFailure(ctx); err != nil {
			t.Fatalf("记录失败返回错误：%v", err)
		}
	}
	locked, _, err := lim.AccountLock(ctx)
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if !locked {
		t.Fatal("第 5 次失败后账号应被锁定")
	}

	if err := lim.Reset(ctx); err != nil {
		t.Fatalf("Reset 返回错误：%v", err)
	}

	locked, until, err := lim.AccountLock(ctx)
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if locked {
		t.Error("Reset 后不应仍处于锁定状态")
	}
	if !until.IsZero() {
		t.Errorf("Reset 后解锁时间 = %s，应为零值", until)
	}

	attempts, ok, err := svc.GetInt(ctx, settings.KeyAuthFailedLoginAttempts)
	if err != nil {
		t.Fatalf("读取失败计数失败：%v", err)
	}
	if !ok {
		t.Fatalf("%s 应存在", settings.KeyAuthFailedLoginAttempts)
	}
	if attempts != 0 {
		t.Errorf("失败计数 = %d，期望 0", attempts)
	}
}

// TestLimiter_AccountLockExpired 断言过期的锁定时间不再算锁定。
func TestLimiter_AccountLockExpired(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	// 写一个已经过去的锁定时间。
	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if err := svc.Set(ctx, settings.KeyAuthLockedUntil, expired, false); err != nil {
		t.Fatalf("写入锁定时间失败：%v", err)
	}

	lim := auth.NewLimiter(pool, svc)
	locked, until, err := lim.AccountLock(ctx)
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if locked {
		t.Error("已过期的锁定时间不应算锁定")
	}
	if !until.IsZero() {
		t.Errorf("解锁时间 = %s，应为零值", until)
	}
}

// TestLimiter_AccountLockUnparsable 断言无法解析的锁定时间按未锁定处理。
func TestLimiter_AccountLockUnparsable(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	if err := svc.Set(ctx, settings.KeyAuthLockedUntil, "not-a-time", false); err != nil {
		t.Fatalf("写入锁定时间失败：%v", err)
	}

	lim := auth.NewLimiter(pool, svc)
	locked, until, err := lim.AccountLock(ctx)
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if locked {
		t.Error("无法解析的锁定时间不应算锁定")
	}
	if !until.IsZero() {
		t.Errorf("解锁时间 = %s，应为零值", until)
	}
}

// TestLimiter_AccountLockWithoutSettings 断言未配置设置服务时返回错误而不是 panic。
func TestLimiter_AccountLockWithoutSettings(t *testing.T) {
	lim := auth.NewLimiter(nil, nil)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("未配置设置服务不应 panic：%v", r)
		}
	}()
	if _, _, err := lim.AccountLock(context.Background()); err == nil {
		t.Error("未配置设置服务时应返回错误")
	}
}

// TestLimiter_IPDimensionUnchanged 断言 IP 维度的行为没有被账号维度的改造影响。
//
// IP 维度仍然查 audit_logs：失败记录数、阈值判定、冷却时间都不变。
func TestLimiter_IPDimensionUnchanged(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)
	rec := audit.New(pool)
	lim := auth.NewLimiter(pool, svc)

	// 同一 IP 的 3 条失败记录。
	for i := 0; i < 3; i++ {
		if err := rec.Write(ctx, audit.Event{
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true},
			IP:     "198.51.100.7",
		}); err != nil {
			t.Fatalf("写审计失败：%v", err)
		}
	}
	// 成功登录不计入失败数。
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": false},
		IP:     "198.51.100.7",
	}); err != nil {
		t.Fatalf("写审计失败：%v", err)
	}
	// 其他 IP 的失败记录不计入。
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": true},
		IP:     "198.51.100.8",
	}); err != nil {
		t.Fatalf("写审计失败：%v", err)
	}
	// 两小时前的失败记录不计入。
	if _, err := pool.Exec(ctx,
		`INSERT INTO audit_logs (action, detail, ip, created_at) VALUES ($1, $2::jsonb, $3, NOW() - INTERVAL '2 hours')`,
		audit.ActionLogin, `{"failed": true}`, "198.51.100.7"); err != nil {
		t.Fatalf("插入历史审计失败：%v", err)
	}

	n, err := lim.IPFailures(ctx, "198.51.100.7")
	if err != nil {
		t.Fatalf("IPFailures 返回错误：%v", err)
	}
	if n != 3 {
		t.Errorf("最近一小时失败次数 = %d，期望 3", n)
	}

	other, err := lim.IPFailures(ctx, "198.51.100.8")
	if err != nil {
		t.Fatalf("IPFailures 返回错误：%v", err)
	}
	if other != 1 {
		t.Errorf("另一个 IP 的失败次数 = %d，期望 1", other)
	}

	// 阈值判定不变。
	if lim.IPBlocked(ctx, auth.MaxIPFailuresPerHour-1) {
		t.Error("未达到阈值时 IP 不应被拒绝")
	}
	if !lim.IPBlocked(ctx, auth.MaxIPFailuresPerHour) {
		t.Error("达到阈值后 IP 应被拒绝")
	}

	// 未达阈值不冷却。
	blocked, until, err := lim.IPBlock(ctx, "198.51.100.7")
	if err != nil {
		t.Fatalf("IPBlock 返回错误：%v", err)
	}
	if blocked {
		t.Error("未达阈值时 IP 不应处于冷却期")
	}
	if !until.IsZero() {
		t.Errorf("冷却结束时间 = %s，应为零值", until)
	}
}

// TestLimiter_IPBlockCooldown 断言达到阈值后 IP 进入冷却期，时长不变。
func TestLimiter_IPBlockCooldown(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)
	rec := audit.New(pool)
	lim := auth.NewLimiter(pool, svc)

	for i := 0; i < auth.MaxIPFailuresPerHour; i++ {
		if err := rec.Write(ctx, audit.Event{
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true},
			IP:     "203.0.113.5",
		}); err != nil {
			t.Fatalf("写审计失败：%v", err)
		}
	}

	blocked, until, err := lim.IPBlock(ctx, "203.0.113.5")
	if err != nil {
		t.Fatalf("IPBlock 返回错误：%v", err)
	}
	if !blocked {
		t.Fatal("达到阈值后 IP 应处于冷却期")
	}
	remain := time.Until(until)
	if remain <= 0 || remain > auth.IPLockDuration+time.Minute {
		t.Errorf("冷却剩余时长 = %s，期望在 (0, %s] 内", remain, auth.IPLockDuration)
	}
}

// TestLimiter_IPBlockThresholdBoundary 断言 IP 冷却的阈值边界没有被改动。
//
// 差一次失败时不应冷却，达到阈值才冷却：阈值若被改成一个更小的数字，
// 这个用例会失败。
func TestLimiter_IPBlockThresholdBoundary(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)
	rec := audit.New(pool)
	lim := auth.NewLimiter(pool, svc)

	// 差一次失败。
	for i := 0; i < auth.MaxIPFailuresPerHour-1; i++ {
		if err := rec.Write(ctx, audit.Event{
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true},
			IP:     "203.0.113.9",
		}); err != nil {
			t.Fatalf("写审计失败：%v", err)
		}
	}

	blocked, _, err := lim.IPBlock(ctx, "203.0.113.9")
	if err != nil {
		t.Fatalf("IPBlock 返回错误：%v", err)
	}
	if blocked {
		t.Errorf("差一次失败时不应冷却（阈值 %d）", auth.MaxIPFailuresPerHour)
	}

	// 再补一次，达到阈值。
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": true},
		IP:     "203.0.113.9",
	}); err != nil {
		t.Fatalf("写审计失败：%v", err)
	}
	blocked, _, err = lim.IPBlock(ctx, "203.0.113.9")
	if err != nil {
		t.Fatalf("IPBlock 返回错误：%v", err)
	}
	if !blocked {
		t.Errorf("恰好达到阈值 %d 时应冷却", auth.MaxIPFailuresPerHour)
	}
}

// TestLimiter_IPFailuresInvalidIP 断言非法 IP 不报错且计数为 0。
func TestLimiter_IPFailuresInvalidIP(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)
	lim := auth.NewLimiter(pool, svc)

	n, err := lim.IPFailures(ctx, "not-an-ip")
	if err != nil {
		t.Fatalf("IPFailures 返回错误：%v", err)
	}
	if n != 0 {
		t.Errorf("非法 IP 的失败次数 = %d，期望 0", n)
	}
}
