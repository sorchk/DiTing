package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
)

// TestLimiter_AccountLocksAfterFiveFailures 断言账号连续失败 5 次后被锁定 15 分钟。
func TestLimiter_AccountLocksAfterFiveFailures(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "frank")

	lim := auth.NewLimiter(pool)

	for i := 1; i <= 4; i++ {
		if err := lim.RecordFailure(ctx, &userID, "frank"); err != nil {
			t.Fatalf("第 %d 次记录失败返回错误：%v", i, err)
		}
		locked, _, err := lim.AccountLock(ctx, "frank")
		if err != nil {
			t.Fatalf("查询账号锁定状态失败：%v", err)
		}
		if locked {
			t.Fatalf("第 %d 次失败后不应锁定", i)
		}
	}

	if err := lim.RecordFailure(ctx, &userID, "frank"); err != nil {
		t.Fatalf("第 5 次记录失败返回错误：%v", err)
	}
	locked, until, err := lim.AccountLock(ctx, "frank")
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

// TestLimiter_ResetClearsFailures 断言成功登录后失败计数与锁定被清零。
func TestLimiter_ResetClearsFailures(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "grace")

	lim := auth.NewLimiter(pool)
	for i := 0; i < 5; i++ {
		if err := lim.RecordFailure(ctx, &userID, "grace"); err != nil {
			t.Fatalf("记录失败返回错误：%v", err)
		}
	}
	if err := lim.Reset(ctx, userID); err != nil {
		t.Fatalf("Reset 返回错误：%v", err)
	}

	locked, _, err := lim.AccountLock(ctx, "grace")
	if err != nil {
		t.Fatalf("查询账号锁定状态失败：%v", err)
	}
	if locked {
		t.Error("Reset 后不应仍处于锁定状态")
	}

	var attempts int
	if err := pool.QueryRow(ctx, `SELECT failed_login_attempts FROM users WHERE id = $1`, userID).Scan(&attempts); err != nil {
		t.Fatalf("查询失败计数失败：%v", err)
	}
	if attempts != 0 {
		t.Errorf("失败计数 = %d，期望 0", attempts)
	}
}

// TestLimiter_IPFailuresCountsOnlyRecentFailures 断言 IP 维度只统计最近一小时的失败记录。
func TestLimiter_IPFailuresCountsOnlyRecentFailures(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	rec := audit.New(pool)
	lim := auth.NewLimiter(pool)

	// 同一 IP 的 3 条失败记录。
	for i := 0; i < 3; i++ {
		if err := rec.Write(ctx, audit.Event{
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true, "username": "ghost"},
			IP:     "198.51.100.7",
		}); err != nil {
			t.Fatalf("写审计失败：%v", err)
		}
	}
	// 成功登录不计入失败数。
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": false, "username": "ghost"},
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
}

// TestLimiter_IPFailuresThreshold 断言 IP 维度的失败次数达到阈值后应被拒绝。
func TestLimiter_IPFailuresThreshold(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	rec := audit.New(pool)
	lim := auth.NewLimiter(pool)

	for i := 0; i < auth.MaxIPFailuresPerHour; i++ {
		if err := rec.Write(ctx, audit.Event{
			Action: audit.ActionLogin,
			Detail: map[string]any{"failed": true},
			IP:     "203.0.113.5",
		}); err != nil {
			t.Fatalf("写审计失败：%v", err)
		}
	}
	n, err := lim.IPFailures(ctx, "203.0.113.5")
	if err != nil {
		t.Fatalf("IPFailures 返回错误：%v", err)
	}
	if n < auth.MaxIPFailuresPerHour {
		t.Fatalf("失败次数 = %d，期望至少 %d", n, auth.MaxIPFailuresPerHour)
	}
	if !lim.IPBlocked(ctx, n) {
		t.Error("达到阈值后 IP 应被拒绝")
	}
	if lim.IPBlocked(ctx, n-1) {
		t.Error("未达到阈值时 IP 不应被拒绝")
	}
}

// TestLimiter_RecordFailureForUnknownUser 断言用户不存在时不写账号计数也不报错。
func TestLimiter_RecordFailureForUnknownUser(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	lim := auth.NewLimiter(pool)

	if err := lim.RecordFailure(ctx, nil, "nobody"); err != nil {
		t.Fatalf("RecordFailure 返回错误：%v", err)
	}
	locked, _, err := lim.AccountLock(ctx, "nobody")
	if err != nil {
		t.Fatalf("AccountLock 返回错误：%v", err)
	}
	if locked {
		t.Error("不存在的用户不应被锁定")
	}
}

// TestLimiter_UnknownAccountNeverLocked 断言不存在的账号不会被锁定。
func TestLimiter_UnknownAccountNeverLocked(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	lim := auth.NewLimiter(pool)

	for i := 0; i < 10; i++ {
		if err := lim.RecordFailure(ctx, nil, "ghost"); err != nil {
			t.Fatalf("RecordFailure 返回错误：%v", err)
		}
	}
	locked, _, err := lim.AccountLock(ctx, "ghost")
	if err != nil {
		t.Fatalf("AccountLock 返回错误：%v", err)
	}
	if locked {
		t.Error("不存在的账号不应被锁定")
	}
}

// TestLimiter_RecordFailureUnknownUserIDIgnored 断言传入未知用户 ID 时不 panic。
func TestLimiter_RecordFailureUnknownUserIDIgnored(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	lim := auth.NewLimiter(pool)

	unknown := uuid.New()
	if err := lim.RecordFailure(ctx, &unknown, "ghost"); err != nil {
		t.Fatalf("RecordFailure 返回错误：%v", err)
	}
}
