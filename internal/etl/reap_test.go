// 本文件是同步状态自愈（internal/etl/reap.go）的测试。
package etl_test

import (
	"context"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
)

// TestReapInterruptedRunsMarksStaleRows 断言残留的 running 记录会被收尾为失败。
//
// 场景：进程被 kill，一轮同步来不及收尾，sync_runs 里那行永远停在 running。
// 服务重启后必须把它收尾，否则界面一直显示「同步中」，手动触发还被 409 挡住。
func TestReapInterruptedRunsMarksStaleRows(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_started_at, last_status)
		VALUES ('nvd', NOW() - INTERVAL '2 hours', 'running')`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ('nvd', NOW() - INTERVAL '2 hours', 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	reaped, err := etl.ReapInterruptedRuns(ctx, pool, time.Now())
	if err != nil {
		t.Fatalf("收尾中断记录失败：%v", err)
	}
	if len(reaped) != 1 || reaped[0] != "nvd" {
		t.Fatalf("应收尾 nvd，实际 %v", reaped)
	}

	var status string
	var finished *time.Time
	var runErr string
	if err := pool.QueryRow(ctx, `
		SELECT status, finished_at, COALESCE(error, '')
		  FROM sync_runs WHERE source = 'nvd'`).Scan(&status, &finished, &runErr); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "failed" {
		t.Errorf("sync_runs.status = %q，期望 failed", status)
	}
	if finished == nil {
		t.Error("收尾后应写上 finished_at")
	}
	if runErr == "" {
		t.Error("收尾后应写上中断原因")
	}

	var lastStatus string
	if err := pool.QueryRow(ctx, `SELECT last_status FROM sync_state WHERE source = 'nvd'`).Scan(&lastStatus); err != nil {
		t.Fatalf("读取 sync_state 失败：%v", err)
	}
	if lastStatus != "failed" {
		t.Errorf("sync_state.last_status = %q，期望 failed", lastStatus)
	}
}

// TestReapInterruptedRunsSkipsSourceLockedByAnotherInstance 断言别的实例正在同步时不动它的记录。
//
// 这是多实例部署下的关键保护：A 实例正在同步 nvd，B 实例启动时不能把
// A 的 running 行误判为中断。
func TestReapInterruptedRunsSkipsSourceLockedByAnotherInstance(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_started_at, last_status)
		VALUES ('osv', NOW() - INTERVAL '2 hours', 'running')`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ('osv', NOW() - INTERVAL '2 hours', 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	// 另一实例正持有该来源的同步锁。
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取持锁连接失败：%v", err)
	}
	defer holder.Release()
	var got bool
	if err := holder.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, "diting:etl:osv").Scan(&got); err != nil {
		t.Fatalf("持有同步锁失败：%v", err)
	}
	if !got {
		t.Fatal("测试自身未能取得同步锁")
	}

	reaped, err := etl.ReapInterruptedRuns(ctx, pool, time.Now())
	if err != nil {
		t.Fatalf("收尾中断记录失败：%v", err)
	}
	if len(reaped) != 0 {
		t.Fatalf("别的实例正在同步时不应收尾，实际 %v", reaped)
	}

	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM sync_runs WHERE source = 'osv'`).Scan(&status); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "running" {
		t.Errorf("sync_runs.status = %q，期望保持 running", status)
	}
}

// TestReapInterruptedRunsKeepsFreshRuns 断言刚开始的运行不会被收尾。
//
// 判定依据是 started_at 早于截止时刻：本次进程自己刚登记的运行
// （或另一个实例刚登记的）都不能被当成残留。
func TestReapInterruptedRunsKeepsFreshRuns(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ('cvelistv5', NOW(), 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	// 截止时刻取一分钟前：这一行 started_at 更晚，属于新鲜运行。
	reaped, err := etl.ReapInterruptedRuns(ctx, pool, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatalf("收尾中断记录失败：%v", err)
	}
	if len(reaped) != 0 {
		t.Fatalf("新鲜运行不应被收尾，实际 %v", reaped)
	}

	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM sync_runs WHERE source = 'cvelistv5'`).Scan(&status); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "running" {
		t.Errorf("sync_runs.status = %q，期望保持 running", status)
	}
}

// TestReapInterruptedRunsKeepsPreviousError 断言收尾时保留原有的失败原因。
//
// sync_state.last_error 里往往存着上一轮真正的错误（例如 NVD 的超时）。
// 收尾只是补一个「被中断」的说明，不能把有用的错误覆盖掉。
func TestReapInterruptedRunsKeepsPreviousError(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_status, last_error)
		VALUES ('nvd', 'running', '来源 nvd 抓取失败：context deadline exceeded')`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ('nvd', NOW() - INTERVAL '2 hours', 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	if _, err := etl.ReapInterruptedRuns(ctx, pool, time.Now()); err != nil {
		t.Fatalf("收尾中断记录失败：%v", err)
	}

	var lastError string
	if err := pool.QueryRow(ctx, `SELECT last_error FROM sync_state WHERE source = 'nvd'`).Scan(&lastError); err != nil {
		t.Fatalf("读取 sync_state 失败：%v", err)
	}
	if lastError != "来源 nvd 抓取失败：context deadline exceeded" {
		t.Errorf("last_error = %q，期望保留原有错误信息", lastError)
	}
}

// TestSourceLockHeld 断言锁探测能区分「有人在跑」与「只是残留」。
func TestSourceLockHeld(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	held, err := etl.SourceLockHeld(ctx, pool, "avd")
	if err != nil {
		t.Fatalf("探测同步锁失败：%v", err)
	}
	if held {
		t.Error("没有实例持锁时不应报告为运行中")
	}

	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取持锁连接失败：%v", err)
	}
	defer holder.Release()
	var got bool
	if err := holder.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, "diting:etl:avd").Scan(&got); err != nil {
		t.Fatalf("持有同步锁失败：%v", err)
	}
	if !got {
		t.Fatal("测试自身未能取得同步锁")
	}

	held, err = etl.SourceLockHeld(ctx, pool, "avd")
	if err != nil {
		t.Fatalf("探测同步锁失败：%v", err)
	}
	if !held {
		t.Error("有实例持锁时应报告为运行中")
	}
}
