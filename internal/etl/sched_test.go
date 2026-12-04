package etl_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// schedAdapter 是最小可用的适配器：一次抓取返回固定批次。
type schedAdapter struct {
	name    string
	batch   etl.Batch
	err     error
	callsMu sync.Mutex
	calls   int
}

func (a *schedAdapter) Name() string { return a.name }

func (a *schedAdapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	a.callsMu.Lock()
	a.calls++
	a.callsMu.Unlock()
	if a.err != nil {
		return etl.Batch{}, a.err
	}
	return a.batch, nil
}

// callCount 返回 Fetch 被调用的次数。
func (a *schedAdapter) callCount() int {
	a.callsMu.Lock()
	defer a.callsMu.Unlock()
	return a.calls
}

// newSchedulerDB 建立已迁移的测试库。
func newSchedulerDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("迁移测试库失败：%v", err)
	}
	return pool
}

// TestSchedulerRunOnceRecordsSyncRun 验证一轮调度会为每个来源写一条 sync_runs。
func TestSchedulerRunOnceRecordsSyncRun(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	adapter := &schedAdapter{name: "fake"}
	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return []etl.Adapter{adapter}, nil
	}, etl.SchedulerOptions{})

	outcomes := sched.RunOnce(ctx)
	if len(outcomes) != 1 {
		t.Fatalf("期望 1 个来源结果，实际 %d：%+v", len(outcomes), outcomes)
	}
	if outcomes[0].Source != "fake" {
		t.Errorf("来源标识 = %q，期望 fake", outcomes[0].Source)
	}
	if outcomes[0].Err != nil {
		t.Fatalf("同步不应失败：%v", outcomes[0].Err)
	}
	if outcomes[0].Skipped {
		t.Error("正常情况下不应跳过")
	}
	if adapter.callCount() != 1 {
		t.Errorf("Fetch 调用次数 = %d，期望 1", adapter.callCount())
	}

	var status string
	var fetched int
	if err := pool.QueryRow(ctx,
		`SELECT status, fetched FROM sync_runs WHERE source = 'fake'`).Scan(&status, &fetched); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "ok" {
		t.Errorf("sync_runs.status = %q，期望 ok", status)
	}
}

// TestSchedulerRunOnceSkipsWhenLockHeld 验证锁被其它会话占用时该源本轮跳过且不写库。
func TestSchedulerRunOnceSkipsWhenLockHeld(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	adapter := &schedAdapter{name: "fake"}
	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return []etl.Adapter{adapter}, nil
	}, etl.SchedulerOptions{})

	// 用一条独立连接抢先上锁，模拟"另一个进程正在同步这个源"。
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取持锁连接失败：%v", err)
	}
	defer holder.Release()
	var got bool
	if err := holder.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, "diting:etl:fake").Scan(&got); err != nil {
		t.Fatalf("持有同步锁失败：%v", err)
	}
	if !got {
		t.Fatal("测试自身未能取得同步锁")
	}

	outcomes := sched.RunOnce(ctx)
	if len(outcomes) != 1 {
		t.Fatalf("期望 1 个来源结果，实际 %d", len(outcomes))
	}
	if !outcomes[0].Skipped {
		t.Fatalf("锁被占用时应标记跳过：%+v", outcomes[0])
	}
	if outcomes[0].Err != nil {
		t.Errorf("跳过不是错误，不应带 Err：%v", outcomes[0].Err)
	}
	if adapter.callCount() != 0 {
		t.Errorf("跳过时不应调用 Fetch，实际调用 %d 次", adapter.callCount())
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sync_runs`).Scan(&count); err != nil {
		t.Fatalf("统计 sync_runs 失败：%v", err)
	}
	if count != 0 {
		t.Errorf("跳过时不应写 sync_runs，实际 %d 行", count)
	}

	// 释放后应能正常同步，确认锁键与释放路径都正确。
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock(hashtext($1)::bigint)`, "diting:etl:fake"); err != nil {
		t.Fatalf("释放测试锁失败：%v", err)
	}
	outcomes = sched.RunOnce(ctx)
	if len(outcomes) != 1 || outcomes[0].Skipped || outcomes[0].Err != nil {
		t.Fatalf("释放锁后应正常同步：%+v", outcomes)
	}
	if adapter.callCount() != 1 {
		t.Errorf("释放锁后 Fetch 调用次数 = %d，期望 1", adapter.callCount())
	}
}

// TestSchedulerRunOnceIsolatesAdapterErrors 验证单个来源失败不影响其它来源。
func TestSchedulerRunOnceIsolatesAdapterErrors(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	bad := &schedAdapter{name: "bad", err: errors.New("上游 500")}
	good := &schedAdapter{name: "good"}

	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return []etl.Adapter{bad, good}, nil
	}, etl.SchedulerOptions{})

	outcomes := sched.RunOnce(ctx)
	if len(outcomes) != 2 {
		t.Fatalf("期望 2 个来源结果，实际 %d", len(outcomes))
	}
	if outcomes[0].Err == nil {
		t.Error("失败来源应带 Err")
	}
	if outcomes[1].Err != nil {
		t.Errorf("成功来源不应带 Err：%v", outcomes[1].Err)
	}

	var okCount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM sync_runs WHERE source = 'good' AND status = 'ok'`).Scan(&okCount); err != nil {
		t.Fatalf("统计 sync_runs 失败：%v", err)
	}
	if okCount != 1 {
		t.Errorf("成功来源应写 1 条 ok 记录，实际 %d", okCount)
	}
	var failedCount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM sync_runs WHERE source = 'bad' AND status = 'failed'`).Scan(&failedCount); err != nil {
		t.Fatalf("统计 sync_runs 失败：%v", err)
	}
	if failedCount != 1 {
		t.Errorf("失败来源应写 1 条 failed 记录，实际 %d", failedCount)
	}
}

// TestSchedulerRunOnceFactoryError 验证构造适配器失败时安静返回（不 panic、不同步）。
func TestSchedulerRunOnceFactoryError(t *testing.T) {
	pool := newSchedulerDB(t)

	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return nil, errors.New("来源配置非法")
	}, etl.SchedulerOptions{})

	if outcomes := sched.RunOnce(context.Background()); len(outcomes) != 0 {
		t.Fatalf("构造失败时不应产生来源结果：%+v", outcomes)
	}

	// 空来源集合同样安静返回。
	empty := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return nil, nil
	}, etl.SchedulerOptions{})
	if outcomes := empty.RunOnce(context.Background()); len(outcomes) != 0 {
		t.Fatalf("空来源时应无结果：%+v", outcomes)
	}
}

// TestSchedulerRunStopsOnContextCancel 验证 Run 在 ctx 取消后及时退出。
func TestSchedulerRunStopsOnContextCancel(t *testing.T) {
	pool := newSchedulerDB(t)

	adapter := &schedAdapter{name: "fake"}
	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return []etl.Adapter{adapter}, nil
	}, etl.SchedulerOptions{
		Interval: func(ctx context.Context) time.Duration { return time.Hour },
		Jitter:   time.Minute,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ctx 取消后 Run 未退出")
	}

	// 启动即等待：取消前不应做过任何同步。
	if adapter.callCount() != 0 {
		t.Errorf("等待期内不应同步，实际 Fetch %d 次", adapter.callCount())
	}
}

// TestSchedulerIntervalUsesRuntimeSetting 验证每轮重新读取间隔设置。
func TestSchedulerIntervalUsesRuntimeSetting(t *testing.T) {
	pool := newSchedulerDB(t)

	var mu sync.Mutex
	intervals := []time.Duration{10 * time.Millisecond, time.Hour}
	calls := 0
	sched := etl.NewScheduler(pool, func(ctx context.Context) ([]etl.Adapter, error) {
		return []etl.Adapter{&schedAdapter{name: "fake"}}, nil
	}, etl.SchedulerOptions{
		Interval: func(ctx context.Context) time.Duration {
			mu.Lock()
			defer mu.Unlock()
			d := intervals[min(calls, len(intervals)-1)]
			calls++
			return d
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	// 第一轮 10ms 后就会同步一次；随后切到 1 小时，用取消结束。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run 未退出")
	}

	var count int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM sync_runs WHERE source = 'fake'`).Scan(&count); err != nil {
		t.Fatalf("统计 sync_runs 失败：%v", err)
	}
	if count != 1 {
		t.Errorf("短间隔应先跑一轮，sync_runs 行数 = %d，期望 1", count)
	}
}
