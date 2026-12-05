// 本文件是同步状态查询层（internal/etl/status.go）的测试（M3-04）。
package etl_test

import (
	"context"
	"testing"

	"github.com/diting/diting/internal/etl"
)

// TestListSourceStatusesEmpty 断言库里没有同步记录时，仍会列出已启用的来源。
//
// 这是运维界面的第一屏：全新部署一条数据都没同步过，
// 界面不能是空白——用户要能看到「配了哪些源、还没跑过」。
func TestListSourceStatusesEmpty(t *testing.T) {
	pool := newSchedulerDB(t)

	statuses, err := etl.ListSourceStatuses(context.Background(), pool, []string{"nvd", "osv"})
	if err != nil {
		t.Fatalf("查询同步状态失败：%v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("应列出 2 个来源，实际 %d", len(statuses))
	}
	for _, st := range statuses {
		if !st.Enabled {
			t.Errorf("来源 %s 应为启用状态", st.Source)
		}
		if st.Running {
			t.Errorf("来源 %s 不应显示为运行中", st.Source)
		}
		if st.RecentRun != nil {
			t.Errorf("来源 %s 从未同步过，recent_run 应为空", st.Source)
		}
	}
	// 结果按来源名排序，保证界面顺序稳定。
	if statuses[0].Source != "nvd" || statuses[1].Source != "osv" {
		t.Errorf("结果应按来源名排序，实际 %s, %s", statuses[0].Source, statuses[1].Source)
	}
}

// TestListSourceStatusesWithState 断言已有同步记录时状态、统计能正确读出。
func TestListSourceStatusesWithState(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_started_at, last_success_at, last_status, last_error, records_total)
		VALUES ('nvd', NOW(), NOW(), 'ok', '', 12345)`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, finished_at, status, fetched, upserted, failed)
		VALUES ('nvd', NOW() - INTERVAL '1 minute', NOW(), 'ok', 100, 90, 1)`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	statuses, err := etl.ListSourceStatuses(ctx, pool, []string{"nvd"})
	if err != nil {
		t.Fatalf("查询同步状态失败：%v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("应列出 1 个来源，实际 %d", len(statuses))
	}
	st := statuses[0]
	if st.Source != "nvd" {
		t.Errorf("来源 = %q，期望 nvd", st.Source)
	}
	if st.LastStatus != "ok" {
		t.Errorf("最近状态 = %q，期望 ok", st.LastStatus)
	}
	if st.RecordsTotal != 12345 {
		t.Errorf("累计条数 = %d，期望 12345", st.RecordsTotal)
	}
	if st.LastStartedAt == nil || st.LastSuccessAt == nil {
		t.Errorf("开始/成功时间不应为空：%+v", st)
	}
	if st.RecentRun == nil {
		t.Fatal("recent_run 不应为空")
	}
	if st.RecentRun.Upserted != 90 || st.RecentRun.Fetched != 100 || st.RecentRun.Failed != 1 {
		t.Errorf("最近一次统计不符：%+v", st.RecentRun)
	}
	if st.Running {
		t.Error("已完成的运行不应显示为运行中")
	}
}

// TestListSourceStatusesRunning 断言有 running 的 sync_runs 时来源显示为运行中。
//
// 这里特意用 sync_runs 而不是 sync_state 判断「正在跑」：
// 进程被杀时 sync_state.last_status 会永远停在 running，不能作为依据。
func TestListSourceStatusesRunning(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_started_at, last_status)
		VALUES ('osv', NOW(), 'running')`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ('osv', NOW(), 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	statuses, err := etl.ListSourceStatuses(ctx, pool, []string{"osv"})
	if err != nil {
		t.Fatalf("查询同步状态失败：%v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("应列出 1 个来源，实际 %d", len(statuses))
	}
	if !statuses[0].Running {
		t.Error("有 running 的 sync_runs 时应显示为运行中")
	}
}

// TestListSourceStatusesDisabled 断言库里出现但配置里已停用的来源仍会列出（Enabled=false）。
//
// 停用不等于消失：运维要能看到「这个源以前跑过，现在停用了」。
func TestListSourceStatusesDisabled(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, last_status, records_total)
		VALUES ('cnnvd', 'ok', 100)`); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}

	statuses, err := etl.ListSourceStatuses(ctx, pool, []string{"nvd"})
	if err != nil {
		t.Fatalf("查询同步状态失败：%v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("应列出 2 个来源（库里的 cnnvd + 配置里的 nvd），实际 %d", len(statuses))
	}
	var cnnvd *etl.SourceStatus
	for i := range statuses {
		if statuses[i].Source == "cnnvd" {
			cnnvd = &statuses[i]
		}
	}
	if cnnvd == nil {
		t.Fatal("库里出现过的来源不应被隐藏")
	}
	if cnnvd.Enabled {
		t.Error("配置里没有的来源 Enabled 应为 false")
	}
}

// TestListRecentRunsPicksLatest 断言每个来源只返回最近一次运行。
func TestListRecentRunsPicksLatest(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, finished_at, status, fetched, upserted)
		VALUES ('nvd', NOW() - INTERVAL '2 hours', NOW() - INTERVAL '2 hours', 'ok', 10, 10),
		       ('nvd', NOW() - INTERVAL '1 hour',  NOW() - INTERVAL '1 hour',  'ok', 20, 20)`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	runs, err := etl.ListRecentRuns(ctx, pool)
	if err != nil {
		t.Fatalf("查询同步流水失败：%v", err)
	}
	list := runs["nvd"]
	if len(list) != 1 {
		t.Fatalf("每个来源应只返回一条最近记录，实际 %d 条", len(list))
	}
	if list[0].Upserted != 20 {
		t.Errorf("应返回最近一次运行（upserted=20），实际 %d", list[0].Upserted)
	}
}

// TestListSourceStatusesNilPool 断言未配置连接池时返回错误而不是崩溃。
func TestListSourceStatusesNilPool(t *testing.T) {
	if _, err := etl.ListSourceStatuses(context.Background(), nil, nil); err == nil {
		t.Error("连接池为 nil 时应返回错误")
	}
}
