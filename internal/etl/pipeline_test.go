package etl_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// ---------------------------------------------------------------------------
// 测试脚手架
// ---------------------------------------------------------------------------

// fakeAdapter 是测试用的来源适配器：按顺序返回预设批次，或直接返回错误。
type fakeAdapter struct {
	name    string
	batches []etl.Batch
	err     error
	cursors []etl.Cursor
}

func (f *fakeAdapter) Name() string { return f.name }

func (f *fakeAdapter) Fetch(_ context.Context, cur etl.Cursor) (etl.Batch, error) {
	f.cursors = append(f.cursors, cur)
	if f.err != nil {
		return etl.Batch{}, f.err
	}
	if len(f.batches) == 0 {
		return etl.Batch{}, nil
	}
	b := f.batches[0]
	f.batches = f.batches[1:]
	return b, nil
}

// newTestPool 建立独立的测试库（含全部迁移）。
func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("执行数据库迁移失败：%v", err)
	}
	return pool
}

// newRecord 构造一条常规来源记录。
func newRecord(source, sourceID, primaryID string) domain.SourceRecord {
	return domain.SourceRecord{
		Source:   source,
		SourceID: sourceID,
		Raw:      json.RawMessage(`{"id":"` + sourceID + `"}`),
		Vulnerability: domain.Vulnerability{
			PrimaryID:    primaryID,
			VulnType:     "远程代码执行",
			Title:        "示例漏洞 " + primaryID,
			Description:  "示例描述",
			Severity:     domain.SeverityHigh,
			CVSSv3Score:  f64(9.8),
			CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			PublishedAt:  tm("2024-01-01T00:00:00Z"),
			ModifiedAt:   tm("2024-02-01T00:00:00Z"),
			RefURLs:      []string{"https://example.test/" + primaryID},
		},
		Affected: []domain.AffectedProduct{{
			Source:              source,
			Vendor:              "example",
			Product:             "example-lib",
			ProductDisplay:      "Example Lib",
			RangeKind:           "semver",
			VersionStart:        "1.0.0",
			VersionEnd:          "1.2.0",
			VersionEndInclusive: true,
		}},
	}
}

// mustCount 断言查询结果行数。
func mustCount(t *testing.T, pool *pgxpool.Pool, want int, query string, args ...any) {
	t.Helper()
	var got int
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&got); err != nil {
		t.Fatalf("查询失败（%s）：%v", query, err)
	}
	if got != want {
		t.Fatalf("查询 %s 得到 %d 行，期望 %d 行", query, got, want)
	}
}

// mustText 断言查询结果字符串。
func mustText(t *testing.T, pool *pgxpool.Pool, query string, args ...any) string {
	t.Helper()
	var got string
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&got); err != nil {
		t.Fatalf("查询失败（%s）：%v", query, err)
	}
	return got
}

// ---------------------------------------------------------------------------
// 计划 Step 1 用例
// ---------------------------------------------------------------------------

// TestUpsertsRecord：一条记录应写入漏洞主表、来源明细、受影响产品与向量队列。
func TestUpsertsRecord(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	adapter := &fakeAdapter{
		name: "nvd",
		batches: []etl.Batch{{
			Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")},
			Next:    etl.Cursor{ETag: "etag-1"},
		}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	res, err := pipeline.Run(ctx, "nvd")
	if err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if res.Fetched != 1 || res.Upserted != 1 || res.Failed != 0 {
		t.Fatalf("同步统计 = %+v，期望 fetched=1 upserted=1 failed=0", res)
	}

	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerability_sources`)
	mustCount(t, pool, 1, `SELECT count(*) FROM affected_products`)
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs`)

	if got := mustText(t, pool, `SELECT primary_id FROM vulnerabilities`); got != "CVE-2024-0001" {
		t.Fatalf("primary_id = %q，期望 %q", got, "CVE-2024-0001")
	}
	if got := mustText(t, pool, `SELECT title FROM vulnerabilities`); got != "示例漏洞 CVE-2024-0001" {
		t.Fatalf("title = %q，期望合并后的标题", got)
	}
	if got := mustText(t, pool, `SELECT severity FROM vulnerabilities`); got != "high" {
		t.Fatalf("severity = %q，期望 %q", got, "high")
	}
	if got := mustText(t, pool, `SELECT status FROM vulnerabilities`); got != "active" {
		t.Fatalf("status = %q，期望 %q", got, "active")
	}
	if got := mustText(t, pool, `SELECT status FROM embedding_jobs`); got != "pending" {
		t.Fatalf("向量任务状态 = %q，期望 %q", got, "pending")
	}
}

// TestIdempotent：同一批记录重复入库，行数与内容都不变。
func TestIdempotent(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	batch := etl.Batch{
		Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")},
		Next:    etl.Cursor{ETag: "etag-1"},
	}
	adapter := &fakeAdapter{name: "nvd", batches: []etl.Batch{batch, batch}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	for i := 0; i < 2; i++ {
		res, err := pipeline.Run(ctx, "nvd")
		if err != nil {
			t.Fatalf("第 %d 次同步失败：%v", i+1, err)
		}
		if res.Upserted != 1 || res.Failed != 0 {
			t.Fatalf("第 %d 次同步统计 = %+v，期望 upserted=1 failed=0", i+1, res)
		}
	}

	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerability_sources`)
	mustCount(t, pool, 1, `SELECT count(*) FROM affected_products`)

	// 幂等重入不应产生重复的向量待办。
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs`)

	// 来源明细仍指向同一个漏洞。
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
}

// TestRekeyToCVE：先以国内 ID 入库，后续记录声明 CVE 主键时应重键。
func TestRekeyToCVE(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	cnnvd := newRecord("cnnvd", "CNNVD-2024-1111", "CNNVD-2024-1111")
	nvd := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	// NVD 记录通过参考链接声明了 CNNVD 编号，两者指向同一漏洞。
	nvd.Vulnerability.RefURLs = append(nvd.Vulnerability.RefURLs, "https://cnnvd.example.test/CNNVD-2024-1111")

	adapter := &fakeAdapter{
		name:    "mixed",
		batches: []etl.Batch{{Records: []domain.SourceRecord{cnnvd}}, {Records: []domain.SourceRecord{nvd}}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	if _, err := pipeline.Run(ctx, "mixed"); err != nil {
		t.Fatalf("首次同步失败：%v", err)
	}
	if _, err := pipeline.Run(ctx, "mixed"); err != nil {
		t.Fatalf("二次同步失败：%v", err)
	}

	// 两个来源合并成一行，规范 ID 按回退链改为 CVE。
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	if got := mustText(t, pool, `SELECT primary_id FROM vulnerabilities`); got != "CVE-2024-0001" {
		t.Fatalf("primary_id = %q，期望重键为 %q", got, "CVE-2024-0001")
	}
	// 两条来源明细都改挂到保留漏洞上。
	mustCount(t, pool, 2, `SELECT count(*) FROM vulnerability_sources`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
	mustCount(t, pool, 2, `SELECT count(*) FROM affected_products`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM affected_products`)
}

// TestMergeTwoRecords：命中两行时合并为一行，并级联改挂明细。
func TestMergeTwoRecords(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	cnnvd := newRecord("cnnvd", "CNNVD-2024-1111", "CNNVD-2024-1111")
	nvd := newRecord("nvd", "CVE-2024-2222", "CVE-2024-2222")
	bridge := newRecord("osv", "OSV-2024-3333", "CVE-2024-2222")
	bridge.Vulnerability.RefURLs = append(bridge.Vulnerability.RefURLs, "https://cnnvd.example.test/CNNVD-2024-1111")

	adapter := &fakeAdapter{
		name: "mixed",
		batches: []etl.Batch{
			{Records: []domain.SourceRecord{cnnvd}},
			{Records: []domain.SourceRecord{nvd}},
			{Records: []domain.SourceRecord{bridge}},
		},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	for i := 0; i < 3; i++ {
		if _, err := pipeline.Run(ctx, "mixed"); err != nil {
			t.Fatalf("第 %d 次同步失败：%v", i+1, err)
		}
	}

	// 三条来源合并为一行漏洞。
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	if got := mustText(t, pool, `SELECT primary_id FROM vulnerabilities`); got != "CVE-2024-2222" {
		t.Fatalf("primary_id = %q，期望 %q", got, "CVE-2024-2222")
	}
	// 级联改挂：三条来源明细、三条受影响产品都指向保留漏洞。
	mustCount(t, pool, 3, `SELECT count(*) FROM vulnerability_sources`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
	mustCount(t, pool, 3, `SELECT count(*) FROM affected_products`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM affected_products`)
	// 向量任务同样级联改挂，且不残留孤儿任务。
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM embedding_jobs`)
	mustCount(t, pool, 0, `SELECT count(*) FROM embedding_jobs WHERE status <> 'pending'`)
}

// TestWithdrawnStatus：终态不被新来的 active 改回。
func TestWithdrawnStatus(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	withdrawn := newRecord("cnnvd", "CNNVD-2024-1111", "CNNVD-2024-1111")
	withdrawn.Status = domain.StatusWithdrawn
	withdrawn.Vulnerability.Status = domain.StatusWithdrawn

	active := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	active.Status = domain.StatusActive

	adapter := &fakeAdapter{
		name:    "mixed",
		batches: []etl.Batch{{Records: []domain.SourceRecord{withdrawn}}, {Records: []domain.SourceRecord{active}}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	if _, err := pipeline.Run(ctx, "mixed"); err != nil {
		t.Fatalf("首次同步失败：%v", err)
	}
	if got := mustText(t, pool, `SELECT status FROM vulnerabilities`); got != "withdrawn" {
		t.Fatalf("status = %q，期望 %q", got, "withdrawn")
	}

	// 第二个来源声明同一漏洞（通过参考链接），不得把 withdrawn 改回 active。
	active.Vulnerability.RefURLs = append(active.Vulnerability.RefURLs, "https://cnnvd.example.test/CNNVD-2024-1111")
	adapter.batches = []etl.Batch{{Records: []domain.SourceRecord{active}}}
	if _, err := pipeline.Run(ctx, "mixed"); err != nil {
		t.Fatalf("二次同步失败：%v", err)
	}
	if got := mustText(t, pool, `SELECT status FROM vulnerabilities`); got != "withdrawn" {
		t.Fatalf("status = %q，终态不得被 active 改回", got)
	}
}

// TestWithdrawnStatusProtectedWhenNoSnapshot：库中已是终态、且没有对应来源快照时，
// 新来的 active 记录同样不得把状态改回。
func TestWithdrawnStatusProtectedWhenNoSnapshot(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	rec := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	adapter := &fakeAdapter{name: "nvd", batches: []etl.Batch{{Records: []domain.SourceRecord{rec}}}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	if _, err := pipeline.Run(ctx, "nvd"); err != nil {
		t.Fatalf("首次同步失败：%v", err)
	}

	// 直接把库中状态置为 withdrawn 并清掉来源快照，模拟"只有终态记忆"的情况。
	if _, err := pool.Exec(ctx, `UPDATE vulnerabilities SET status='withdrawn'`); err != nil {
		t.Fatalf("更新状态失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM vulnerability_sources`); err != nil {
		t.Fatalf("删除来源明细失败：%v", err)
	}

	adapter.batches = []etl.Batch{{Records: []domain.SourceRecord{rec}}}
	if _, err := pipeline.Run(ctx, "nvd"); err != nil {
		t.Fatalf("二次同步失败：%v", err)
	}
	if got := mustText(t, pool, `SELECT status FROM vulnerabilities`); got != "withdrawn" {
		t.Fatalf("status = %q，终态不得被 active 改回", got)
	}
}

// TestRecordsSyncState：同步状态与同步批次计数正确记录。
func TestRecordsSyncState(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	good := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	// 既无 primary_id 也无 source_id：没有任何可用主键候选，必须计入失败。
	// （primary_id 为空但 source_id 非空时按新口径回落 source_id，不再算失败，
	// 见 TestCrossSourceCanonicalIDAlignment。）
	empty := newRecord("nvd", "", "")

	adapter := &fakeAdapter{
		name: "nvd",
		batches: []etl.Batch{{
			Records: []domain.SourceRecord{good, empty},
			Next:    etl.Cursor{ETag: "etag-1", Token: "page-2"},
		}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	res, err := pipeline.Run(ctx, "nvd")
	if err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if res.Fetched != 2 || res.Upserted != 1 || res.Failed != 1 {
		t.Fatalf("同步统计 = %+v，期望 fetched=2 upserted=1 failed=1", res)
	}

	var (
		cursor       []byte
		recordsTotal int64
		lastStatus   string
		lastError    string
		lastSuccess  sql.NullTime
	)
	if err := pool.QueryRow(ctx,
		`SELECT cursor, records_total, last_status, last_error, last_success_at FROM sync_state WHERE source='nvd'`,
	).Scan(&cursor, &recordsTotal, &lastStatus, &lastError, &lastSuccess); err != nil {
		t.Fatalf("读取 sync_state 失败：%v", err)
	}
	if !lastSuccess.Valid {
		t.Fatal("last_success_at 应已写入")
	}
	if recordsTotal != 2 {
		t.Fatalf("records_total = %d，期望 2", recordsTotal)
	}
	if lastStatus != "ok" {
		t.Fatalf("last_status = %q，期望 %q", lastStatus, "ok")
	}
	if !strings.Contains(lastError, "empty primary_id") {
		t.Fatalf("last_error = %q，期望包含失败原因", lastError)
	}
	var cur etl.Cursor
	if err := json.Unmarshal(cursor, &cur); err != nil {
		t.Fatalf("解析游标失败：%v", err)
	}
	if cur.ETag != "etag-1" || cur.Token != "page-2" {
		t.Fatalf("游标 = %+v，期望 etag-1 / page-2", cur)
	}

	var (
		status   string
		fetched  int
		upserted int
		failed   int
		runErr   *string
	)
	if err := pool.QueryRow(ctx,
		`SELECT status, fetched, upserted, failed, error FROM sync_runs WHERE source='nvd' ORDER BY id DESC LIMIT 1`,
	).Scan(&status, &fetched, &upserted, &failed, &runErr); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "ok" {
		t.Fatalf("sync_runs.status = %q，期望 %q", status, "ok")
	}
	if fetched != 2 || upserted != 1 || failed != 1 {
		t.Fatalf("sync_runs 计数 = fetched %d / upserted %d / failed %d，期望 2/1/1", fetched, upserted, failed)
	}
	if runErr == nil || !strings.Contains(*runErr, "empty primary_id") {
		t.Fatalf("sync_runs.error = %v，期望包含失败原因", runErr)
	}

	// 第二次同步应带上上次的游标。
	adapter.batches = []etl.Batch{{Records: []domain.SourceRecord{good}}}
	if _, err := pipeline.Run(ctx, "nvd"); err != nil {
		t.Fatalf("二次同步失败：%v", err)
	}
	if len(adapter.cursors) != 2 {
		t.Fatalf("适配器被调用 %d 次，期望 2 次", len(adapter.cursors))
	}
	if adapter.cursors[1].ETag != "etag-1" || adapter.cursors[1].Token != "page-2" {
		t.Fatalf("二次抓取游标 = %+v，期望沿用上次游标", adapter.cursors[1])
	}
}

// TestAdapterErrorDoesNotBlockOthers：一个来源抓取失败不影响其它来源。
func TestAdapterErrorDoesNotBlockOthers(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	bad := &fakeAdapter{name: "bad", err: errors.New("上游 503")}
	good := &fakeAdapter{
		name:    "good",
		batches: []etl.Batch{{Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")}}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{bad, good})

	results, err := pipeline.RunAll(ctx)
	if err == nil {
		t.Fatal("RunAll 应返回聚合错误")
	}
	if !strings.Contains(err.Error(), "bad") {
		t.Fatalf("聚合错误 = %v，期望包含来源名", err)
	}
	if results["bad"].Upserted != 0 {
		t.Fatalf("失败来源的统计 = %+v，期望 upserted=0", results["bad"])
	}
	if results["good"].Upserted != 1 {
		t.Fatalf("正常来源的统计 = %+v，期望 upserted=1", results["good"])
	}
	// 正常来源的记录必须入库。
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerability_sources`)

	// 失败来源要留下同步状态与错误信息。
	if got := mustText(t, pool, `SELECT last_status FROM sync_state WHERE source='bad'`); got != "failed" {
		t.Fatalf("bad 的 last_status = %q，期望 %q", got, "failed")
	}
	if got := mustText(t, pool, `SELECT last_error FROM sync_state WHERE source='bad'`); !strings.Contains(got, "503") {
		t.Fatalf("bad 的 last_error = %q，期望包含上游错误", got)
	}
	if got := mustText(t, pool, `SELECT status FROM sync_runs WHERE source='bad' ORDER BY id DESC LIMIT 1`); got != "failed" {
		t.Fatalf("bad 的 sync_runs.status = %q，期望 %q", got, "failed")
	}
}

// ---------------------------------------------------------------------------
// 额外约束用例
// ---------------------------------------------------------------------------

// TestEmptyPrimaryIDIsSkipped：既无 primary_id 也无 source_id 的记录必须跳过并计入失败。
//
// 口径（控制器裁定）：primary_id 为空但 source_id 非空时，规范 ID 回落 source_id，
// 属于正常入库（不算失败）；只有两者皆空才没有任何可用主键候选。
func TestEmptyPrimaryIDIsSkipped(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	empty := newRecord("nvd", "", "")
	good := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	adapter := &fakeAdapter{
		name:    "nvd",
		batches: []etl.Batch{{Records: []domain.SourceRecord{empty, good}}},
	}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})

	res, err := pipeline.Run(ctx, "nvd")
	if err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if res.Failed != 1 || res.Upserted != 1 {
		t.Fatalf("同步统计 = %+v，期望 failed=1 upserted=1", res)
	}
	// 不得插入空 primary_id。
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	mustCount(t, pool, 0, `SELECT count(*) FROM vulnerabilities WHERE primary_id=''`)
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerability_sources`)

	var failed int
	if err := pool.QueryRow(ctx, `SELECT failed FROM sync_runs WHERE source='nvd' ORDER BY id DESC LIMIT 1`).Scan(&failed); err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if failed != 1 {
		t.Fatalf("sync_runs.failed = %d，期望 1", failed)
	}
	var lastError string
	if err := pool.QueryRow(ctx, `SELECT last_error FROM sync_state WHERE source='nvd'`).Scan(&lastError); err != nil {
		t.Fatalf("读取 sync_state 失败：%v", err)
	}
	if !strings.Contains(lastError, "empty primary_id") {
		t.Fatalf("last_error = %q，期望包含 empty primary_id", lastError)
	}
}

// TestSnapshotIsNormalized：写入库的快照与主表状态/严重度都是归一化小写取值。
func TestSnapshotIsNormalized(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	rec := newRecord("cnnvd", "CNNVD-2024-1111", "CNNVD-2024-1111")
	rec.Status = domain.Status("REJECTED")
	rec.Vulnerability.Status = domain.Status("REJECTED")
	rec.Vulnerability.Severity = domain.Severity("HIGH")

	adapter := &fakeAdapter{name: "cnnvd", batches: []etl.Batch{{Records: []domain.SourceRecord{rec}}}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	if _, err := pipeline.Run(ctx, "cnnvd"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}

	if got := mustText(t, pool, `SELECT status FROM vulnerabilities`); got != "rejected" {
		t.Fatalf("status = %q，期望小写 %q", got, "rejected")
	}
	if got := mustText(t, pool, `SELECT severity FROM vulnerabilities`); got != "high" {
		t.Fatalf("severity = %q，期望小写 %q", got, "high")
	}

	var payload []byte
	if err := pool.QueryRow(ctx,
		`SELECT normalized FROM vulnerability_sources WHERE source='cnnvd' AND source_id='CNNVD-2024-1111'`,
	).Scan(&payload); err != nil {
		t.Fatalf("读取归一化快照失败：%v", err)
	}
	var snap struct {
		Version       int    `json:"version"`
		Status        string `json:"status"`
		Vulnerability struct {
			Severity string `json:"severity"`
			Status   string `json:"status"`
		} `json:"vulnerability"`
	}
	if err := json.Unmarshal(payload, &snap); err != nil {
		t.Fatalf("解析归一化快照失败：%v", err)
	}
	if snap.Version == 0 {
		t.Fatalf("快照缺少版本号：%s", string(payload))
	}
	if snap.Status != "rejected" {
		t.Fatalf("快照 status = %q，期望 %q", snap.Status, "rejected")
	}
	if snap.Vulnerability.Status != "rejected" {
		t.Fatalf("快照 vulnerability.status = %q，期望 %q", snap.Vulnerability.Status, "rejected")
	}
	if snap.Vulnerability.Severity != "high" {
		t.Fatalf("快照 vulnerability.severity = %q，期望 %q", snap.Vulnerability.Severity, "high")
	}
}

// TestVendorEmptyStringIsNotNull：空 vendor 落库为 ”，保证唯一键有效。
func TestVendorEmptyStringIsNotNull(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	rec := newRecord("osv", "OSV-2024-0001", "GHSA-xxxx-yyyy-zzzz")
	rec.Affected[0].Vendor = ""

	adapter := &fakeAdapter{name: "osv", batches: []etl.Batch{{Records: []domain.SourceRecord{rec}}}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	if _, err := pipeline.Run(ctx, "osv"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}

	var isNull bool
	var vendor string
	if err := pool.QueryRow(ctx, `SELECT vendor IS NULL, vendor FROM affected_products`).Scan(&isNull, &vendor); err != nil {
		t.Fatalf("读取受影响产品失败：%v", err)
	}
	if isNull {
		t.Fatal("vendor 不应为 NULL")
	}
	if vendor != "" {
		t.Fatalf("vendor = %q，期望空串", vendor)
	}
}

// TestAffectedVersionRangeRawNotEmpty：受影响产品的版本区间原文必须非空。
func TestAffectedVersionRangeRawNotEmpty(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	rec := newRecord("osv", "OSV-2024-0001", "GHSA-xxxx-yyyy-zzzz")
	rec.Affected[0].VersionRangeRaw = ""

	adapter := &fakeAdapter{name: "osv", batches: []etl.Batch{{Records: []domain.SourceRecord{rec}}}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	if _, err := pipeline.Run(ctx, "osv"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}

	mustCount(t, pool, 0, `SELECT count(*) FROM affected_products WHERE version_range_raw IS NULL OR version_range_raw=''`)
	if got := mustText(t, pool, `SELECT version_range_raw FROM affected_products`); got == "" {
		t.Fatal("version_range_raw 不应为空")
	}
}

// TestEmbeddingJobEnqueued：入库后应有向量待办，内容变化时重新入队。
func TestEmbeddingJobEnqueued(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	rec := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	adapter := &fakeAdapter{name: "nvd", batches: []etl.Batch{{Records: []domain.SourceRecord{rec}}}}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	if _, err := pipeline.Run(ctx, "nvd"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs WHERE status='pending'`)

	// 内容变化（标题更新）后重新入队。
	changed := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	changed.Vulnerability.Title = "示例漏洞（修订）"
	adapter.batches = []etl.Batch{{Records: []domain.SourceRecord{changed}}}
	if _, err := pipeline.Run(ctx, "nvd"); err != nil {
		t.Fatalf("二次同步失败：%v", err)
	}
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs WHERE status='pending'`)
	if got := mustText(t, pool, `SELECT title FROM vulnerabilities`); got != "示例漏洞（修订）" {
		t.Fatalf("title = %q，期望更新后的标题", got)
	}
}

// ---------------------------------------------------------------------------
// 修复轮（2026-12-04）回归用例
// ---------------------------------------------------------------------------

// runBatches 依次执行给定批次，每个批次触发一次来源同步，返回每次同步的统计。
func runBatches(t *testing.T, pool *pgxpool.Pool, source string, batches []etl.Batch) []etl.Result {
	t.Helper()
	ctx := context.Background()
	adapter := &fakeAdapter{name: source, batches: batches}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	out := make([]etl.Result, 0, len(batches))
	for i := range batches {
		res, err := pipeline.Run(ctx, source)
		if err != nil {
			t.Fatalf("第 %d 次同步失败：%v", i+1, err)
		}
		out = append(out, res)
	}
	return out
}

// mustStrings 查询多行字符串列（按查询给定的顺序返回）。
func mustStrings(t *testing.T, pool *pgxpool.Pool, query string, args ...any) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("查询失败（%s）：%v", query, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("读取查询结果失败：%v", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历查询结果失败：%v", err)
	}
	return out
}

// mustInt64 查询单行整型值。
func mustInt64(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int64 {
	t.Helper()
	var got int64
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&got); err != nil {
		t.Fatalf("查询失败（%s）：%v", query, err)
	}
	return got
}

// TestIdentityCandidateNormalization 覆盖身份候选归一口径：
//
//   - Critical-1：候选必须与写入路径共用 domain.NormalizePrimaryID，
//     否则小写候选查不到库里的大写主键 → 走 INSERT → 撞
//     vulnerabilities_primary_id_key → 整条事务回滚、记录丢失；
//   - Important-1：GHSA/OSV/AVD 前缀**不做**大写归一（大小写敏感），
//     跨来源合并只允许走 RefURLs 的 referenced 通道；
//   - M-2：direct 候选里的 source_id 只允许匹配同一 source 的行；
//   - M-5：CVE-/CNNVD-/CNVD- 前缀统一大写，其余保持原样。
//
// 每个场景连续跑两轮，验证幂等：行数与规范 ID 集合保持不变。
func TestIdentityCandidateNormalization(t *testing.T) {
	const ghsaAdvisory = "https://github.com/advisories/GHSA-jfj8-2c5p-hpjv"

	// withRef 追加一条参考链接。
	withRef := func(rec domain.SourceRecord, ref string) domain.SourceRecord {
		rec.Vulnerability.RefURLs = append(append([]string{}, rec.Vulnerability.RefURLs...), ref)
		return rec
	}

	cases := []struct {
		name        string
		batches     []etl.Batch
		wantVulns   int
		wantSources int
		wantOwners  int
		wantPrimary []string
	}{
		{
			// 评审探针 1：先入库 (cvelistv5, CVE-2024-9001)，再入库
			// (osv, GHSA-probe-0001, primary_id="cve-2024-9001")。
			// 修复前第二条查不到已有行 → INSERT 撞唯一约束 → 整条丢失
			// （Fetched=1, Upserted=0, Failed=1）。
			name: "大小写混写 primary_id 跨来源幂等入库",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("cvelistv5", "CVE-2024-9001", "CVE-2024-9001")}},
				{Records: []domain.SourceRecord{newRecord("osv", "GHSA-probe-0001", "cve-2024-9001")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-9001"},
		},
		{
			name: "同源 source_id 大小写混写幂等入库",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-9001", "CVE-2024-9001")}},
				{Records: []domain.SourceRecord{newRecord("nvd", "cve-2024-9001", "cve-2024-9001")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-9001"},
		},
		{
			// 评审探针 2：osv 记录以 GHSA 为主键，nvd 记录通过参考链接
			// 引用该 GHSA —— 两者是同一漏洞，应合并为一行。
			// 修复前 GHSA 候选被大写成 "GHSA-JFJ8-2C5P-HPJV"，
			// 命不中库里的 "GHSA-jfj8-2c5p-hpjv" → 两行。
			name: "GHSA 主键跨来源引用合并",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("osv", "GHSA-jfj8-2c5p-hpjv", "GHSA-jfj8-2c5p-hpjv")}},
				{Records: []domain.SourceRecord{
					withRef(newRecord("nvd", "CVE-2024-1234", "CVE-2024-1234"), ghsaAdvisory),
				}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-1234"},
		},
		{
			// M-5：GHSA 是大小写敏感的不透明 ID，两种大小写属于两个漏洞，
			// 落库两行是预期行为。
			name: "GHSA 大小写敏感保持两行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("osv", "GHSA-jfj8-2c5p-hpjv", "GHSA-jfj8-2c5p-hpjv")}},
				{Records: []domain.SourceRecord{newRecord("osv", "GHSA-JFJ8-2C5P-HPJV", "GHSA-JFJ8-2C5P-HPJV")}},
			},
			wantVulns:   2,
			wantSources: 2,
			wantOwners:  2,
			wantPrimary: []string{"GHSA-JFJ8-2C5P-HPJV", "GHSA-jfj8-2c5p-hpjv"},
		},
		{
			// M-2：短 source_id 不得参与全局 primary_id 匹配，
			// 只有同一 source 的行才允许被它命中。
			name: "source_id 不跨来源匹配",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("osv", "GHSA-shared-0001", "GHSA-shared-0001")}},
				{Records: []domain.SourceRecord{newRecord("nvd", "GHSA-shared-0001", "CVE-2024-7777")}},
			},
			wantVulns:   2,
			wantSources: 2,
			wantOwners:  2,
			wantPrimary: []string{"CVE-2024-7777", "GHSA-shared-0001"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTestPool(t)
			// 连续两轮：既验证首轮入库，也验证重复入库的幂等性。
			for round := 1; round <= 2; round++ {
				results := runBatches(t, pool, "mixed", tc.batches)
				for i, res := range results {
					wantUpserted := len(tc.batches[i].Records)
					if res.Upserted != wantUpserted || res.Failed != 0 {
						t.Fatalf("第 %d 轮第 %d 批统计 = %+v，期望 upserted=%d failed=0",
							round, i+1, res, wantUpserted)
					}
				}
				mustCount(t, pool, tc.wantVulns, `SELECT count(*) FROM vulnerabilities`)
				mustCount(t, pool, tc.wantSources, `SELECT count(*) FROM vulnerability_sources`)
			}

			got := mustStrings(t, pool, `SELECT primary_id FROM vulnerabilities`)
			want := append([]string{}, tc.wantPrimary...)
			sort.Strings(got)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
				}
			}
			// 明细必须挂到漏洞行上，不能有孤儿。
			mustCount(t, pool, tc.wantOwners, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
			mustCount(t, pool, 0, `
				SELECT count(*) FROM vulnerability_sources s
				WHERE NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id = s.vulnerability_id)`)
		})
	}
}

// TestLastAffectedPersisted：受影响产品带 LastAffected 时必须落库到
// affected_products.last_affected（该字段此前只有实现、没有护栏）。
func TestLastAffectedPersisted(t *testing.T) {
	cases := []struct {
		name     string
		affected domain.AffectedProduct
		want     string
	}{
		{
			name: "semver 区间带 last_affected",
			affected: domain.AffectedProduct{
				Source:              "osv",
				Vendor:              "example",
				Product:             "example-lib",
				ProductDisplay:      "Example Lib",
				RangeKind:           "semver",
				VersionStart:        "1.0.0",
				VersionEnd:          "1.2.0",
				VersionEndInclusive: true,
				LastAffected:        "1.2.3",
			},
			want: "1.2.3",
		},
		{
			name: "cpe 区间带 last_affected",
			affected: domain.AffectedProduct{
				Source:         "nvd",
				Vendor:         "example",
				Product:        "example-lib",
				ProductDisplay: "Example Lib",
				RangeKind:      "cpe",
				VersionStart:   "2.0.0",
				VersionEnd:     "2.1.0",
				LastAffected:   "2.0.9",
			},
			want: "2.0.9",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTestPool(t)

			rec := newRecord(tc.affected.Source, "CVE-2024-9001", "CVE-2024-9001")
			rec.Affected = []domain.AffectedProduct{tc.affected}

			runBatches(t, pool, tc.affected.Source, []etl.Batch{{Records: []domain.SourceRecord{rec}}})

			mustCount(t, pool, 1, `SELECT count(*) FROM affected_products`)
			if got := mustText(t, pool, `SELECT coalesce(last_affected,'') FROM affected_products`); got != tc.want {
				t.Fatalf("last_affected = %q，期望 %q", got, tc.want)
			}
		})
	}
}

// TestUpdatedAtOnlyRefreshedOnContentChange（M-1）：updated_at 表达
// "最后变更时间"，只在漏洞内容实际变化时刷新；内容未变的重复同步
// 不得把它刷成"最后同步时间"。
func TestUpdatedAtOnlyRefreshedOnContentChange(t *testing.T) {
	pool := newTestPool(t)

	// 2020-01-01T00:00:00Z 的纪元秒，用于把 updated_at 钉到一个过去时刻。
	const fixedEpoch int64 = 1577836800

	rec := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	runBatches(t, pool, "nvd", []etl.Batch{{Records: []domain.SourceRecord{rec}}})

	if _, err := pool.Exec(context.Background(),
		`UPDATE vulnerabilities SET updated_at = to_timestamp($1)`, fixedEpoch); err != nil {
		t.Fatalf("重置 updated_at 失败：%v", err)
	}

	// 内容未变的重复同步：updated_at 不得刷新。
	runBatches(t, pool, "nvd", []etl.Batch{{Records: []domain.SourceRecord{rec}}})
	if got := mustInt64(t, pool, `SELECT extract(epoch from updated_at)::bigint FROM vulnerabilities`); got != fixedEpoch {
		t.Fatalf("内容未变时 updated_at 被刷新为 %d，期望保持 %d", got, fixedEpoch)
	}

	// 内容变化（标题更新）：updated_at 必须刷新。
	changed := newRecord("nvd", "CVE-2024-0001", "CVE-2024-0001")
	changed.Vulnerability.Title = "示例漏洞（修订）"
	runBatches(t, pool, "nvd", []etl.Batch{{Records: []domain.SourceRecord{changed}}})
	if got := mustInt64(t, pool, `SELECT extract(epoch from updated_at)::bigint FROM vulnerabilities`); got == fixedEpoch {
		t.Fatal("内容变化后 updated_at 未刷新")
	}
	if got := mustText(t, pool, `SELECT title FROM vulnerabilities`); got != "示例漏洞（修订）" {
		t.Fatalf("title = %q，期望更新后的标题", got)
	}
}

// TestEmbeddingJobReassignedOnMerge（M-3）：两行合并为一行时，
// 被删行的向量任务必须改挂到保留行：行数不丢、attempts 保留、
// vulnerability_id 指向保留行、不得残留孤儿任务。
func TestEmbeddingJobReassignedOnMerge(t *testing.T) {
	pool := newTestPool(t)

	cnnvd := newRecord("cnnvd", "CNNVD-2024-1111", "CNNVD-2024-1111")
	nvd := newRecord("nvd", "CVE-2024-2222", "CVE-2024-2222")
	bridge := newRecord("osv", "OSV-2024-3333", "CVE-2024-2222")
	bridge.Vulnerability.RefURLs = append(bridge.Vulnerability.RefURLs,
		"https://cnnvd.example.test/CNNVD-2024-1111")

	// 先让两行各自产生一个向量任务。
	runBatches(t, pool, "mixed", []etl.Batch{
		{Records: []domain.SourceRecord{cnnvd}},
		{Records: []domain.SourceRecord{nvd}},
	})
	mustCount(t, pool, 2, `SELECT count(*) FROM vulnerabilities`)
	mustCount(t, pool, 2, `SELECT count(*) FROM embedding_jobs`)

	keepID := mustText(t, pool, `SELECT id::text FROM vulnerabilities WHERE primary_id='CVE-2024-2222'`)
	dropID := mustText(t, pool, `SELECT id::text FROM vulnerabilities WHERE primary_id='CNNVD-2024-1111'`)

	// 把保留行的任务删掉，并给被删行的任务标上重试次数，
	// 以便验证改挂后任务没有丢失、attempts 被保留。
	if _, err := pool.Exec(context.Background(),
		`DELETE FROM embedding_jobs WHERE vulnerability_id = $1::uuid`, keepID); err != nil {
		t.Fatalf("删除保留行的向量任务失败：%v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`UPDATE embedding_jobs SET status='done', attempts=3 WHERE vulnerability_id = $1::uuid`, dropID); err != nil {
		t.Fatalf("更新被删行的向量任务失败：%v", err)
	}

	// 桥接记录把两行合并为一行。
	runBatches(t, pool, "mixed", []etl.Batch{{Records: []domain.SourceRecord{bridge}}})

	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities`)
	if got := mustText(t, pool, `SELECT primary_id FROM vulnerabilities`); got != "CVE-2024-2222" {
		t.Fatalf("primary_id = %q，期望保留行的 %q", got, "CVE-2024-2222")
	}

	// 向量任务：行数不丢、改挂到保留行、attempts 保留、状态回到待办。
	mustCount(t, pool, 1, `SELECT count(*) FROM embedding_jobs`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM embedding_jobs`)
	if got := mustText(t, pool, `SELECT vulnerability_id::text FROM embedding_jobs`); got != keepID {
		t.Fatalf("向量任务 vulnerability_id = %q，期望改挂到保留行 %q", got, keepID)
	}
	if got := mustText(t, pool, `SELECT attempts::text FROM embedding_jobs`); got != "3" {
		t.Fatalf("向量任务 attempts = %q，期望保留为 %q", got, "3")
	}
	if got := mustText(t, pool, `SELECT status FROM embedding_jobs`); got != "pending" {
		t.Fatalf("向量任务 status = %q，期望 %q", got, "pending")
	}
	// 不得残留指向已删除漏洞行的孤儿任务。
	mustCount(t, pool, 0, `
		SELECT count(*) FROM embedding_jobs e
		WHERE NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id = e.vulnerability_id)`)
	// 被删的漏洞行确实消失，明细全部改挂。
	mustCount(t, pool, 0, `SELECT count(*) FROM vulnerabilities WHERE id = $1::uuid`, dropID)
	mustCount(t, pool, 3, `SELECT count(*) FROM vulnerability_sources`)
	mustCount(t, pool, 1, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
}

// ---------------------------------------------------------------------------
// 修复轮 2（2026-12-04）回归用例：写入路径与查询路径的规范 ID 口径对齐
// ---------------------------------------------------------------------------

// TestCrossSourceCanonicalIDAlignment 覆盖"写入侧规范 ID 口径"（Critical-F1）。
//
// 背景：查询侧三通道里，primary 通道只用记录自身的 primary_id；
// sourceID 通道只匹配同源行（M-2）；referenced 通道排除 CVE 主键。
// 写入侧此前却把 source_id 与 primary_id 一起喂给 domain.ChoosePrimaryID，
// 两侧口径不对称 —— 记录 source_id 是 CVE 形态、primary_id 是非 CVE 形态
// （OSV/GHSA/国内编号），且该 CVE 行已存在但尚无本源明细行时：
// 查询三通道全命不中 → 走 INSERT → 算出 CVE 形态的 newPrimary →
// 撞 vulnerabilities_primary_id_key → 整条事务回滚，**记录被完全丢弃**。
//
// 场景：
//   - 跨源形态（source_id=CVE、primary_id=OSV）：落成两条独立漏洞行 +
//     两条明细（宁可分开也不丢数据、也不让短 ID 跨源误合并）；
//   - primary_id 为空：回落 source_id 作为规范 ID，INSERT 前先按规范 ID 复查，
//     已有行就并入那一行，绝不 INSERT（否则撞唯一约束丢记录）；
//   - primary_id 与 source_id 都为空：没有任何可用主键，计入失败；
//   - 历史数据里 source 大小写不一致时，同源判定不得失效（lower(s.source)）。
//
// 每个场景连续跑两轮，验证幂等：行数与规范 ID 集合保持不变。
func TestCrossSourceCanonicalIDAlignment(t *testing.T) {
	// legacySnapshot 模拟历史数据里 source 写成大写（"NVD"）的归一化快照。
	const legacySnapshot = `{"version":1,"source":"NVD","source_id":"CVE-2024-9001","status":"active",` +
		`"vulnerability":{"primary_id":"CVE-2024-9001","vuln_type":"远程代码执行","cwe_ids":[],` +
		`"title":"历史漏洞","description":"历史描述","severity":"high","cvss_v3_score":null,` +
		`"cvss_v3_vector":"","cvss_v4_score":null,"cvss_v4_vector":"","published_at":null,` +
		`"modified_at":null,"is_domestic_only":false,"status":"active","ref_urls":[],` +
		`"source_priority":0},"affected":[]}`

	// seedLegacyUpperSource 预置一条历史明细行：source 写成大写 "NVD"。
	seedLegacyUpperSource := func(t *testing.T, pool *pgxpool.Pool) {
		t.Helper()
		ctx := context.Background()
		if _, err := pool.Exec(ctx,
			`INSERT INTO vulnerabilities (primary_id, title) VALUES ('CVE-2024-9001', '历史漏洞')`); err != nil {
			t.Fatalf("写入历史漏洞行失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw, normalized)
			SELECT v.id, 'NVD', 'CVE-2024-9001', '{}'::jsonb, $1::jsonb
			FROM vulnerabilities v WHERE v.primary_id='CVE-2024-9001'`, legacySnapshot); err != nil {
			t.Fatalf("写入历史来源明细失败：%v", err)
		}
	}

	cases := []struct {
		name        string
		seed        func(t *testing.T, pool *pgxpool.Pool)
		batches     []etl.Batch
		wantVulns   int
		wantSources int
		wantOwners  int
		wantPrimary []string
	}{
		{
			// Critical-F1 复现：批次 1 建 CVE 行，批次 2 是 OSV 记录，
			// 它的 source_id 是 CVE 形态、primary_id 是 OSV 形态。
			// 修复前批次 2 走 INSERT 算出 "CVE-2024-9001" → 撞唯一约束
			// → {Upserted:0, Failed:1}，OSV 记录被整条丢弃。
			// 修复后：查询三通道全命不中（sourceID 通道只匹配同源行），
			// 写入侧规范 ID 取记录自身的 primary_id = "OSV-2024-5555"，
			// 复查发现该规范 ID 无既有行 → INSERT 独立的一行。
			name: "跨源形态落成两条独立漏洞行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("cvelistv5", "CVE-2024-9001", "CVE-2024-9001")}},
				{Records: []domain.SourceRecord{newRecord("osv", "CVE-2024-9001", "OSV-2024-5555")}},
			},
			wantVulns:   2,
			wantSources: 2,
			wantOwners:  2,
			wantPrimary: []string{"CVE-2024-9001", "OSV-2024-5555"},
		},
		{
			// primary_id 为空、source_id 非空：规范 ID 回落 source_id。
			// 该规范 ID 已有行时（cvelistv5 的 CVE 行）必须并入那一行，
			// 不得 INSERT —— INSERT 会撞唯一约束把整条记录丢掉。
			name: "primary_id 为空时回落 source_id 并入既有行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("cvelistv5", "CVE-2024-9001", "CVE-2024-9001")}},
				{Records: []domain.SourceRecord{newRecord("osv", "CVE-2024-9001", "")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-9001"},
		},
		{
			// primary_id 为空、source_id 非空、且该规范 ID 尚无行：
			// 回落 source_id 直接建行，规范 ID 就是 source_id。
			name: "primary_id 为空时回落 source_id 建行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-7777", "")}},
			},
			wantVulns:   1,
			wantSources: 1,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-7777"},
		},
		{
			// 历史数据里 source 写成大写 "NVD"：同源判定用 lower(s.source)，
			// 兜住大小写不一致的历史明细行 —— 否则同源记录会被拆成两行。
			name: "历史大写 source 仍按同源命中",
			seed: seedLegacyUpperSource,
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("nvd", "CVE-2024-9001", "GHSA-legacy-0001")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-9001"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTestPool(t)
			if tc.seed != nil {
				tc.seed(t, pool)
			}
			// 连续两轮：既验证首轮入库，也验证重复入库的幂等性。
			for round := 1; round <= 2; round++ {
				results := runBatches(t, pool, "mixed", tc.batches)
				for i, res := range results {
					wantUpserted := len(tc.batches[i].Records)
					if res.Upserted != wantUpserted || res.Failed != 0 {
						t.Fatalf("第 %d 轮第 %d 批统计 = %+v，期望 upserted=%d failed=0",
							round, i+1, res, wantUpserted)
					}
				}
				mustCount(t, pool, tc.wantVulns, `SELECT count(*) FROM vulnerabilities`)
				mustCount(t, pool, tc.wantSources, `SELECT count(*) FROM vulnerability_sources`)
			}

			got := mustStrings(t, pool, `SELECT primary_id FROM vulnerabilities`)
			want := append([]string{}, tc.wantPrimary...)
			sort.Strings(got)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
				}
			}
			// 明细必须挂到漏洞行上，不能有孤儿。
			mustCount(t, pool, tc.wantOwners, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
			mustCount(t, pool, 0, `
				SELECT count(*) FROM vulnerability_sources s
				WHERE NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id = s.vulnerability_id)`)
		})
	}
}

// ---------------------------------------------------------------------------
// 修复轮 3（2026-12-04）回归用例：回落规范 ID 按家族区分（Important-F2）
// ---------------------------------------------------------------------------

// TestCanonicalIDFamilyFallback 覆盖"primary_id 为空时回落 source_id"的家族口径。
//
// 背景（Important-F2）：回落逻辑此前把 source_id 直接当规范 ID。
// 但 source_id 并不总是全局唯一的公开编号：
//   - 纯数字 / 短编号只是**源内局部编号**（"12345" 在两个来源里指两条不同的漏洞）；
//   - CVE-/CNNVD-/CNVD-/GHSA-/OSV-/AVD- 形态才是**全局唯一家族**编号。
//
// 修复前，两个来源的 "12345" 会落到同一个 primary_id 上，
// 两个互不相干的漏洞被静默合并进同一行（标题、严重性、引用被混合），
// 后续向量化与检索会输出错误内容。
//
// 修复口径（控制器裁定）：
//   - 全局唯一家族 → 回落为 source_id 本身（与其它来源的同名行合并是正确行为）；
//   - 源内局部编号 → 回落为 "<source>:<source_id>"，加源命名空间，
//     保证跨源不撞唯一键、不静默并成一条不相干的漏洞。
//
// 每个场景连续跑两轮，验证幂等：行数与规范 ID 集合保持不变。
func TestCanonicalIDFamilyFallback(t *testing.T) {
	cases := []struct {
		name        string
		batches     []etl.Batch
		wantVulns   int
		wantSources int
		wantOwners  int
		wantPrimary []string
	}{
		{
			// Important-F2 复现：两个来源的 source_id 都是 "12345"（源内局部编号），
			// primary_id 都为空。
			// 修复前：第一条建行 primary_id="12345"，第二条按规范 ID 复查命中该行
			// → 无条件并入 → 两个不相干的漏洞被合并成 1 行（实测 Upserted:1 Failed:0
			// 但漏洞行只有 1 行），明细 2 行挂在同一条漏洞上。
			// 修复后：各自加源命名空间 → 2 行漏洞 + 2 行明细，数据不丢。
			name: "两源同号且 primary_id 为空不得合并成一行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("srca", "12345", "")}},
				{Records: []domain.SourceRecord{newRecord("srcb", "12345", "")}},
			},
			wantVulns:   2,
			wantSources: 2,
			wantOwners:  2,
			wantPrimary: []string{"srca:12345", "srcb:12345"},
		},
		{
			// 全局唯一家族（CVE）的回落仍必须能并入既有行：
			// source_id="CVE-2024-9001" 落到已有的 cvelistv5 CVE 行上，
			// 两行明细挂在同一条漏洞行。
			name: "全局唯一家族的回落仍能并入既有行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("cvelistv5", "CVE-2024-9001", "CVE-2024-9001")}},
				{Records: []domain.SourceRecord{newRecord("osv", "CVE-2024-9001", "")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"CVE-2024-9001"},
		},
		{
			// 源内局部编号的同源重复同步：同一来源同一 source_id 必须仍命中同一行，
			// 不因加命名空间而分裂成两行。
			name: "源内局部编号的同源重复同步仍命中同一行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("srca", "12345", "")}},
				{Records: []domain.SourceRecord{newRecord("srca", "12345", "")}},
			},
			wantVulns:   1,
			wantSources: 1,
			wantOwners:  1,
			wantPrimary: []string{"srca:12345"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTestPool(t)
			// 连续两轮：既验证首轮入库，也验证重复入库的幂等性。
			for round := 1; round <= 2; round++ {
				results := runBatches(t, pool, "mixed", tc.batches)
				for i, res := range results {
					wantUpserted := len(tc.batches[i].Records)
					if res.Upserted != wantUpserted || res.Failed != 0 {
						t.Fatalf("第 %d 轮第 %d 批统计 = %+v，期望 upserted=%d failed=0",
							round, i+1, res, wantUpserted)
					}
				}
				mustCount(t, pool, tc.wantVulns, `SELECT count(*) FROM vulnerabilities`)
				mustCount(t, pool, tc.wantSources, `SELECT count(*) FROM vulnerability_sources`)
			}

			got := mustStrings(t, pool, `SELECT primary_id FROM vulnerabilities`)
			want := append([]string{}, tc.wantPrimary...)
			sort.Strings(got)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
				}
			}
			// 明细必须挂到漏洞行上，不能有孤儿。
			mustCount(t, pool, tc.wantOwners, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
			mustCount(t, pool, 0, `
				SELECT count(*) FROM vulnerability_sources s
				WHERE NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id = s.vulnerability_id)`)
		})
	}
}

// withRefURLs 覆盖记录里的参考链接（默认是 newRecord 按 primary_id 拼的占位链接）。
func withRefURLs(rec domain.SourceRecord, urls ...string) domain.SourceRecord {
	rec.Vulnerability.RefURLs = urls
	return rec
}

// TestCrossSourceIdentityLinkage 覆盖修复轮 4 的三条跨源身份口径。
//
// 三个场景分别对应复审留下的三条 Minor：
//   - Minor-3-1：生态级 advisory 编号（GO- 等）此前不在全局家族表里，
//     被当成源内局部编号 → 回落时加源命名空间 → 同一 advisory 落成两行，
//     且库内 primary_id 是非公开编号。
//   - Minor-3-2：referenced 通道只拿裸编号去比 primary_id，
//     库里是命名空间形态（"<来源>:<编号>"）时永远命不中 → 显式跨源链接失效。
//   - Minor-3-3：退化家族编号（只有 "CVE-"、没有编号体）此前被当成全局编号，
//     两个来源各一条会被并成同一行（跨源误合并）。
//
// 每个场景连续跑两轮，验证幂等：行数与规范 ID 集合保持不变。
func TestCrossSourceIdentityLinkage(t *testing.T) {
	cases := []struct {
		name        string
		batches     []etl.Batch
		wantVulns   int
		wantSources int
		wantOwners  int
		wantPrimary []string
	}{
		{
			// Minor-3-1：GO- 是 Go 生态全局唯一编号，
			// 两个来源各自的 "GO-2021-0001" 指的是同一条 advisory，
			// 必须合并成一行，库内 primary_id 必须是公开编号 "GO-2021-0001"
			// （不能是 "osv:GO-2021-0001" 这种非公开编号）。
			name: "生态编号跨源必须合并成一行",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("osv", "GO-2021-0001", "")}},
				{Records: []domain.SourceRecord{newRecord("govuln", "GO-2021-0001", "")}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"GO-2021-0001"},
		},
		{
			// Minor-3-2：库内的规范 ID 是命名空间形态 "osv:GO-2021-0001"
			// （历史数据 / 适配器自报命名空间形态），
			// 另一来源的记录在参考链接里给出裸编号 "GO-2021-0001"，
			// referenced 通道必须同时试裸编号与命名空间形态才能命中。
			name: "参考链接指向命名空间形态的编号必须合并",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{
					withRefURLs(newRecord("osv", "GO-2021-0001", "osv:GO-2021-0001"),
						"https://osv.dev/vulnerability/GO-2021-0001"),
				}},
				{Records: []domain.SourceRecord{
					withRefURLs(newRecord("govuln", "GV-1", ""),
						"https://vuln.go.dev/ID/GO-2021-0001"),
				}},
			},
			wantVulns:   1,
			wantSources: 2,
			wantOwners:  1,
			wantPrimary: []string{"osv:GO-2021-0001"},
		},
		{
			// Minor-3-3："CVE-" 是退化形态（没有编号体），不是有效的全局编号，
			// 两个来源各一条必须落成两行，绝不能被并成一行。
			name: "退化家族编号跨源不得合并",
			batches: []etl.Batch{
				{Records: []domain.SourceRecord{newRecord("srca", "CVE-", "")}},
				{Records: []domain.SourceRecord{newRecord("srcb", "CVE-", "")}},
			},
			wantVulns:   2,
			wantSources: 2,
			wantOwners:  2,
			wantPrimary: []string{"srca:CVE-", "srcb:CVE-"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := newTestPool(t)
			for round := 1; round <= 2; round++ {
				results := runBatches(t, pool, "mixed", tc.batches)
				for i, res := range results {
					wantUpserted := len(tc.batches[i].Records)
					if res.Upserted != wantUpserted || res.Failed != 0 {
						t.Fatalf("第 %d 轮第 %d 批统计 = %+v，期望 upserted=%d failed=0",
							round, i+1, res, wantUpserted)
					}
				}
				mustCount(t, pool, tc.wantVulns, `SELECT count(*) FROM vulnerabilities`)
				mustCount(t, pool, tc.wantSources, `SELECT count(*) FROM vulnerability_sources`)
			}

			got := mustStrings(t, pool, `SELECT primary_id FROM vulnerabilities`)
			want := append([]string{}, tc.wantPrimary...)
			sort.Strings(got)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("primary_id 集合 = %v，期望 %v", got, want)
				}
			}
			mustCount(t, pool, tc.wantOwners, `SELECT count(DISTINCT vulnerability_id) FROM vulnerability_sources`)
			mustCount(t, pool, 0, `
				SELECT count(*) FROM vulnerability_sources s
				WHERE NOT EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.id = s.vulnerability_id)`)
		})
	}
}
