package etl_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	empty := newRecord("nvd", "CVE-2024-0002", "")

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

// TestEmptyPrimaryIDIsSkipped：空 primary_id 的记录必须跳过并计入失败。
func TestEmptyPrimaryIDIsSkipped(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)

	empty := newRecord("nvd", "CVE-2024-0002", "")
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
