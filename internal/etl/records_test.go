// 本文件是「数据源已入库明细查询」（internal/etl/records.go）的测试。
package etl_test

import (
	"context"
	"testing"

	"github.com/diting/diting/internal/etl"
)

// TestListSourceRecordsBasic 断言明细按来源过滤、默认按发布时间倒序、总数正确。
func TestListSourceRecordsBasic(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	// 三条 osv 记录（发布时间依次递增），一条 nvd 记录。
	seed := []struct {
		primaryID   string
		source      string
		sourceID    string
		title       string
		publishedAt string
		modifiedAt  string
	}{
		{"CVE-2024-0001", "osv", "GHSA-aaaa", "Struts 反序列化漏洞", "2024-01-01T00:00:00Z", "2024-03-01T00:00:00Z"},
		{"CVE-2024-0002", "osv", "GHSA-bbbb", "Nginx 缓冲区溢出", "2024-02-01T00:00:00Z", "2024-01-15T00:00:00Z"},
		{"CVE-2024-0003", "osv", "GHSA-cccc", "Redis 鉴权绕过", "2024-03-01T00:00:00Z", "2024-04-01T00:00:00Z"},
		{"CVE-2024-0004", "nvd", "NVD-2024-0004", "别的来源的漏洞", "2024-05-01T00:00:00Z", "2024-05-01T00:00:00Z"},
	}
	for _, s := range seed {
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerabilities (primary_id, title, severity, published_at, modified_at)
			VALUES ($1, $2, 'high', $3::timestamptz, $4::timestamptz)`, s.primaryID, s.title, s.publishedAt, s.modifiedAt); err != nil {
			t.Fatalf("写入漏洞失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			SELECT id, $2, $3, '{}'::jsonb FROM vulnerabilities WHERE primary_id = $1`, s.primaryID, s.source, s.sourceID); err != nil {
			t.Fatalf("写入来源关联失败：%v", err)
		}
	}

	result, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{})
	if err != nil {
		t.Fatalf("查询明细失败：%v", err)
	}
	if result.Total != 3 {
		t.Errorf("总条数 = %d，期望 3", result.Total)
	}
	if result.Page != 1 {
		t.Errorf("页码 = %d，期望 1", result.Page)
	}
	if result.PageSize != etl.RecordsDefaultPageSize {
		t.Errorf("每页条数 = %d，期望 %d", result.PageSize, etl.RecordsDefaultPageSize)
	}
	if len(result.Items) != 3 {
		t.Fatalf("应返回 3 条，实际 %d", len(result.Items))
	}
	// 默认按发布时间倒序：最新的 CVE-2024-0003 在最前。
	if result.Items[0].PrimaryID != "CVE-2024-0003" {
		t.Errorf("首条 = %q，期望 CVE-2024-0003", result.Items[0].PrimaryID)
	}
	if result.Items[0].SourceID != "GHSA-cccc" {
		t.Errorf("源内编号 = %q，期望 GHSA-cccc", result.Items[0].SourceID)
	}
	if result.Items[0].Title != "Redis 鉴权绕过" {
		t.Errorf("名称 = %q，期望 Redis 鉴权绕过", result.Items[0].Title)
	}
	if result.Items[0].Severity != "high" {
		t.Errorf("等级 = %q，期望 high", result.Items[0].Severity)
	}
	if result.Items[0].PublishedAt == nil {
		t.Error("发布时间不应为空")
	}
}

// TestListSourceRecordsKeyword 断言按名称、编号都能模糊搜索。
func TestListSourceRecordsKeyword(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	seed := []struct {
		primaryID string
		sourceID  string
		title     string
	}{
		{"CVE-2024-0001", "GHSA-aaaa", "Struts 反序列化漏洞"},
		{"CVE-2024-0002", "GHSA-bbbb", "Nginx 缓冲区溢出"},
	}
	for _, s := range seed {
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerabilities (primary_id, title, severity)
			VALUES ($1, $2, 'medium')`, s.primaryID, s.title); err != nil {
			t.Fatalf("写入漏洞失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			SELECT id, 'osv', $2, '{}'::jsonb FROM vulnerabilities WHERE primary_id = $1`, s.primaryID, s.sourceID); err != nil {
			t.Fatalf("写入来源关联失败：%v", err)
		}
	}

	cases := []struct {
		name    string
		keyword string
		want    string
	}{
		{"按名称搜索", "缓冲区", "CVE-2024-0002"},
		{"按规范编号搜索", "0001", "CVE-2024-0001"},
		{"按源内编号搜索", "GHSA-bbbb", "CVE-2024-0002"},
	}
	for _, tc := range cases {
		result, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Keyword: tc.keyword})
		if err != nil {
			t.Fatalf("%s：查询明细失败：%v", tc.name, err)
		}
		if result.Total != 1 || len(result.Items) != 1 {
			t.Fatalf("%s：应命中 1 条，实际 total=%d items=%d", tc.name, result.Total, len(result.Items))
		}
		if result.Items[0].PrimaryID != tc.want {
			t.Errorf("%s：命中 %q，期望 %q", tc.name, result.Items[0].PrimaryID, tc.want)
		}
	}
}

// TestListSourceRecordsPagination 断言分页按页切片、总数不变。
func TestListSourceRecordsPagination(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	for i := 0; i < 25; i++ {
		primaryID := "CVE-2024-" + string(rune('A'+i))
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerabilities (primary_id, title, severity, published_at)
			VALUES ($1, $2, 'low', NOW())`, primaryID, "漏洞 "+primaryID); err != nil {
			t.Fatalf("写入漏洞失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			SELECT id, 'osv', $2, '{}'::jsonb FROM vulnerabilities WHERE primary_id = $1`, primaryID, primaryID+"-SRC"); err != nil {
			t.Fatalf("写入来源关联失败：%v", err)
		}
	}

	first, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("查询第一页失败：%v", err)
	}
	if len(first.Items) != 20 {
		t.Errorf("第一页应返回 20 条，实际 %d", len(first.Items))
	}
	if first.Total != 25 {
		t.Errorf("总条数 = %d，期望 25", first.Total)
	}

	second, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Page: 2, PageSize: 20})
	if err != nil {
		t.Fatalf("查询第二页失败：%v", err)
	}
	if len(second.Items) != 5 {
		t.Errorf("第二页应返回 5 条，实际 %d", len(second.Items))
	}
	if second.Total != 25 {
		t.Errorf("总条数 = %d，期望 25", second.Total)
	}
	// 两页之间不能有重复。
	seen := make(map[string]bool, len(first.Items))
	for _, item := range first.Items {
		seen[item.PrimaryID] = true
	}
	for _, item := range second.Items {
		if seen[item.PrimaryID] {
			t.Errorf("第二页与第一页重复：%s", item.PrimaryID)
		}
	}
}

// TestListSourceRecordsSort 断言可按发布时间、修改时间排序。
func TestListSourceRecordsSort(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	rows := []struct {
		primaryID   string
		publishedAt string
		modifiedAt  string
	}{
		{"CVE-2024-0001", "2024-01-01T00:00:00Z", "2024-05-01T00:00:00Z"},
		{"CVE-2024-0002", "2024-03-01T00:00:00Z", "2024-02-01T00:00:00Z"},
	}
	for _, s := range rows {
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerabilities (primary_id, title, severity, published_at, modified_at)
			VALUES ($1, 'x', 'low', $2::timestamptz, $3::timestamptz)`, s.primaryID, s.publishedAt, s.modifiedAt); err != nil {
			t.Fatalf("写入漏洞失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			SELECT id, 'osv', $2, '{}'::jsonb FROM vulnerabilities WHERE primary_id = $1`, s.primaryID, s.primaryID+"-SRC"); err != nil {
			t.Fatalf("写入来源关联失败：%v", err)
		}
	}

	byPublished, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Sort: "published_at", Order: "asc"})
	if err != nil {
		t.Fatalf("按发布时间排序失败：%v", err)
	}
	if byPublished.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("按发布时间升序首条 = %q，期望 CVE-2024-0001", byPublished.Items[0].PrimaryID)
	}

	byModified, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Sort: "modified_at", Order: "asc"})
	if err != nil {
		t.Fatalf("按修改时间排序失败：%v", err)
	}
	if byModified.Items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("按修改时间升序首条 = %q，期望 CVE-2024-0002", byModified.Items[0].PrimaryID)
	}
}

// TestListSourceRecordsNullTimeLast 断言没有发布时间的记录排在最后，
// 且分页跨过「有值/为空」两段时既不重复也不漏。
func TestListSourceRecordsNullTimeLast(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	// 三条有发布时间（依次为 03、02、01），两条没有发布时间。
	seed := []struct {
		primaryID   string
		publishedAt string
	}{
		{"CVE-2024-0001", "2024-03-01T00:00:00Z"},
		{"CVE-2024-0002", "2024-02-01T00:00:00Z"},
		{"CVE-2024-0003", "2024-01-01T00:00:00Z"},
		{"CVE-2024-9001", ""},
		{"CVE-2024-9002", ""},
	}
	for _, s := range seed {
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerabilities (primary_id, title, severity, published_at)
			VALUES ($1, $2, 'low', NULLIF($3, '')::timestamptz)`, s.primaryID, "漏洞 "+s.primaryID, s.publishedAt); err != nil {
			t.Fatalf("写入漏洞失败：%v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			SELECT id, 'osv', $2, '{}'::jsonb FROM vulnerabilities WHERE primary_id = $1`, s.primaryID, s.primaryID+"-SRC"); err != nil {
			t.Fatalf("写入来源关联失败：%v", err)
		}
	}

	// 逐页取完，顺序应为「有发布时间倒序 → 无发布时间按编号升序」。
	var got []string
	for page := 1; page <= 3; page++ {
		result, err := etl.ListSourceRecords(ctx, pool, "osv", etl.RecordsQuery{Page: page, PageSize: 2})
		if err != nil {
			t.Fatalf("查询第 %d 页失败：%v", page, err)
		}
		if result.Total != 5 {
			t.Errorf("总条数 = %d，期望 5", result.Total)
		}
		for _, item := range result.Items {
			got = append(got, item.PrimaryID)
		}
	}

	want := []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-9001", "CVE-2024-9002"}
	if len(got) != len(want) {
		t.Fatalf("共取到 %d 条，期望 %d 条：%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 条 = %q，期望 %q（完整顺序 %v）", i+1, got[i], want[i], got)
		}
	}
}

// TestListSourceRecordsInvalidSort 断言非法排序字段被拒绝（排序字段走白名单，不能拼进 SQL）。
func TestListSourceRecordsInvalidSort(t *testing.T) {
	pool := newSchedulerDB(t)

	if _, err := etl.ListSourceRecords(context.Background(), pool, "osv", etl.RecordsQuery{Sort: "id; DROP TABLE vulnerabilities"}); err == nil {
		t.Fatal("非法排序字段应返回错误")
	}
	if _, err := etl.ListSourceRecords(context.Background(), pool, "osv", etl.RecordsQuery{Order: "asc; DROP TABLE vulnerabilities"}); err == nil {
		t.Fatal("非法排序方向应返回错误")
	}
}
