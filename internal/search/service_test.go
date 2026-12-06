package search

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newSearchPool 建立隔离测试库（独立 schema + 已迁移表结构）。
func newSearchPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// vulnFixture 是写入一条漏洞记录所需的最小数据集。
type vulnFixture struct {
	PrimaryID    string
	Title        string
	Description  string
	Severity     string
	CVSS         *float64
	Published    *time.Time
	Status       string
	VulnType     string
	SourceID     string
	Source       string
	Vendor       string
	Product      string
	RangeKind    string
	VersionFrom  string
	VersionTo    string
	VersionEnd   bool
	VersionExact string
	// EmptyVendor 表示厂商为空串（OSV 等来源没有厂商信息）。
	EmptyVendor bool
}

// seed 写入一条漏洞 + 一条来源记录 + 一条受影响产品。
func seed(t *testing.T, pool *pgxpool.Pool, f vulnFixture) {
	t.Helper()
	ctx := context.Background()
	if f.Source == "" {
		f.Source = "nvd"
	}
	if f.SourceID == "" {
		f.SourceID = f.PrimaryID
	}
	if f.Vendor == "" && !f.EmptyVendor {
		f.Vendor = "f5"
	}
	if f.Product == "" {
		f.Product = "nginx"
	}
	if f.RangeKind == "" {
		f.RangeKind = "semver"
	}
	if f.Status == "" {
		f.Status = "active"
	}
	if f.Severity == "" {
		f.Severity = "medium"
	}
	var vulnID string
	err := pool.QueryRow(ctx,
		`INSERT INTO vulnerabilities (primary_id, title, description, severity,
			cvss_v3_score, published_at, status, vuln_type)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
		f.PrimaryID, f.Title, f.Description, f.Severity, f.CVSS, f.Published,
		f.Status, f.VulnType).Scan(&vulnID)
	if err != nil {
		t.Fatalf("写入漏洞失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
		 VALUES ($1,$2,$3,$4)`, vulnID, f.Source, f.SourceID, []byte(`{}`)); err != nil {
		t.Fatalf("写入来源失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO affected_products (vulnerability_id, source, vendor, product,
			range_kind, version_start, version_end, version_end_inclusive,
			version_exact, version_range_raw)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		vulnID, f.Source, f.Vendor, f.Product, f.RangeKind, f.VersionFrom,
		f.VersionTo, f.VersionEnd, f.VersionExact, "seed"); err != nil {
		t.Fatalf("写入受影响产品失败：%v", err)
	}
}

// seedAlias 写入一条别名。
func seedAlias(t *testing.T, pool *pgxpool.Pool, alias, vendor, product string) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx,
		`INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
		 VALUES ($1,$2,$3,$4,'seed')`, alias, vendor, product, alias); err != nil {
		t.Fatalf("写入别名失败：%v", err)
	}
}

func f64(v float64) *float64 { return &v }

func tm(v string) *time.Time {
	tv, err := time.Parse(time.RFC3339, v)
	if err != nil {
		panic(err)
	}
	return &tv
}

// ids 返回结果里的主键列表，便于断言。
func ids(items []Item) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.PrimaryID)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestSearch_BySoftwareNameAndVersion(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	// nginx 1.0–1.9 受影响；nginx 2.0–2.9 不受影响。
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞", Severity: "high",
		CVSS: f64(7.5), Published: tm("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "nginx 另一个漏洞", Severity: "low",
		CVSS: f64(3.0), Published: tm("2024-02-01T00:00:00Z"),
		VersionFrom: "2.0", VersionTo: "2.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Version: "1.5"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 {
		t.Fatalf("命中数 = %d，期望 1（结果：%v）", res.Total, ids(res.Items))
	}
	if res.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("主键 = %q，期望 CVE-2024-0001", res.Items[0].PrimaryID)
	}
	if res.Items[0].VersionMatch != "range" {
		t.Errorf("版本命中类型 = %q，期望 range", res.Items[0].VersionMatch)
	}
	if len(res.Items[0].SourceIDs) != 1 || res.Items[0].SourceIDs[0] != "CVE-2024-0001" {
		t.Errorf("来源 ID = %v，期望 [CVE-2024-0001]", res.Items[0].SourceIDs)
	}
}

func TestSearch_UnknownVersionDoesNotFilter(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞", Severity: "high",
		CVSS: f64(7.5), VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "nginx 另一个漏洞", Severity: "low",
		CVSS: f64(3.0), VersionFrom: "2.0", VersionTo: "2.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Version: "abc"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 2 {
		t.Fatalf("命中数 = %d，期望 2（不可判定的版本不得过滤记录）", res.Total)
	}
	for _, it := range res.Items {
		if it.VersionMatch != "unknown" {
			t.Errorf("%s 版本命中类型 = %q，期望 unknown", it.PrimaryID, it.VersionMatch)
		}
	}
}

// 空查询是合法请求：返回最近更新的漏洞（默认按发布时间倒序）。
func TestSearch_EmptyQueryReturnsLatest(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "旧漏洞", Severity: "low",
		CVSS: f64(3.0), Published: tm("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "中间漏洞", Severity: "medium",
		CVSS: f64(5.0), Published: tm("2024-03-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0003", Title: "最新漏洞", Severity: "critical",
		CVSS: f64(9.8), Published: tm("2024-05-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{})
	if err != nil {
		t.Fatalf("空条件检索失败：%v", err)
	}
	if res.Total != 3 {
		t.Fatalf("命中数 = %d，期望 3（空条件应返回最近更新的漏洞）", res.Total)
	}
	got := ids(res.Items)
	want := []string{"CVE-2024-0003", "CVE-2024-0002", "CVE-2024-0001"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 条 = %q，期望 %q（完整顺序 %v）", i+1, got[i], want[i], got)
		}
	}
}

// 按漏洞 ID 精准查询：规范编号、来源编号、内部 UUID 都要能命中。
func TestSearch_FilterByID(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2025-47278", Title: "命中漏洞", Severity: "high",
		CVSS: f64(7.5), Published: tm("2025-01-01T00:00:00Z"),
		SourceID: "GHSA-4grg-w6v8-c28g", Source: "osv",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "无关漏洞", Severity: "low",
		CVSS: f64(3.0), Published: tm("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})

	var uuid string
	if err := pool.QueryRow(ctx,
		`SELECT id::text FROM vulnerabilities WHERE primary_id = 'CVE-2025-47278'`).Scan(&uuid); err != nil {
		t.Fatalf("读取漏洞主键失败：%v", err)
	}

	svc := New(pool)
	cases := []struct {
		name string
		id   string
	}{
		{"规范编号", "CVE-2025-47278"},
		{"小写编号", "cve-2025-47278"},
		{"来源编号", "GHSA-4grg-w6v8-c28g"},
		{"内部 UUID", uuid},
	}
	for _, c := range cases {
		res, err := svc.Search(ctx, Query{ID: c.id})
		if err != nil {
			t.Fatalf("%s 检索失败：%v", c.name, err)
		}
		if res.Total != 1 {
			t.Fatalf("%s 命中数 = %d，期望 1", c.name, res.Total)
		}
		if len(res.Items) != 1 || res.Items[0].PrimaryID != "CVE-2025-47278" {
			t.Errorf("%s 命中结果 = %v，期望 CVE-2025-47278", c.name, ids(res.Items))
		}
	}

	// 查不到的编号返回空结果，不报错。
	res, err := svc.Search(ctx, Query{ID: "CVE-1999-9999"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 0 || len(res.Items) != 0 {
		t.Errorf("不存在的编号应返回空结果，实际 %d 条", res.Total)
	}
}

// 按数据来源过滤。
func TestSearch_FilterBySource(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2025-47278", Title: "OSV 漏洞", Severity: "high",
		CVSS: f64(7.5), Published: tm("2025-01-01T00:00:00Z"),
		SourceID: "GHSA-4grg-w6v8-c28g", Source: "osv",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "NVD 漏洞", Severity: "low",
		CVSS: f64(3.0), Published: tm("2024-01-01T00:00:00Z"),
		SourceID: "CVE-2024-0002", Source: "nvd",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})

	svc := New(pool)
	cases := []struct {
		source string
		want   string
	}{
		{"osv", "CVE-2025-47278"},
		{"OSV", "CVE-2025-47278"},
		{"nvd", "CVE-2024-0002"},
	}
	for _, c := range cases {
		res, err := svc.Search(ctx, Query{Source: c.source})
		if err != nil {
			t.Fatalf("来源 %s 检索失败：%v", c.source, err)
		}
		if res.Total != 1 {
			t.Fatalf("来源 %s 命中数 = %d，期望 1", c.source, res.Total)
		}
		if len(res.Items) != 1 || res.Items[0].PrimaryID != c.want {
			t.Errorf("来源 %s 命中结果 = %v，期望 %s", c.source, ids(res.Items), c.want)
		}
	}
}

func TestSearch_ExcludesWithdrawnByDefault(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "正常漏洞", Severity: "high",
		CVSS: f64(7.5), VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0003", Title: "已撤回漏洞", Severity: "medium",
		CVSS: f64(5.0), Status: "withdrawn", VersionFrom: "1.0", VersionTo: "1.9",
		VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if contains(ids(res.Items), "CVE-2024-0003") {
		t.Errorf("默认应排除 withdrawn 记录，实际结果 %v", ids(res.Items))
	}

	res, err = svc.Search(ctx, Query{SoftwareName: "nginx", IncludeWithdrawn: true})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if !contains(ids(res.Items), "CVE-2024-0003") {
		t.Fatalf("IncludeWithdrawn=true 时应返回 withdrawn 记录，实际 %v", ids(res.Items))
	}
	for _, it := range res.Items {
		if it.PrimaryID == "CVE-2024-0003" && it.Status != "withdrawn" {
			t.Errorf("状态标注 = %q，期望 withdrawn", it.Status)
		}
	}
}

func TestSearch_SortsByCVSS(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "低危", Severity: "low",
		CVSS: f64(3.0), Published: tm("2024-03-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "高危", Severity: "critical",
		CVSS: f64(9.8), Published: tm("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0003", Title: "无分数", Severity: "unknown",
		CVSS: nil, Published: tm("2024-02-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Sort: "cvss"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	got := ids(res.Items)
	want := []string{"CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0003"}
	if len(got) != len(want) {
		t.Fatalf("结果条数 = %d，期望 %d（%v）", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 条 = %q，期望 %q（完整顺序 %v）", i+1, got[i], want[i], got)
		}
	}
}

func TestSearch_Pagination(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	for i := 1; i <= 30; i++ {
		seed(t, pool, vulnFixture{
			PrimaryID: fmt.Sprintf("CVE-2024-%04d", i), Title: "漏洞",
			Severity: "medium", CVSS: f64(5.0),
			Published:   tm("2024-01-01T00:00:00Z"),
			VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
		})
	}
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	for page := 1; page <= 3; page++ {
		res, err := svc.Search(ctx, Query{
			SoftwareName: "nginx", Page: page, PageSize: 10,
		})
		if err != nil {
			t.Fatalf("检索失败：%v", err)
		}
		if res.Total != 30 {
			t.Fatalf("第 %d 页 Total = %d，期望 30", page, res.Total)
		}
		if len(res.Items) != 10 {
			t.Fatalf("第 %d 页条数 = %d，期望 10", page, len(res.Items))
		}
		if res.Page != page || res.PageSize != 10 {
			t.Errorf("分页回显 = (%d,%d)，期望 (%d,10)", res.Page, res.PageSize, page)
		}
	}
	// 越界页应返回空列表而不是报错。
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Page: 99, PageSize: 10})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 0 {
		t.Errorf("越界页应返回空列表，实际 %d 条", len(res.Items))
	}
}

func TestGet_ByPrimaryID(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞", Description: "描述",
		Severity: "high", CVSS: f64(7.5), Published: tm("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})

	svc := New(pool)
	it, ok, err := svc.Get(ctx, "CVE-2024-0001")
	if err != nil {
		t.Fatalf("查询失败：%v", err)
	}
	if !ok {
		t.Fatal("应查询到记录")
	}
	if it.PrimaryID != "CVE-2024-0001" || it.Severity != "high" {
		t.Errorf("记录内容不符：%+v", it)
	}
	if it.CVSSV3Score == nil || *it.CVSSV3Score != 7.5 {
		t.Errorf("CVSS 分数 = %v，期望 7.5", it.CVSSV3Score)
	}

	if _, ok, err := svc.Get(ctx, "CVE-1999-9999"); err != nil || ok {
		t.Errorf("不存在的记录应返回 (false, nil)，实际 ok=%v err=%v", ok, err)
	}
}

// TestGet_SourcesAndRefURLs 断言按主编号取详情时带来源明细与参考链接。
//
// 这里锁住一个曾经踩过的坑：来源查询若拿入参 id（可能是主编号 CVE-xxxx）
// 去比 vulnerability_id::text，一条都匹配不上，来源列表恒为空——
// 而前端钻取恰恰依赖这份来源明细。
func TestGet_SourcesAndRefURLs(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2026-145613", Title: "Windows 权限提升漏洞",
		Severity: "high", Source: "nvd", SourceID: "CVE-2026-145613",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})

	// 追加一条 avd 来源记录与参考链接（模拟 AVD 与 NVD 合并到同一行）。
	var vulnID string
	if err := pool.QueryRow(ctx,
		`SELECT id::text FROM vulnerabilities WHERE primary_id = $1`,
		"CVE-2026-145613").Scan(&vulnID); err != nil {
		t.Fatalf("读取漏洞主键失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
		 VALUES ($1,'avd','AVD-2026-1963026',$2)`,
		vulnID, []byte(`{}`)); err != nil {
		t.Fatalf("写入 avd 来源失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE vulnerabilities SET ref_urls = $2 WHERE id = $1::uuid`,
		vulnID, []string{"https://avd.aliyun.com/detail?id=AVD-2026-1963026"}); err != nil {
		t.Fatalf("写入参考链接失败：%v", err)
	}

	svc := New(pool)
	it, ok, err := svc.Get(ctx, "CVE-2026-145613")
	if err != nil {
		t.Fatalf("查询失败：%v", err)
	}
	if !ok {
		t.Fatal("应查询到记录")
	}
	if len(it.SourceIDs) != 2 {
		t.Fatalf("source_ids = %v，期望 2 条（nvd + avd）", it.SourceIDs)
	}
	if len(it.Sources) != 2 {
		t.Fatalf("sources = %+v，期望 2 条", it.Sources)
	}
	if it.Sources[0].Source != "avd" || it.Sources[0].SourceID != "AVD-2026-1963026" {
		t.Errorf("sources[0] = %+v，期望 avd/AVD-2026-1963026", it.Sources[0])
	}
	if len(it.RefURLs) != 1 {
		t.Fatalf("ref_urls = %v，期望 1 条", it.RefURLs)
	}
}

func TestSearch_NullTitleAndDescriptionDoNotBreakQuery(t *testing.T) {
	// ETL 侧把空的标题/描述写成 NULL（vulnerabilities.title / description 可空）。
	// 检索若把它们直接扫进 string，遇到 NULL 会报
	// "cannot scan NULL into *string"，整次检索 500 —— 真实库里 OSV 源有大量
	// 无标题记录，实测 53614 条 title 为 NULL。
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "GHSA-0000-null-t", Title: "", Description: "",
		Severity: "medium", CVSS: f64(5.0),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "GHSA-0000-null-t2", Title: "", Description: "只有描述",
		Severity: "low", CVSS: f64(3.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索不应因 NULL 标题报错：%v", err)
	}
	if res.Total != 2 {
		t.Fatalf("命中数 = %d，期望 2", res.Total)
	}
	for _, it := range res.Items {
		if it.PrimaryID == "GHSA-0000-null-t" {
			if it.Title != "" {
				t.Errorf("NULL 标题应归一为空串，实际 %q", it.Title)
			}
			if it.Description != "" {
				t.Errorf("NULL 描述应归一为空串，实际 %q", it.Description)
			}
		}
	}

	// 按主键取单条也要能处理 NULL。
	it, ok, err := svc.Get(ctx, "GHSA-0000-null-t")
	if err != nil {
		t.Fatalf("按主键查询不应因 NULL 标题报错：%v", err)
	}
	if !ok {
		t.Fatal("应查询到记录")
	}
	if it.Title != "" || it.Description != "" {
		t.Errorf("NULL 应归一为空串，实际 title=%q desc=%q", it.Title, it.Description)
	}
}

func TestSearch_KeywordOnly(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "Apache Struts 反序列化漏洞",
		Description: "远程代码执行", Severity: "critical", CVSS: f64(9.8),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "nginx 配置问题", Severity: "low",
		CVSS: f64(2.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "Struts 反序列化"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 || res.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Fatalf("关键词检索结果 = %v，期望仅 CVE-2024-0001", ids(res.Items))
	}
}

func TestSearch_AliasExpansion(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "漏洞", Severity: "high", CVSS: f64(7.5),
		Vendor: "f5", Product: "nginx", VersionFrom: "1.0", VersionTo: "1.9",
		VersionEnd: true,
	})
	// 别名把另一个写法映射到同一产品。
	seedAlias(t, pool, "nginxserver", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "NGINX Server"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 {
		t.Fatalf("别名扩展命中 = %d，期望 1（结果 %v）", res.Total, ids(res.Items))
	}
}

func TestSearch_ExactVersionMatch(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "漏洞", Severity: "high", CVSS: f64(7.5),
		Product: "lodash", RangeKind: "unknown", VersionExact: "4.17.20",
		EmptyVendor: true,
	})
	seedAlias(t, pool, "lodash", "", "lodash")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "lodash", Version: "4.17.20"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 {
		t.Fatalf("命中 = %d，期望 1", res.Total)
	}
	if res.Items[0].VersionMatch != "exact" {
		t.Errorf("版本命中类型 = %q，期望 exact", res.Items[0].VersionMatch)
	}

	res, err = svc.Search(ctx, Query{SoftwareName: "lodash", Version: "4.17.21"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 0 {
		t.Fatalf("非受影响版本应命中 0 条，实际 %d", res.Total)
	}
}

func TestSearch_PagingNormalization(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "漏洞", Severity: "high", CVSS: f64(7.5),
		Product: "nginx", VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Page: 0, PageSize: 0})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Page != 1 || res.PageSize != defaultPageSize {
		t.Errorf("默认分页 = (%d,%d)，期望 (1,%d)", res.Page, res.PageSize, defaultPageSize)
	}

	res, err = svc.Search(ctx, Query{SoftwareName: "nginx", PageSize: 5000})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.PageSize != maxPageSize {
		t.Errorf("分页上限 = %d，期望 %d", res.PageSize, maxPageSize)
	}
}

func TestSearch_SortPublished(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "旧漏洞", Severity: "medium", CVSS: f64(5.0),
		Published: tm("2024-01-01T00:00:00Z"),
		Product:   "nginx", VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0002", Title: "新漏洞", Severity: "medium", CVSS: f64(5.0),
		Published: tm("2024-06-01T00:00:00Z"),
		Product:   "nginx", VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx", Sort: "published_desc"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if got := ids(res.Items); len(got) != 2 || got[0] != "CVE-2024-0002" {
		t.Errorf("published_desc 顺序 = %v，期望以 CVE-2024-0002 开头", got)
	}

	res, err = svc.Search(ctx, Query{SoftwareName: "nginx", Sort: "published_asc"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if got := ids(res.Items); len(got) != 2 || got[0] != "CVE-2024-0001" {
		t.Errorf("published_asc 顺序 = %v，期望以 CVE-2024-0001 开头", got)
	}
}

func TestSearch_ResultMetadata(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-0001", Title: "漏洞", Severity: "high", CVSS: f64(7.5),
		Product: "nginx", VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.Search(ctx, Query{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.EnhancementStatus != "none" || res.Degraded || res.DegradedReason != "" {
		t.Errorf("增强状态 = (%q,%v,%q)，期望 (none,false,\"\")",
			res.EnhancementStatus, res.Degraded, res.DegradedReason)
	}
	if res.Items[0].SourceIDs == nil {
		t.Error("SourceIDs 不应为 nil")
	}
}
