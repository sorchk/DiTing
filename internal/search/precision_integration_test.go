package search

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestSearchPrecision_ResolvesProductByAlias 断言软件名先按别名解析，
// 再按版本判定，返回的条目带版本命中档位与范围标记。
func TestSearchPrecision_ResolvesProductByAlias(t *testing.T) {
	pool := newSearchPool(t)
	published := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	seed(t, pool, vulnFixture{
		PrimaryID:   "CVE-2024-1000",
		Title:       "nginx buffer overflow",
		Description: "nginx 缓冲区溢出导致远程代码执行",
		Severity:    "high",
		CVSS:        ptr(7.5),
		Published:   &published,
		Vendor:      "f5",
		Product:     "nginx",
		RangeKind:   "semver",
		VersionFrom: "1.0",
		VersionTo:   "1.9",
		VersionEnd:  true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{
		SoftwareName: "nginx",
		Version:      "1.5",
	})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Reason != PrecisionReasonOK {
		t.Fatalf("结论 = %q，期望 %q（message=%q）", res.Reason, PrecisionReasonOK, res.Message)
	}
	if len(res.Items) != 1 {
		t.Fatalf("条目数 = %d，期望 1", len(res.Items))
	}
	item := res.Items[0]
	if item.PrimaryID != "CVE-2024-1000" {
		t.Errorf("主键 = %q，期望 CVE-2024-1000", item.PrimaryID)
	}
	if item.VersionMatch != "range" {
		t.Errorf("版本命中 = %q，期望 range", item.VersionMatch)
	}
	if item.Scope != PrecisionScopeInScope {
		t.Errorf("范围 = %q，期望 %q", item.Scope, PrecisionScopeInScope)
	}
	if res.ProductMatch == "" {
		t.Error("应当记录产品命中级别")
	}
	if res.Returned != 1 {
		t.Errorf("返回数 = %d，期望 1", res.Returned)
	}
}

// TestSearchPrecision_VersionNotAffected 断言版本不在影响范围内时返回空结果，
// 并给出"版本未受影响"的结论分类。
func TestSearchPrecision_VersionNotAffected(t *testing.T) {
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{
		PrimaryID:   "CVE-2024-1001",
		Title:       "nginx overflow",
		Vendor:      "f5",
		Product:     "nginx",
		RangeKind:   "semver",
		VersionFrom: "1.0",
		VersionTo:   "1.9",
		VersionEnd:  true,
	})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{
		SoftwareName: "nginx",
		Version:      "2.0",
	})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("条目数 = %d，期望 0", len(res.Items))
	}
	if res.Reason != PrecisionReasonVersionNotAffected {
		t.Errorf("结论 = %q，期望 %q（message=%q）", res.Reason, PrecisionReasonVersionNotAffected, res.Message)
	}
}

// TestSearchPrecision_UnknownProduct 断言软件未收录时严格返回空结果，
// 并说明原因（不做全库近似兜底）。
func TestSearchPrecision_UnknownProduct(t *testing.T) {
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-1002", Title: "其它产品漏洞", Product: "apache"})

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{
		SoftwareName: "根本不存在的软件",
	})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("条目数 = %d，期望 0（未收录的软件不应返回结果）", len(res.Items))
	}
	if res.Reason != PrecisionReasonProductUnresolved {
		t.Errorf("结论 = %q，期望 %q", res.Reason, PrecisionReasonProductUnresolved)
	}
	if res.Message == "" {
		t.Error("应当给出说明文案")
	}
}

// TestSearchPrecision_KeywordOnly 断言只给关键词时按关键词检索全库。
func TestSearchPrecision_KeywordOnly(t *testing.T) {
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{
		PrimaryID:   "CVE-2024-1003",
		Title:       "nginx buffer overflow",
		Description: "远程代码执行",
		Product:     "nginx",
	})
	seed(t, pool, vulnFixture{
		PrimaryID:   "CVE-2024-1004",
		Title:       "apache 目录遍历",
		Description: "敏感信息泄露",
		Product:     "apache",
	})

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{Keyword: "buffer overflow"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("条目数 = %d，期望 1", len(res.Items))
	}
	if res.Items[0].PrimaryID != "CVE-2024-1003" {
		t.Errorf("主键 = %q，期望 CVE-2024-1003", res.Items[0].PrimaryID)
	}
}

// TestSearchPrecision_EmptyInput 断言三项全空时直接返回空结果。
func TestSearchPrecision_EmptyInput(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("条目数 = %d，期望 0", len(res.Items))
	}
	if res.Reason != PrecisionReasonNoMatchForProduct {
		t.Errorf("结论 = %q，期望 %q", res.Reason, PrecisionReasonNoMatchForProduct)
	}
}

// TestSearchPrecision_MaxItems 断言最多返回 20 条。
func TestSearchPrecision_MaxItems(t *testing.T) {
	pool := newSearchPool(t)
	published := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 25; i++ {
		seed(t, pool, vulnFixture{
			PrimaryID: fmt.Sprintf("CVE-2024-2%03d", i),
			Title:     "nginx 漏洞",
			Product:   "nginx",
			Published: &published,
		})
	}
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != precisionMaxItems {
		t.Fatalf("条目数 = %d，期望 %d", len(res.Items), precisionMaxItems)
	}
	if res.Returned != precisionMaxItems {
		t.Errorf("返回数 = %d，期望 %d", res.Returned, precisionMaxItems)
	}
}

// TestSearchPrecision_PoCFromSourceRaw 断言能从来源原始记录里派生出 PoC 信号。
func TestSearchPrecision_PoCFromSourceRaw(t *testing.T) {
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-1005", Title: "nginx 漏洞", Product: "nginx"})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	// 把来源原始记录换成带 Exploit 标签的 NVD 记录。
	if _, err := pool.Exec(context.Background(),
		`UPDATE vulnerability_sources SET raw = $1::jsonb`,
		`{"references":[{"url":"https://x","tags":["Exploit"]}]}`); err != nil {
		t.Fatalf("更新来源记录失败：%v", err)
	}

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("条目数 = %d，期望 1", len(res.Items))
	}
	poc := res.Items[0].PoC
	if !poc.Available {
		t.Error("应当派生出 PoC 信号")
	}
	if poc.Confidence != PoCConfidenceSource {
		t.Errorf("置信度 = %q，期望 %q", poc.Confidence, PoCConfidenceSource)
	}
	if len(poc.Evidence) == 0 {
		t.Error("应当给出证据说明")
	}
}

// TestSearchPrecision_NoPoCSignal 断言没有信号时置信度为 none、字段齐全。
func TestSearchPrecision_NoPoCSignal(t *testing.T) {
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-1006", Title: "nginx 漏洞", Product: "nginx"})
	seedAlias(t, pool, "nginx", "f5", "nginx")

	svc := New(pool)
	res, err := svc.SearchPrecision(context.Background(), PrecisionQuery{SoftwareName: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("条目数 = %d，期望 1", len(res.Items))
	}
	poc := res.Items[0].PoC
	if poc.Available {
		t.Error("没有信号时 available 应为 false")
	}
	if poc.Confidence != PoCConfidenceNone {
		t.Errorf("置信度 = %q，期望 %q", poc.Confidence, PoCConfidenceNone)
	}
	if poc.Evidence == nil || poc.URLs == nil {
		t.Error("证据与链接应是非 nil 空数组")
	}
}
