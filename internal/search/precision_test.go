package search

import (
	"strings"
	"testing"
	"time"
)

// ptr 返回指向 v 的指针，便于构造测试数据。
func ptr[T any](v T) *T { return &v }

// TestOrderPrecisionItems_RerankFirst 断言重排分是第一排序键。
func TestOrderPrecisionItems_RerankFirst(t *testing.T) {
	items := []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 9, rerank: ptr(0.10)},
		{PrimaryID: "CVE-2024-0002", rrf: 1, rerank: ptr(0.90)},
	}
	orderPrecisionItems(items, true, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("首位 = %s，期望 CVE-2024-0002（重排分高的应在前）", items[0].PrimaryID)
	}
}

// TestOrderPrecisionItems_NoRerankFallsBackToRRF 断言没有重排分时按 RRF 分排。
func TestOrderPrecisionItems_NoRerankFallsBackToRRF(t *testing.T) {
	items := []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 0.02},
		{PrimaryID: "CVE-2024-0002", rrf: 0.03},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("首位 = %s，期望 CVE-2024-0002（RRF 高的应在前）", items[0].PrimaryID)
	}
}

// TestOrderPrecisionItems_PocOnlyWhenIntent 断言 PoC 只在关键词表达
// 可利用意图时参与排序。
func TestOrderPrecisionItems_PocOnlyWhenIntent(t *testing.T) {
	build := func() []PrecisionItem {
		return []PrecisionItem{
			{PrimaryID: "CVE-2024-0002", rrf: 0.02, pocRank: 2},
			{PrimaryID: "CVE-2024-0001", rrf: 0.02, pocRank: 0},
		}
	}

	without := build()
	orderPrecisionItems(without, false, false)
	if without[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("无意图时首位 = %s，期望 CVE-2024-0001（PoC 不参与排序，同分按主键升序）", without[0].PrimaryID)
	}

	with := build()
	orderPrecisionItems(with, false, true)
	if with[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("有意图时首位 = %s，期望 CVE-2024-0002（有 PoC 的应提前）", with[0].PrimaryID)
	}
}

// TestOrderPrecisionItems_VersionThenCVSSThenPublished 断言后续排序键的次序：
// 版本档位 → CVSS → 发布时间 → 主键。
func TestOrderPrecisionItems_VersionThenCVSSThenPublished(t *testing.T) {
	older := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	// 版本档位优先：exact(3) > range(2)。
	items := []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 0.02, versionRank: 2},
		{PrimaryID: "CVE-2024-0002", rrf: 0.02, versionRank: 3},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("版本档位优先时首位 = %s，期望 CVE-2024-0002", items[0].PrimaryID)
	}

	// 版本相同时按 CVSS 降序。
	items = []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 0.02, versionRank: 2, CVSSV3Score: ptr(7.5)},
		{PrimaryID: "CVE-2024-0002", rrf: 0.02, versionRank: 2, CVSSV3Score: ptr(9.8)},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("CVSS 优先时首位 = %s，期望 CVE-2024-0002", items[0].PrimaryID)
	}

	// CVSS 相同时按发布时间降序。
	items = []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 0.02, versionRank: 2, CVSSV3Score: ptr(7.5), PublishedAt: &older},
		{PrimaryID: "CVE-2024-0002", rrf: 0.02, versionRank: 2, CVSSV3Score: ptr(7.5), PublishedAt: &newer},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("发布时间优先时首位 = %s，期望 CVE-2024-0002", items[0].PrimaryID)
	}

	// 全同则按主键升序，保证结果稳定。
	items = []PrecisionItem{
		{PrimaryID: "CVE-2024-0002", rrf: 0.02, versionRank: 2},
		{PrimaryID: "CVE-2024-0001", rrf: 0.02, versionRank: 2},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("主键升序时首位 = %s，期望 CVE-2024-0001", items[0].PrimaryID)
	}
}

// TestOrderPrecisionItems_CVSSNullLast 断言没有 CVSS 的条目排到最后。
func TestOrderPrecisionItems_CVSSNullLast(t *testing.T) {
	items := []PrecisionItem{
		{PrimaryID: "CVE-2024-0001", rrf: 0.02, versionRank: 2},
		{PrimaryID: "CVE-2024-0002", rrf: 0.02, versionRank: 2, CVSSV3Score: ptr(5.0)},
	}
	orderPrecisionItems(items, false, false)
	if items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("首位 = %s，期望 CVE-2024-0002（有 CVSS 的在前）", items[0].PrimaryID)
	}
}

// TestKeywordCoverage 断言关键词覆盖率：命中的词越多比例越高。
func TestKeywordCoverage(t *testing.T) {
	text := "nginx buffer overflow leads to remote code execution"
	tokens := []string{"nginx", "overflow", "code"}
	got := keywordCoverage(text, tokens)
	if got <= 0 || got > 1 {
		t.Fatalf("覆盖率 = %v，期望在 (0,1] 之间", got)
	}
	if got != 1 {
		t.Errorf("三个词都命中时覆盖率 = %v，期望 1", got)
	}
	if empty := keywordCoverage(text, nil); empty != 0 {
		t.Errorf("没有关键词时覆盖率 = %v，期望 0", empty)
	}
	miss := keywordCoverage(text, []string{"不存在的词"})
	if miss != 0 {
		t.Errorf("完全不命中时覆盖率 = %v，期望 0", miss)
	}
}

// TestMergeUnique 断言合并去重保持顺序。
func TestMergeUnique(t *testing.T) {
	got := mergeUnique([]string{"a", "b"}, []string{"b", "c"})
	if len(got) != 3 {
		t.Fatalf("合并后 = %v，期望 3 项", got)
	}
	want := []string{"a", "b", "c"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("合并后 = %v，期望 %v", got, want)
		}
	}
}

// TestCVSSCompare 断言空值视为最低分。
func TestCVSSCompare(t *testing.T) {
	if cvssCompare(nil, ptr(1.0)) >= 0 {
		t.Error("空分应小于任何分值")
	}
	if cvssCompare(ptr(9.0), nil) <= 0 {
		t.Error("有分应大于空分")
	}
	if cvssCompare(ptr(7.0), ptr(7.0)) != 0 {
		t.Error("相同分值应返回 0")
	}
}

// TestPublishedDescAndEqual 断言空发布时间视为最旧。
func TestPublishedDescAndEqual(t *testing.T) {
	older := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	if publishedDesc(nil, &older) {
		t.Error("空时间不应比有时间的更靠前")
	}
	if !publishedDesc(&newer, nil) {
		t.Error("有时间应排在空时间之前")
	}
	if !publishedEqual(nil, nil) {
		t.Error("两个空时间应视为相同")
	}
	if publishedEqual(nil, &older) {
		t.Error("空时间与有时间不应视为相同")
	}
}

// TestPrecisionRerankDocument 断言重排文档包含标题、描述与受影响产品。
func TestPrecisionRerankDocument(t *testing.T) {
	it := PrecisionItem{Title: "nginx overflow", Description: "描述内容"}
	doc := precisionRerankDocument(it, "nginx, nginx.org")
	if doc == "" {
		t.Fatal("重排文档不应为空")
	}
	for _, want := range []string{"nginx overflow", "描述内容", "nginx.org"} {
		if !strings.Contains(doc, want) {
			t.Errorf("重排文档应包含 %q，实际 %q", want, doc)
		}
	}
}
