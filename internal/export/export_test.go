package export

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/diting/diting/internal/search"
)

// TestParseMappingObjectSortsByTarget 对象形态的映射按目标列名排序，保证导出结果可复现。
func TestParseMappingObjectSortsByTarget(t *testing.T) {
	raw := json.RawMessage(`{"等级":"severity","漏洞编号":"public_id","标题":"title"}`)

	cols, err := ParseMapping(raw)
	if err != nil {
		t.Fatalf("解析字段映射失败：%v", err)
	}
	if len(cols) != 3 {
		t.Fatalf("期望 3 列，实际 %d", len(cols))
	}
	want := []string{"标题", "漏洞编号", "等级"}
	for i, col := range cols {
		if col.Target != want[i] {
			t.Fatalf("第 %d 列期望 %q，实际 %q", i, want[i], col.Target)
		}
	}
	if cols[1].Field != FieldPublicID {
		t.Fatalf("期望漏洞编号映射到 public_id，实际 %q", cols[1].Field)
	}
}

// TestParseMappingArrayKeepsOrder 数组形态的映射保持给定顺序。
func TestParseMappingArrayKeepsOrder(t *testing.T) {
	raw := json.RawMessage(`[{"target":"等级","field":"severity"},{"target":"标题","field":"title"}]`)

	cols, err := ParseMapping(raw)
	if err != nil {
		t.Fatalf("解析字段映射失败：%v", err)
	}
	if len(cols) != 2 {
		t.Fatalf("期望 2 列，实际 %d", len(cols))
	}
	if cols[0].Target != "等级" || cols[1].Target != "标题" {
		t.Fatalf("列顺序不对：%+v", cols)
	}
}

// TestParseMappingRejectsInvalid 非法映射要报错，不能静默放行。
func TestParseMappingRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"未知字段":    `{"列":"not_a_field"}`,
		"空映射":     `{}`,
		"空目标列名":   `{"":"title"}`,
		"不是对象或数组": `"title"`,
		"空内容":     ``,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseMapping(json.RawMessage(raw)); err == nil {
				t.Fatalf("期望报错，实际 nil")
			}
		})
	}
}

// TestPublicID 命名空间形态的编号不得对外（设计文档 §6.4）。
func TestPublicID(t *testing.T) {
	cases := map[string]string{
		"cvelistv5:CVE-2024-1234": "",
		"nvd:CVE-2024-1234":       "",
		"cnnvd:CNNVD-2024-1":      "",
		"CNVD-2024-1234":          "CNVD-2024-1234",
		"CVE-2024-1234":           "CVE-2024-1234",
		"":                        "",
	}
	for in, want := range cases {
		if got := PublicID(in); got != want {
			t.Fatalf("PublicID(%q) 期望 %q，实际 %q", in, want, got)
		}
	}
}

// TestValue 取值覆盖各字段类型。
func TestValue(t *testing.T) {
	score := 7.5
	score4 := 9.8
	published := time.Date(2024, 5, 1, 8, 0, 0, 0, time.UTC)
	row := search.ExportRow{
		PrimaryID:        "CVE-2024-1234",
		Title:            "示例漏洞",
		Description:      "描述",
		Severity:         "high",
		CVSSV3Score:      &score,
		CVSSV4Score:      &score4,
		PublishedAt:      &published,
		Status:           "active",
		VulnType:         "远程代码执行",
		CWEIDs:           []string{"CWE-79", "CWE-89"},
		RefURLs:          []string{"https://example.test/a", "https://example.test/b"},
		Sources:          []search.ExportSource{{Source: "cvelistv5", SourceID: "CVE-2024-1234"}, {Source: "nvd", SourceID: "CVE-2024-1234"}},
		AffectedProducts: []string{"vendor:product"},
	}

	if got := Value(row, FieldPublicID); got != "CVE-2024-1234" {
		t.Fatalf("public_id 期望 CVE-2024-1234，实际 %q", got)
	}
	if got := Value(row, FieldCVSSV3Score); got != "7.5" {
		t.Fatalf("cvss_v3_score 期望 7.5，实际 %q", got)
	}
	if got := Value(row, FieldCVSSV4Score); got != "9.8" {
		t.Fatalf("cvss_v4_score 期望 9.8，实际 %q", got)
	}
	if got := Value(row, FieldPublishedAt); got != "2024-05-01T08:00:00Z" {
		t.Fatalf("published_at 期望 2024-05-01T08:00:00Z，实际 %q", got)
	}
	if got := Value(row, FieldCWEIDs); got != "CWE-79,CWE-89" {
		t.Fatalf("cwe_ids 期望 CWE-79,CWE-89，实际 %q", got)
	}
	if got := Value(row, FieldSourceIDs); got != "cvelistv5:CVE-2024-1234;nvd:CVE-2024-1234" {
		t.Fatalf("source_ids 期望两个来源编号，实际 %q", got)
	}
	if got := Value(row, FieldCVEID); got != "CVE-2024-1234" {
		t.Fatalf("cve_id 期望 CVE-2024-1234，实际 %q", got)
	}
	if got := Value(row, FieldCNNVDID); got != "" {
		t.Fatalf("cnnvd_id 期望空，实际 %q", got)
	}
	if got := Value(row, FieldAffectedProducts); got != "vendor:product" {
		t.Fatalf("affected_products 期望 vendor:product，实际 %q", got)
	}
}

// TestValueNilScore 分数为空时导出空串，不能写 "0"。
func TestValueNilScore(t *testing.T) {
	if got := Value(search.ExportRow{}, FieldCVSSV3Score); got != "" {
		t.Fatalf("期望空串，实际 %q", got)
	}
	if got := Value(search.ExportRow{}, FieldPublishedAt); got != "" {
		t.Fatalf("期望空串，实际 %q", got)
	}
}
