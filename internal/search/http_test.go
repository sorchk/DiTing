package search

import (
	"net/url"
	"testing"
)

func TestParseQuery_ReadsAllParams(t *testing.T) {
	values := url.Values{
		ParamSoftwareName:     {" nginx "},
		ParamVersion:          {"1.5"},
		ParamKeyword:          {"反序列化"},
		ParamSort:             {SortPublishedDes},
		ParamPage:             {"2"},
		ParamPageSize:         {"50"},
		ParamIncludeWithdrawn: {"true"},
	}
	q, err := ParseQuery(values)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if q.SoftwareName != "nginx" || q.Version != "1.5" || q.Keyword != "反序列化" {
		t.Errorf("文本字段解析错误：%+v", q)
	}
	if q.Sort != SortPublishedDes {
		t.Errorf("排序 = %q，期望 %q", q.Sort, SortPublishedDes)
	}
	if q.Page != 2 || q.PageSize != 50 {
		t.Errorf("分页 = (%d,%d)，期望 (2,50)", q.Page, q.PageSize)
	}
	if !q.IncludeWithdrawn {
		t.Error("include_withdrawn 应为真")
	}
}

// 空条件是合法请求：不填任何条件时返回最近更新的漏洞。
func TestParseQuery_EmptyIsAllowed(t *testing.T) {
	q, err := ParseQuery(url.Values{})
	if err != nil {
		t.Fatalf("空条件不应报错，实际 %v", err)
	}
	if q.SoftwareName != "" || q.Keyword != "" || q.ID != "" || q.Source != "" {
		t.Errorf("空条件解析结果应全为空：%+v", q)
	}
}

// 漏洞 ID 与来源参数要能解析出来。
func TestParseQuery_ReadsIDAndSource(t *testing.T) {
	q, err := ParseQuery(url.Values{
		ParamID:     {" CVE-2024-0001 "},
		ParamSource: {" osv "},
	})
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if q.ID != "CVE-2024-0001" {
		t.Errorf("漏洞 ID = %q，期望 CVE-2024-0001", q.ID)
	}
	if q.Source != "osv" {
		t.Errorf("来源 = %q，期望 osv", q.Source)
	}
}

func TestParseQuery_KeywordOnlyIsValid(t *testing.T) {
	q, err := ParseQuery(url.Values{ParamKeyword: {"struts"}})
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if q.Keyword != "struts" {
		t.Errorf("关键词 = %q，期望 struts", q.Keyword)
	}
}

func TestParseQuery_BadPageIsError(t *testing.T) {
	if _, err := ParseQuery(url.Values{
		ParamSoftwareName: {"nginx"},
		ParamPage:         {"abc"},
	}); err == nil {
		t.Fatal("page 不是整数时应报错")
	}
	if _, err := ParseQuery(url.Values{
		ParamSoftwareName: {"nginx"},
		ParamPageSize:     {"abc"},
	}); err == nil {
		t.Fatal("page_size 不是整数时应报错")
	}
}

func TestParseQuery_BooleanValues(t *testing.T) {
	cases := map[string]bool{
		"1": true, "true": true, "TRUE": true, "yes": true, "on": true,
		"0": false, "false": false, "no": false, "": false, "随便": false,
	}
	for raw, want := range cases {
		q, err := ParseQuery(url.Values{
			ParamSoftwareName:     {"nginx"},
			ParamIncludeWithdrawn: {raw},
		})
		if err != nil {
			t.Fatalf("解析失败：%v", err)
		}
		if q.IncludeWithdrawn != want {
			t.Errorf("include_withdrawn=%q 解析为 %v，期望 %v", raw, q.IncludeWithdrawn, want)
		}
	}
}

// 纯空白视为没填（不是错误）。
func TestParseQuery_WhitespaceOnlyIsEmptyValue(t *testing.T) {
	q, err := ParseQuery(url.Values{ParamSoftwareName: {"   "}})
	if err != nil {
		t.Fatalf("纯空白不应报错，实际 %v", err)
	}
	if q.SoftwareName != "" {
		t.Errorf("软件名 = %q，期望空串（纯空白视为没填）", q.SoftwareName)
	}
}
