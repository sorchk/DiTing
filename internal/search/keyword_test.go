package search

import (
	"context"
	"strings"
	"testing"
)

// TestKeywordTokens 断言关键字按空白拆词、空词被丢弃。
func TestKeywordTokens(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"nginx", []string{"nginx"}},
		{"  nginx  ", []string{"nginx"}},
		{"Struts 反序列化", []string{"Struts", "反序列化"}},
		{"a\tb\nc", []string{"a", "b", "c"}},
		{"   ", nil},
		{"", nil},
	}
	for _, c := range cases {
		got := keywordTokens(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("keywordTokens(%q) = %v，期望 %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("keywordTokens(%q) = %v，期望 %v", c.in, got, c.want)
			}
		}
	}
}

// TestEscapeLikePattern 断言 LIKE 模式里的 % _ \ 被转义（关键字按字面量匹配）。
func TestEscapeLikePattern(t *testing.T) {
	cases := map[string]string{
		"nginx":      "nginx",
		"100%":       `100\%`,
		"a_b":        `a\_b`,
		`back\slash`: `back\\slash`,
		"%_\\":       `\%\_\\`,
	}
	for in, want := range cases {
		if got := escapeLikePattern(in); got != want {
			t.Fatalf("escapeLikePattern(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestSearch_KeywordMatchesSubstringInLongText 断言关键字按「子串包含」匹配，
// 而不是整段文本相似度。
//
// 这是 R15 的核心修正：旧口径 similarity(整段文本, 关键字) > 0.15 会把
// 「描述很长、但确实提到了关键字」的漏洞全部误杀（真库实测 491 条只剩 4 条）。
func TestSearch_KeywordMatchesSubstringInLongText(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	long := strings.Repeat("这是一段很长的、与关键字无关的描述内容，用于稀释整体文本相似度。", 20)
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-1001",
		Title:     "某组件 nginx 处理请求时存在越界读写问题",
		// 描述很长，关键字只出现在末尾
		Description: long + "受影响版本包含 nginx 1.0 到 1.20。",
		Severity:    "high", CVSS: f64(7.5),
	})
	seed(t, pool, vulnFixture{
		PrimaryID:   "CVE-2024-1002",
		Title:       "另一个无关漏洞",
		Description: "与关键字完全无关的描述。",
		Severity:    "low", CVSS: f64(2.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 || res.Items[0].PrimaryID != "CVE-2024-1001" {
		t.Fatalf("关键字检索结果 = %v，期望仅 CVE-2024-1001", ids(res.Items))
	}
}

// TestSearch_KeywordIsCaseInsensitive 断言关键字匹配大小写不敏感。
func TestSearch_KeywordIsCaseInsensitive(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-2001", Title: "NGINX 配置解析缺陷",
		Severity: "medium", CVSS: f64(5.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "nginx"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 || res.Items[0].PrimaryID != "CVE-2024-2001" {
		t.Fatalf("大小写不敏感匹配失败，结果 = %v", ids(res.Items))
	}
}

// TestSearch_KeywordMultipleTokensAllMustMatch 断言多个检索词必须全部出现，
// 但不要求相邻。
func TestSearch_KeywordMultipleTokensAllMustMatch(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-3001",
		Title:     "nginx 模块在解析配置时触发断言",
		// "nginx" 与 "缓冲区" 不相邻
		Description: "缓冲区越界检查缺失。",
		Severity:    "high", CVSS: f64(8.0),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-3002",
		Title:     "nginx 日志模块信息泄露",
		Severity:  "medium", CVSS: f64(5.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "nginx 缓冲区"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 || res.Items[0].PrimaryID != "CVE-2024-3001" {
		t.Fatalf("多词检索结果 = %v，期望仅 CVE-2024-3001", ids(res.Items))
	}
}

// TestSearch_KeywordWildcardIsLiteral 断言关键字里的 % 不会被当成通配符。
func TestSearch_KeywordWildcardIsLiteral(t *testing.T) {
	pool := newSearchPool(t)
	ctx := context.Background()

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-4001", Title: "CPU 占用率异常升高",
		Description: "在特定负载下占用率达到 100% CPU。",
		Severity:    "medium", CVSS: f64(5.0),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-4002", Title: "内存占用异常",
		Description: "占用率异常升高。",
		Severity:    "low", CVSS: f64(3.0),
	})

	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "100%"})
	if err != nil {
		t.Fatalf("检索失败：%v", err)
	}
	if res.Total != 1 || res.Items[0].PrimaryID != "CVE-2024-4001" {
		t.Fatalf("字面量匹配失败，结果 = %v", ids(res.Items))
	}
}

// TestAppendKeywordFilter_EmptyKeyword 断言空关键字不产生过滤条件。
func TestAppendKeywordFilter_EmptyKeyword(t *testing.T) {
	args := []any{}
	args, clause := appendKeywordFilter(args, "   ")
	if clause != "" {
		t.Fatalf("空关键字不应产生条件，实际 = %q", clause)
	}
	if len(args) != 0 {
		t.Fatalf("空关键字不应追加参数，实际 = %v", args)
	}
}
