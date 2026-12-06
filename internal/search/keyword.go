package search

import (
	"fmt"
	"strings"
)

// 关键字过滤口径（R15 慢路径整改）。
//
// 历史口径：similarity((coalesce(title,”)||' '||coalesce(description,”)), 关键字) > 0.15。
// 这个口径有两个实测出来的问题：
//
//  1. 误杀：要求"整段文本"与关键字的相似度超过 0.15，实际几乎不成立。
//     真库实测 product='nginx' 的漏洞有 491 条，加上关键字过滤后只剩 4 条。
//  2. 慢：similarity() 走不了 pg_trgm 的表达式索引，真库实测全表扫描 25 秒。
//
// 新口径：把关键字按空白拆成若干词，每个词都要在标题或描述里出现
// （子串包含、大小写不敏感、词与词之间不要求相邻）。
//
//   - 正确性：与用户预期一致，"Struts 反序列化"能命中"Apache Struts 反序列化漏洞"
//     与"Struts2 框架的反序列化漏洞"。
//   - 性能：ILIKE 能命中 idx_vuln_text_trgm（Bitmap Index Scan），
//     真库实测 keyword='nginx' 时 22ms、559 行命中。
//   - 中文可用：中文没有空格，整串当作一个词做子串包含，
//     "缓冲区溢出"能命中"xxx缓冲区溢出漏洞"。
const keywordFilterColumn = "(coalesce(v.title,'') || ' ' || coalesce(v.description,''))"

// appendKeywordFilter 把关键字过滤条件追加到 args，并返回对应的 SQL 片段。
//
// 返回的片段以 " AND " 开头；关键字为空时返回空片段且不改动 args。
// 参数顺序与占位符编号严格对应：每追加一个参数就用 len(args) 取它的编号。
func appendKeywordFilter(args []any, keyword string) ([]any, string) {
	tokens := keywordTokens(keyword)
	if len(tokens) == 0 {
		return args, ""
	}
	clauses := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		args = append(args, "%"+escapeLikePattern(tok)+"%")
		clauses = append(clauses, fmt.Sprintf("%s ILIKE $%d", keywordFilterColumn, len(args)))
	}
	return args, " AND " + strings.Join(clauses, " AND ")
}

// keywordTokens 把关键字拆成检索词：按空白切分，去掉空词。
//
// 不做中文分词：中文串整体作为一个词做子串包含（v1.0 不引入 zhparser，
// 与设计文档 R9 的约定一致）。
func keywordTokens(keyword string) []string {
	fields := strings.Fields(keyword)
	if len(fields) == 0 {
		return nil
	}
	return fields
}

// escapeLikePattern 转义 LIKE 模式里的特殊字符，让关键字按字面量匹配。
//
// ILIKE 的默认转义符是反斜杠：先转义反斜杠本身，再转义 % 与 _。
func escapeLikePattern(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return r.Replace(s)
}
