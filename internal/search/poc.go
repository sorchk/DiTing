// PoC 信号派生（spec §6.10）。
//
// 背景：vulnerabilities 表里**没有** PoC 相关列，ETL 也没把源侧的 PoC 标记
// 落成结构化字段。但信号一直存在——vulnerability_sources.raw（JSONB，保存各
// 来源的原始记录）里带着源侧的 PoC 标记。本文件在**检索层**从 raw 派生，
// 不做 DDL、不改 ETL、不抓外链。
//
// 两级证据（先权威、后启发式）：
//
//	权威（confidence=source）：源官方标记
//	  - nvd：raw.references[].tags 含 "Exploit"
//	  - cvelistv5：raw.containers.cna.references[].tags / raw.containers.adp[].references[].tags 含 "exploit"
//	  - osv：raw.references[].type = "exploit"
//	  - avd：raw.status 含 PoC 标记
//	启发式（confidence=heuristic）：引用链接的域名/路径特征
//	  - exploit-db.com、packetstormsecurity.*、seebug.org、vulners.com、GitHub 上的 poc/exploit 路径
//
// 「宁可空着，也不编」：库内基本没有 PoC 正文，summary 找不到就返回空串——
// 空串表示"库内没有可用正文"，不是"没有 PoC"（available 才是那个字段）。
package search

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// PoC 置信度取值（spec §6.10.2）。
const (
	// PoCConfidenceSource 表示信号来自源官方标记（权威）。
	PoCConfidenceSource = "source"
	// PoCConfidenceHeuristic 表示信号来自引用链接特征（启发式）。
	PoCConfidenceHeuristic = "heuristic"
	// PoCConfidenceNone 表示没有任何 PoC 信号。
	PoCConfidenceNone = "none"
)

// PoCSummaryMaxRunes 是 PoC 说明片段的最大字符数。
const PoCSummaryMaxRunes = 600

// PoCInfo 是一条漏洞的 PoC 信号。
//
// 字段恒存在（不省略）：available=false + confidence="none" + 空数组/空串
// 表示"没有可用信号"，调用方不必猜语义。
type PoCInfo struct {
	// Available 表示是否检测到 PoC 信号。
	Available bool `json:"available"`
	// Confidence 取值 source / heuristic / none。
	Confidence string `json:"confidence"`
	// Evidence 是信号证据，形如 "nvd:references[].tags=Exploit"、"ref:www.exploit-db.com"。
	Evidence []string `json:"evidence"`
	// URLs 是被判定为 PoC 链接的地址。
	URLs []string `json:"urls"`
	// Summary 是库内可用的 PoC 说明片段；没有就空串（不编造）。
	Summary string `json:"summary"`
}

// newEmptyPoC 构造"无信号"的 PoCInfo。
func newEmptyPoC() PoCInfo {
	return PoCInfo{
		Available:  false,
		Confidence: PoCConfidenceNone,
		Evidence:   []string{},
		URLs:       []string{},
		Summary:    "",
	}
}

// pocURLPatterns 是启发式 PoC 链接的域名/路径特征。
//
// 只收"公认的漏洞利用代码托管点"，不收泛泛的安全博客——启发式本来就该宁缺毋滥。
var pocURLPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)exploit-db\.com`),
	regexp.MustCompile(`(?i)packetstormsecurity\.(com|net)`),
	regexp.MustCompile(`(?i)seebug\.org`),
	regexp.MustCompile(`(?i)vulners\.com`),
	regexp.MustCompile(`(?i)github\.com/[^/]+/[^/]*(poc|exploit)`),
}

// pocSummaryPatterns 是描述正文里 PoC 说明的触发词（大小写不敏感）。
var pocSummaryPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bPOC\b`),
	regexp.MustCompile(`(?i)proof[- ]of[- ]concept`),
	regexp.MustCompile(`(?i)exploit code`),
}

// derivePoC 给一批漏洞主键（primary_id）派生 PoC 信号。
//
// ids 为空时返回空 map（不是 nil，便于调用方直接取值）。
// 只在候选池内调用（全库 JSONB 展开很慢，池内毫秒级）。
func (s *Service) derivePoC(ctx context.Context, ids []string) (map[string]PoCInfo, error) {
	out := make(map[string]PoCInfo, len(ids))
	if len(ids) == 0 {
		return out, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT v.primary_id, vs.source, vs.raw, coalesce(v.ref_urls, '{}'::text[])
		  FROM vulnerability_sources vs
		  JOIN vulnerabilities v ON v.id = vs.vulnerability_id
		 WHERE v.primary_id = ANY($1::text[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("读取漏洞来源失败：%w", err)
	}
	defer rows.Close()

	// 先按 ID 汇总：权威证据、启发式证据、PoC 链接。
	type pocAccum struct {
		sourceEvidence []string
		heuristic      []string
		urls           []string
	}
	acc := make(map[string]*pocAccum, len(ids))
	for rows.Next() {
		var (
			vid     string
			source  string
			raw     []byte
			refURLs []string
		)
		if err := rows.Scan(&vid, &source, &raw, &refURLs); err != nil {
			return nil, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		a := acc[vid]
		if a == nil {
			a = &pocAccum{}
			acc[vid] = a
		}
		if hit, evidence := pocEvidenceFromRaw(source, raw); hit {
			a.sourceEvidence = append(a.sourceEvidence, evidence)
		}
		for _, u := range refURLs {
			if !pocURLHit(u) {
				continue
			}
			a.urls = append(a.urls, u)
			a.heuristic = append(a.heuristic, "ref:"+refURLHost(u))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取漏洞来源失败：%w", err)
	}

	for vid, a := range acc {
		info := newEmptyPoC()
		info.Evidence = append(info.Evidence, a.sourceEvidence...)
		info.Evidence = append(info.Evidence, a.heuristic...)
		info.URLs = append(info.URLs, a.urls...)
		switch {
		case len(a.sourceEvidence) > 0:
			info.Available = true
			info.Confidence = PoCConfidenceSource
		case len(a.heuristic) > 0:
			info.Available = true
			info.Confidence = PoCConfidenceHeuristic
		}
		out[vid] = info
	}
	return out, nil
}

// pocEvidenceFromRaw 按来源判定 raw 里的 PoC 官方标记。
//
// 返回 (命中, 证据文本)。raw 不是合法 JSON 或结构不认识的来源 → (false, "")。
func pocEvidenceFromRaw(source string, raw []byte) (bool, string) {
	if len(raw) == 0 {
		return false, ""
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, ""
	}

	switch source {
	case "nvd":
		if jsonHasTag(doc["references"], "exploit") {
			return true, "nvd:references[].tags=Exploit"
		}
	case "cvelistv5":
		containers, _ := doc["containers"].(map[string]any)
		if containers == nil {
			return false, ""
		}
		if cna, ok := containers["cna"].(map[string]any); ok {
			if jsonHasTag(cna["references"], "exploit") {
				return true, "cvelistv5:cna.references[].tags=exploit"
			}
		}
		if adp, ok := containers["adp"].([]any); ok {
			for _, entry := range adp {
				container, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				if jsonHasTag(container["references"], "exploit") {
					return true, "cvelistv5:adp.references[].tags=exploit"
				}
			}
		}
	case "osv":
		if jsonHasType(doc["references"], "exploit") {
			return true, "osv:references[].type=exploit"
		}
	case "avd":
		if status, ok := doc["status"].(string); ok && strings.Contains(strings.ToLower(status), "poc") {
			return true, "avd:status=PoC"
		}
	}
	return false, ""
}

// jsonHasTag 判断 references 数组里是否有元素的 tags 含指定标签（大小写不敏感）。
func jsonHasTag(refs any, tag string) bool {
	list, ok := refs.([]any)
	if !ok {
		return false
	}
	for _, entry := range list {
		ref, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		tags, ok := ref["tags"].([]any)
		if !ok {
			continue
		}
		for _, t := range tags {
			s, ok := t.(string)
			if !ok {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(s), tag) {
				return true
			}
		}
	}
	return false
}

// jsonHasType 判断 references 数组里是否有元素的 type 等于指定值（大小写不敏感）。
func jsonHasType(refs any, typ string) bool {
	list, ok := refs.([]any)
	if !ok {
		return false
	}
	for _, entry := range list {
		ref, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		s, ok := ref["type"].(string)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(s), typ) {
			return true
		}
	}
	return false
}

// pocURLHit 判断链接是否命中启发式 PoC 特征。
func pocURLHit(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return false
	}
	for _, p := range pocURLPatterns {
		if p.MatchString(u) {
			return true
		}
	}
	return false
}

// refURLHost 取链接的 host（解析失败时退回原串）。
func refURLHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return u.Host
}

// pocSummaryFromDescription 从描述里截取 PoC 说明片段。
//
// 库里几乎没有 PoC 正文（实测 2 万条描述里含 PoC 文本的只有 8 条），
// 所以绝大多数条目返回空串——这是预期行为，不是缺陷。
func pocSummaryFromDescription(desc string) string {
	if desc == "" {
		return ""
	}
	lower := strings.ToLower(desc)
	idx := -1
	for _, p := range pocSummaryPatterns {
		if loc := p.FindStringIndex(lower); loc != nil && (idx == -1 || loc[0] < idx) {
			idx = loc[0]
		}
	}
	if idx == -1 {
		return ""
	}
	return truncateRunes(strings.TrimSpace(desc[idx:]), PoCSummaryMaxRunes)
}

// containsExploitIntent 判断关键词里是否表达了"可利用性"意图。
//
// 命中时 PoC 才参与排序（spec §6.7 的 PoC 提升规则）；
// 未命中时 PoC 只在结果里如实展示，不影响顺序。
func containsExploitIntent(keyword string) bool {
	lower := strings.ToLower(keyword)
	if lower == "" {
		return false
	}
	intentWords := []string{"poc", "exploit", "exploitable", "可利用", "利用链", "复现", "利用代码"}
	for _, w := range intentWords {
		if strings.Contains(lower, strings.ToLower(w)) {
			return true
		}
	}
	return false
}
