// Package etl 实现数据源归一化与字段冲突合并（spec §6.4）。
//
// 本文件只包含纯函数，不涉及数据库与网络访问。
package etl

import (
	"sort"
	"strings"

	"github.com/diting/diting/internal/domain"
)

// explicitPriorityBase 是显式 SourcePriority 的基准偏移：
// 显式指定的优先级一律高于按来源名推导的默认档位，默认档位内部再按数值比较。
const explicitPriorityBase = 1000

// unknownRangeKind 是 range_kind 的兜底值（数据库默认 'unknown'）。
const unknownRangeKind = "unknown"

// MergeVulnerability 把同一漏洞的多条来源记录合并为一条归一化记录。
//
// 字段冲突规则见 spec §6.4：
//   - 标题、描述、类型：按源优先级 cvelistv5 > nvd > cnnvd > osv > avd 取第一个非空值；
//   - CVSS：优先 NVD，缺失时用 cvelistV5，都没有再回退到其它来源；
//   - published_at 取最早，modified_at 取最晚；
//   - severity 取更严重者（critical > high > medium > low > unknown）；
//   - status 取更"终态"者（rejected > withdrawn > active），终态不被 active 覆盖；
//   - is_domestic_only：来源含 cnnvd/cnvd 且整组无任何 CVE 关联时为 true。
func MergeVulnerability(sources []domain.SourceRecord) domain.Vulnerability {
	out := domain.Vulnerability{
		Severity: domain.SeverityUnknown,
		Status:   domain.StatusActive,
	}
	if len(sources) == 0 {
		return out
	}

	// 按源优先级排序（稳定排序，同优先级保持入参顺序）。
	ordered := orderRecords(sources)

	// 标题、描述、类型：按优先级取第一个非空值。
	for _, r := range ordered {
		if out.Title == "" {
			out.Title = strings.TrimSpace(r.Vulnerability.Title)
		}
		if out.Description == "" {
			out.Description = strings.TrimSpace(r.Vulnerability.Description)
		}
		if out.VulnType == "" {
			out.VulnType = strings.TrimSpace(r.Vulnerability.VulnType)
		}
	}

	// severity：取更严重者。
	for _, r := range ordered {
		s := r.Vulnerability.Severity
		if s.Rank() > out.Severity.Rank() {
			out.Severity = s
		}
	}
	if out.Severity == "" {
		out.Severity = domain.SeverityUnknown
	}

	// CVSS：优先 NVD，缺失时用 cvelistV5。
	cvssCandidates := orderCVSSCandidates(ordered)
	out.CVSSv3Score, out.CVSSv3Vector = pickCVSS(cvssCandidates,
		func(r domain.SourceRecord) *float64 { return r.Vulnerability.CVSSv3Score },
		func(r domain.SourceRecord) string { return r.Vulnerability.CVSSv3Vector })
	out.CVSSv4Score, out.CVSSv4Vector = pickCVSS(cvssCandidates,
		func(r domain.SourceRecord) *float64 { return r.Vulnerability.CVSSv4Score },
		func(r domain.SourceRecord) string { return r.Vulnerability.CVSSv4Vector })

	// published_at 取最早，modified_at 取最晚。
	for _, r := range ordered {
		v := r.Vulnerability
		if v.PublishedAt != nil && (out.PublishedAt == nil || v.PublishedAt.Before(*out.PublishedAt)) {
			out.PublishedAt = v.PublishedAt
		}
		if v.ModifiedAt != nil && (out.ModifiedAt == nil || v.ModifiedAt.After(*out.ModifiedAt)) {
			out.ModifiedAt = v.ModifiedAt
		}
	}

	// status：取更终态者。
	out.Status = mergeStatus(sources)

	// is_domestic_only：国内源且整组无 CVE 关联。
	out.IsDomesticOnly = isDomesticOnly(sources)

	// CWE 与参考链接：并集去重，保持优先级顺序。
	out.CWEIDs = mergeCWEIDs(ordered)
	out.RefURLs = mergeRefURLs(ordered)

	// primary_id：按 C1 回退链在所有候选中挑选。
	out.PrimaryID = domain.ChoosePrimaryID(primaryIDCandidates(ordered))

	return out
}

// MergeAffected 合并受影响产品列表，按
// (source, vendor, product, version_range_raw) 去重；
// version_range_raw 为空时用 version_start|version_end|version_exact 拼稳定键。
//
// 重复项保留信息更完整的一条：已有记录的非空字段不被新记录的空值覆盖，
// 新记录可以补齐已有记录缺失的字段。入参切片不会被修改。
func MergeAffected(existing, incoming []domain.AffectedProduct) []domain.AffectedProduct {
	out := make([]domain.AffectedProduct, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))

	appendOne := func(p domain.AffectedProduct) {
		key := affectedKey(p)
		if i, ok := index[key]; ok {
			out[i] = mergeAffectedItem(out[i], p)
			return
		}
		index[key] = len(out)
		out = append(out, p)
	}

	for _, p := range existing {
		appendOne(p)
	}
	for _, p := range incoming {
		appendOne(p)
	}
	return out
}

// orderRecords 按有效优先级降序稳定排序，返回新切片。
func orderRecords(sources []domain.SourceRecord) []domain.SourceRecord {
	out := make([]domain.SourceRecord, len(sources))
	copy(out, sources)
	sort.SliceStable(out, func(i, j int) bool {
		return effectivePriority(out[i]) > effectivePriority(out[j])
	})
	return out
}

// effectivePriority 返回记录的有效优先级：显式 SourcePriority 优先，否则按来源名推导。
func effectivePriority(r domain.SourceRecord) int {
	if r.SourcePriority > 0 {
		return explicitPriorityBase + r.SourcePriority
	}
	return domain.SourcePriority(r.Source)
}

// orderCVSSCandidates 按 CVSS 优先级重排候选：NVD → cvelistV5 → 其它来源。
func orderCVSSCandidates(ordered []domain.SourceRecord) []domain.SourceRecord {
	var nvd, cvelist, rest []domain.SourceRecord
	for _, r := range ordered {
		switch strings.ToLower(strings.TrimSpace(r.Source)) {
		case "nvd":
			nvd = append(nvd, r)
		case "cvelistv5":
			cvelist = append(cvelist, r)
		default:
			rest = append(rest, r)
		}
	}
	out := make([]domain.SourceRecord, 0, len(ordered))
	out = append(out, nvd...)
	out = append(out, cvelist...)
	out = append(out, rest...)
	return out
}

// pickCVSS 从候选记录中挑出 CVSS 分数与向量：两者分别取第一个非空值。
func pickCVSS(records []domain.SourceRecord,
	score func(domain.SourceRecord) *float64,
	vector func(domain.SourceRecord) string) (*float64, string) {
	var s *float64
	var v string
	for _, r := range records {
		if s == nil {
			if x := score(r); x != nil {
				s = x
			}
		}
		if v == "" {
			v = vector(r)
		}
		if s != nil && v != "" {
			break
		}
	}
	return s, v
}

// mergeStatus 取更终态的 status（rejected > withdrawn > active）。
func mergeStatus(records []domain.SourceRecord) domain.Status {
	best := domain.Status("")
	for _, r := range records {
		s := r.EffectiveStatus()
		if s.Terminality() > best.Terminality() {
			best = s
		}
	}
	if best == "" {
		return domain.StatusActive
	}
	return best
}

// isDomesticOnly 判定国内源专属漏洞：来源含 cnnvd/cnvd 且整组无任何 CVE 关联。
func isDomesticOnly(records []domain.SourceRecord) bool {
	domestic := false
	for _, r := range records {
		if domain.IsDomesticSource(r.Source) {
			domestic = true
			break
		}
	}
	if !domestic {
		return false
	}
	for _, r := range records {
		if hasCVEAssociation(r) {
			return false
		}
	}
	return true
}

// hasCVEAssociation 判断一条来源记录是否与某个 CVE 关联。
func hasCVEAssociation(r domain.SourceRecord) bool {
	// cvelistv5 本身就是 CVE 列表，天然带 CVE 关联。
	if strings.EqualFold(strings.TrimSpace(r.Source), "cvelistv5") {
		return true
	}
	if domain.HasCVEID(r.SourceID) || domain.HasCVEID(r.Vulnerability.PrimaryID) {
		return true
	}
	for _, u := range r.Vulnerability.RefURLs {
		if strings.Contains(strings.ToUpper(u), "CVE-") {
			return true
		}
	}
	return false
}

// mergeCWEIDs 合并 CWE 编号并集，按优先级顺序去重（大小写不敏感）。
func mergeCWEIDs(ordered []domain.SourceRecord) []string {
	var out []string
	seen := make(map[string]bool)
	for _, r := range ordered {
		for _, id := range r.Vulnerability.CWEIDs {
			v := strings.TrimSpace(id)
			if v == "" {
				continue
			}
			key := strings.ToUpper(v)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, v)
		}
	}
	return out
}

// mergeRefURLs 合并参考链接并集，按优先级顺序去重。
func mergeRefURLs(ordered []domain.SourceRecord) []string {
	var out []string
	seen := make(map[string]bool)
	for _, r := range ordered {
		for _, u := range r.Vulnerability.RefURLs {
			v := strings.TrimSpace(u)
			if v == "" {
				continue
			}
			if seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// primaryIDCandidates 汇总 primary_id 候选：每条记录先取归一化 primary_id，再取源内 ID。
func primaryIDCandidates(ordered []domain.SourceRecord) []string {
	var out []string
	for _, r := range ordered {
		if id := strings.TrimSpace(r.Vulnerability.PrimaryID); id != "" {
			out = append(out, id)
		}
		if id := strings.TrimSpace(r.SourceID); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// affectedKey 计算受影响产品的去重键。
func affectedKey(p domain.AffectedProduct) string {
	rangeKey := strings.TrimSpace(p.VersionRangeRaw)
	if rangeKey == "" {
		rangeKey = strings.Join([]string{
			strings.TrimSpace(p.VersionStart),
			strings.TrimSpace(p.VersionEnd),
			strings.TrimSpace(p.VersionExact),
		}, "|")
	}
	return strings.Join([]string{
		strings.TrimSpace(p.Source),
		strings.TrimSpace(p.Vendor),
		strings.TrimSpace(p.Product),
		rangeKey,
	}, "|")
}

// mergeAffectedItem 合并两条重复的受影响产品：a 优先，只用 b 补齐 a 的空字段。
func mergeAffectedItem(a, b domain.AffectedProduct) domain.AffectedProduct {
	if a.Source == "" {
		a.Source = b.Source
	}
	if a.Vendor == "" {
		a.Vendor = b.Vendor
	}
	if a.Product == "" {
		a.Product = b.Product
	}
	if a.ProductDisplay == "" {
		a.ProductDisplay = b.ProductDisplay
	}
	if a.Ecosystem == "" {
		a.Ecosystem = b.Ecosystem
	}
	if a.CPE == "" {
		a.CPE = b.CPE
	}
	if (a.RangeKind == "" || a.RangeKind == unknownRangeKind) && b.RangeKind != "" {
		a.RangeKind = b.RangeKind
	}
	if a.VersionStart == "" && b.VersionStart != "" {
		a.VersionStart = b.VersionStart
		a.VersionStartExclusive = b.VersionStartExclusive
	}
	if a.VersionEnd == "" && b.VersionEnd != "" {
		a.VersionEnd = b.VersionEnd
		a.VersionEndInclusive = b.VersionEndInclusive
	}
	if a.VersionExact == "" {
		a.VersionExact = b.VersionExact
	}
	if a.VersionRangeRaw == "" {
		a.VersionRangeRaw = b.VersionRangeRaw
	}
	return a
}
