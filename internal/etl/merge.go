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

// CVSS 选择的来源名默认档位（数值越大越优先）。
const (
	cvssTierNVD       = 300
	cvssTierCvelistV5 = 200
	cvssTierOtherBase = 100
)

// MergeVulnerability 把同一漏洞的多条来源记录合并为一条归一化记录。
//
// 字段冲突规则见 spec §6.4：
//   - 标题、描述、类型：按源优先级 cvelistv5 > nvd > cnnvd > osv > avd 取第一个非空值；
//   - CVSS：分数与向量必须来自同一条来源记录（不允许跨源混搭），
//     优先选择同时具备 score 与 vector 的记录；
//     来源顺序为 显式 SourcePriority > NVD > cvelistV5 > 其它；
//   - published_at 取最早，modified_at 取最晚；
//   - severity 取更严重者（critical > high > medium > low > unknown），
//     该规则忽略源优先级，只看档位严格程度；
//   - status 取更"终态"者（rejected > withdrawn > active），
//     源级 Status 与漏洞级 Status 两个字段都参与判定，终态不被 active 覆盖；
//   - is_domestic_only：来源含 cnnvd/cnvd 且整组无任何 CVE 关联时为 true。
//
// 所有 severity / status 取值在入口统一经 domain.NormalizeSeverity /
// domain.NormalizeStatus 归一化（大小写不敏感），避免真实数据里
// "HIGH"、"REJECTED" 之类大写取值被当成未知值。
//
// 输出不与入参共享底层数据：指针字段（CVSS 分数、发布时间、修改时间）
// 均为新分配的副本，调用方后续修改入参不会污染结果。
//
// 空 PrimaryID 的约定：本函数在没有任何可用 ID 候选时返回 PrimaryID == ""。
// 调用方（Task 5 入库层）必须显式跳过 PrimaryID == "" 的记录，
// 计入 sync_runs.failed 并写 last_error，
// 绝不能插入空串——vulnerabilities.primary_id 是 NOT NULL UNIQUE。
//
// 【口径提示（Minor-1）】输出里的 PrimaryID **不是库内规范 ID**。
// 它只是"字段合并阶段挑出的 ID 候选"：候选池同时包含各记录自报的
// primary_id 与源内 ID（source_id），再由 domain.ChoosePrimaryID 按回退链挑选。
// 该口径是 Task 4 已验收的合并契约，本函数不做改动。
//
// 入库层**不得**拿这个字段做身份决策（不用于查重、不用于匹配既有漏洞行、
// 不用于决定写入 vulnerabilities.primary_id 的值）：
// 库内规范 ID 由入库层的 canonicalPrimaryID 单独计算
// （优先记录自报 primary_id；为空时按 ID 家族回落 source_id：
// 全局唯一家族直接回落，源内局部编号加源命名空间）。
//
// 一句话口径：**入库层身份键一律取 `vulnerabilities.primary_id`**，
// 不得从 MergeVulnerability 的输出取身份；
// 后续任务（M2 向量化、M3 导出、检索/去重）同样以 vulnerabilities.primary_id
// 为唯一身份键。
// 两个口径不同是**有意为之**：合并阶段要回答"这些记录在讲哪个漏洞"，
// 入库阶段要回答"这一行在库里叫什么、唯一键是什么"，
// 用前者做后者会把源内局部编号（"12345" 这类跨源会重复的短编号）
// 直接写进全局唯一键，造成跨源误合并（Important-F2）。
// 见 internal/etl/store_internal_test.go 的
// TestMergeVulnerability_PrimaryIDIsNotDBCanonicalID。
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

	// severity：取更严重者——忽略源优先级，只按档位严格程度取最大，
	// 保证不会因为高优先级来源给出较宽松评级而掩盖更严重的评级。
	for _, r := range ordered {
		s := domain.Severity(domain.NormalizeSeverity(string(r.Vulnerability.Severity)))
		if s.Rank() > out.Severity.Rank() {
			out.Severity = s
		}
	}

	// CVSS：分数与向量必须同源（见 pickCVSS）。
	cvssCandidates := orderCVSSCandidates(ordered)
	out.CVSSv3Score, out.CVSSv3Vector = pickCVSS(cvssCandidates,
		func(r domain.SourceRecord) *float64 { return r.Vulnerability.CVSSv3Score },
		func(r domain.SourceRecord) string { return r.Vulnerability.CVSSv3Vector })
	out.CVSSv4Score, out.CVSSv4Vector = pickCVSS(cvssCandidates,
		func(r domain.SourceRecord) *float64 { return r.Vulnerability.CVSSv4Score },
		func(r domain.SourceRecord) string { return r.Vulnerability.CVSSv4Vector })

	// published_at 取最早，modified_at 取最晚（复制指针值，不与入参共享）。
	for _, r := range ordered {
		v := r.Vulnerability
		if v.PublishedAt != nil && (out.PublishedAt == nil || v.PublishedAt.Before(*out.PublishedAt)) {
			t := *v.PublishedAt
			out.PublishedAt = &t
		}
		if v.ModifiedAt != nil && (out.ModifiedAt == nil || v.ModifiedAt.After(*out.ModifiedAt)) {
			t := *v.ModifiedAt
			out.ModifiedAt = &t
		}
	}

	// status：取更终态者（源级与漏洞级两个字段都参与判定）。
	out.Status = mergeStatus(sources)

	// is_domestic_only：国内源且整组无 CVE 关联。
	out.IsDomesticOnly = isDomesticOnly(sources)

	// CWE 与参考链接：并集去重，保持优先级顺序。
	out.CWEIDs = mergeCWEIDs(ordered)
	out.RefURLs = mergeRefURLs(ordered)

	// primary_id：按 C1 回退链在所有候选中挑选（domain 负责大小写归一）。
	out.PrimaryID = domain.ChoosePrimaryID(primaryIDCandidates(ordered))

	return out
}

// MergeAffected 合并受影响产品列表，按
// (source, vendor, ecosystem, product, version_range_raw) 去重，
// 与数据库唯一键 UNIQUE (vulnerability_id, source, vendor, ecosystem, product, version_range_raw) 同口径。
//
// 调用契约：每次调用只处理同一漏洞的受影响产品记录。
// 去重键不含 vulnerability_id（它是隐含的外层上下文），
// 因此跨漏洞传入 existing 与 incoming 会把不同漏洞的记录误判为重复：
// 后者的 CPE 等字段会被前者覆盖而丢失。
// Task 5 的入库层必须按漏洞逐个调用本函数。
//
// version_range_raw 为空时由 domain.EnsureVersionRangeRaw 回填稳定兜底键
// （固定 7 段：version_start|version_end|version_exact|last_affected|
// range_kind|start_exclusive|end_inclusive，7 段全空时为 unspecified），
// 保证输出恒满足 version_range_raw NOT NULL 不变量。
// source / vendor / product 在输出前归一化（去空白、转小写），
// 使内存去重键与数据库中实际落库的值逐字一致。
//
// 重复项保留信息更完整的一条：已有记录的非空字段不被新记录的空值覆盖，
// 新记录可以补齐已有记录缺失的字段。入参切片不会被修改。
func MergeAffected(existing, incoming []domain.AffectedProduct) []domain.AffectedProduct {
	out := make([]domain.AffectedProduct, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))

	appendOne := func(p domain.AffectedProduct) {
		p = domain.EnsureVersionRangeRaw(p)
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
	return domain.DefaultSourcePriority(r.Source)
}

// orderCVSSCandidates 按 CVSS 优先级重排候选：
// 显式 SourcePriority 最高，其次 NVD → cvelistV5 → 其它来源（按默认档位排序）。
func orderCVSSCandidates(ordered []domain.SourceRecord) []domain.SourceRecord {
	out := make([]domain.SourceRecord, len(ordered))
	copy(out, ordered)
	sort.SliceStable(out, func(i, j int) bool {
		return cvssPriority(out[i]) > cvssPriority(out[j])
	})
	return out
}

// cvssPriority 返回记录在 CVSS 选择中的优先级：
// 显式 SourcePriority（>0）最高；否则按来源名默认档位 NVD > cvelistV5 > 其它。
func cvssPriority(r domain.SourceRecord) int {
	if r.SourcePriority > 0 {
		return explicitPriorityBase + r.SourcePriority
	}
	switch strings.ToLower(strings.TrimSpace(r.Source)) {
	case "nvd":
		return cvssTierNVD
	case "cvelistv5":
		return cvssTierCvelistV5
	default:
		return cvssTierOtherBase + domain.DefaultSourcePriority(r.Source)
	}
}

// pickCVSS 从候选记录中挑出 CVSS 分数与向量。
//
// 同源约束：最终输出的 score 与 vector 必须来自同一条来源记录，
// 不允许出现"分数来自 cvelistV5、向量来自 NVD"的混搭。
// 选择顺序：
//  1. 优先选择同时具备 score 与 vector 的记录；
//  2. 没有这样的记录时，选择第一条具备 score 的记录（分数更关键，向量留空）；
//  3. 仍没有分数时，选择第一条具备 vector 的记录。
func pickCVSS(records []domain.SourceRecord,
	score func(domain.SourceRecord) *float64,
	vector func(domain.SourceRecord) string) (*float64, string) {
	// 第一轮：同时具备 score 与 vector。
	for _, r := range records {
		s := score(r)
		v := strings.TrimSpace(vector(r))
		if s != nil && v != "" {
			return cloneFloat(s), v
		}
	}
	// 第二轮：只有 score。
	for _, r := range records {
		if s := score(r); s != nil {
			return cloneFloat(s), strings.TrimSpace(vector(r))
		}
	}
	// 第三轮：只有 vector。
	for _, r := range records {
		if v := strings.TrimSpace(vector(r)); v != "" {
			return nil, v
		}
	}
	return nil, ""
}

// cloneFloat 复制分数指针指向的值，避免输出与入参共享底层数据。
func cloneFloat(v *float64) *float64 {
	if v == nil {
		return nil
	}
	f := *v
	return &f
}

// mergeStatus 取更终态的 status（rejected > withdrawn > active）。
//
// SourceRecord.Status 与 Vulnerability.Status 两个字段都参与判定
// （见 domain.SourceRecord.EffectiveStatus），
// 两者冲突时取终态更强者，避免终态被 active 吞掉。
// 全部记录都未声明或取值非法时按 active 处理。
func mergeStatus(records []domain.SourceRecord) domain.Status {
	best := domain.StatusActive
	bestTerminality := best.Terminality()
	for _, r := range records {
		s := r.EffectiveStatus()
		if s == "" {
			continue
		}
		if s.Terminality() > bestTerminality {
			best = s
			bestTerminality = s.Terminality()
		}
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
// 去重口径与 CWE 一致：大小写不敏感（比较前先 TrimSpace）。
func mergeRefURLs(ordered []domain.SourceRecord) []string {
	var out []string
	seen := make(map[string]bool)
	for _, r := range ordered {
		for _, u := range r.Vulnerability.RefURLs {
			v := strings.TrimSpace(u)
			if v == "" {
				continue
			}
			key := strings.ToLower(v)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, v)
		}
	}
	return out
}

// primaryIDCandidates 汇总 primary_id 候选：每条记录先取归一化 primary_id，再取源内 ID。
//
// 【口径提示（Minor-1）】这里的候选池包含源内 ID（source_id），
// 是 Task 4 已验收的合并契约（merge 阶段用同一份候选回答"这些记录讲的是哪个漏洞"）。
// 该结果**不是库内规范 ID**：入库层的规范 ID 由 canonicalPrimaryID 计算，
// 且按 ID 家族区分回落口径（全局唯一家族直接回落，源内局部编号加源命名空间）。
// 本函数的候选**不得**被直接写入 vulnerabilities.primary_id。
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

// affectedKey 计算受影响产品的去重键，
// 与数据库唯一键 (vulnerability_id, source, vendor, ecosystem, product, version_range_raw)
// 同口径（vulnerability_id 在内存合并阶段是隐含的外层上下文，
// 参见 MergeAffected 的调用契约：每次只处理同一漏洞的记录）。
// 键由 5 段构成，顺序固定、不得省略任何一段：
// source|vendor|ecosystem|product|version_range_raw。
// ecosystem 必须进键（迁移 0005）：OSV 的一条 advisory 可能同时影响多个生态下的
// 同名产品（实测 GHSA-464c-974j-9xm6 同时含 npm 与 PyPI 的 aws-cdk-lib，
// 版本区间还相同），不含 ecosystem 时不同生态的同名产品会被当成同一条。
// 各字段均取归一化后的实际落库值，保证内存判定与数据库判定一致；
// version_range_raw 缺失时回退到 domain.VersionRangeFallbackKey（7 段兜底键），
// 与数据库唯一键列口径一致。
func affectedKey(p domain.AffectedProduct) string {
	rangeKey := strings.TrimSpace(p.VersionRangeRaw)
	if rangeKey == "" {
		rangeKey = domain.VersionRangeFallbackKey(p)
	}
	return strings.Join([]string{
		strings.TrimSpace(p.Source),
		strings.TrimSpace(p.Vendor),
		strings.TrimSpace(p.Ecosystem),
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
	if a.LastAffected == "" {
		a.LastAffected = b.LastAffected
	}
	if a.VersionRangeRaw == "" {
		a.VersionRangeRaw = b.VersionRangeRaw
	}
	return a
}
