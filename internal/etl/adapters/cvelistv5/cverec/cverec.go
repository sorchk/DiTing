// Package cverec 解析 cvelistV5 的 CVE 记录（schema 5.x）并归一化为领域模型。
//
// 为什么单独成包：全量归档导入通道（internal/etl.ImportCVEArchive）需要同一套
// 记录解析逻辑。若把解析留在 internal/etl/adapters/cvelistv5 主包里，
// internal/etl 导入它就会与适配器对 internal/etl（Cursor/Batch）的依赖形成循环。
// 本包只依赖 internal/domain 与标准库，不反向依赖任何上层包。
//
// 解析口径对应计划 Task 7 的强制约束 8~13：
//   - CVSS 取值优先级 cvssV3_1 > cvssV3_0 > cvssV4_0，且 v4 也必须写 severity；
//   - affected[].defaultStatus 语义（affected / unaffected / 缺失）；
//   - versions[].version 内的比较前缀必须解析，lessThan="*" 表示无上界；
//   - vendor 统一走 domain.NormalizeVendor；
//   - 标题缺失时回退 ADP 容器；
//   - descriptions[] 取 lang=="en" 的纯文本，HTML 在 supportingMedia[] 不取。
package cverec

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
)

// Source 是来源标识，同时是 sync_state / sync_runs 的分区键。
const Source = "cvelistv5"

// Document 是 CVE 记录的顶层结构（只声明需要的字段，其余忽略）。
type Document struct {
	DataType    string     `json:"dataType"`
	DataVersion string     `json:"dataVersion"`
	Metadata    Metadata   `json:"cveMetadata"`
	Containers  Containers `json:"containers"`
}

// Metadata 是 cveMetadata 段。
type Metadata struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	DatePublished string `json:"datePublished"`
	DateUpdated   string `json:"dateUpdated"`
	AssignerName  string `json:"assignerShortName"`
}

// Containers 是 containers 段：cna 容器与若干 adp 容器。
type Containers struct {
	CNA Container   `json:"cna"`
	ADP []Container `json:"adp"`
}

// Container 是 CNA / ADP 容器的公共结构（ADP 是 CNA 的子集）。
type Container struct {
	Title           string            `json:"title"`
	Descriptions    []LangText        `json:"descriptions"`
	SupportingMedia []SupportingMedia `json:"supportingMedia"`
	Metrics         []Metric          `json:"metrics"`
	ProblemTypes    []ProblemType     `json:"problemTypes"`
	References      []Reference       `json:"references"`
	Affected        []Affected        `json:"affected"`
}

// LangText 是带语言标记的文本。
type LangText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// SupportingMedia 是附件/媒体（HTML 正文在这里，不在 descriptions 里）。
type SupportingMedia struct {
	Type   string `json:"type"`
	Base64 bool   `json:"base64"`
	Value  string `json:"value"`
}

// Metric 是一个评分条目；键名随 CVSS 版本变化（cvssV3_1 / cvssV3_0 / cvssV4_0），
// 因此用 map 承载，以便按优先级查找。
type Metric map[string]json.RawMessage

// ProblemType 是问题类型段。
type ProblemType struct {
	Descriptions []ProblemTypeDesc `json:"descriptions"`
}

// ProblemTypeDesc 是问题类型描述，cweId 与 description 二选一给出 CWE 编号。
type ProblemTypeDesc struct {
	Lang        string `json:"lang"`
	CWEID       string `json:"cweId"`
	Description string `json:"description"`
	Type        string `json:"type"`
}

// Reference 是参考链接。
type Reference struct {
	URL string `json:"url"`
}

// Affected 是一个受影响产品条目。
type Affected struct {
	Vendor    string   `json:"vendor"`
	Product   string   `json:"product"`
	Platforms []string `json:"platforms"`
	// PackageName 是受影响包名（Red Hat 等 CNA 的写法）。
	//
	// CVE 5.0 里 product 与 packageName 都可选，实测大量记录只给 packageName
	// （例如 CVE-2026-89059 的 RESTEasy 条目），product 缺失。
	// 产品名是检索入口，product 为空时用 packageName 兜底。
	PackageName string `json:"packageName"`
	// CollectionURL 是包集合地址（packageName 所属的仓库/发布页）。
	CollectionURL string    `json:"collectionURL"`
	DefaultStatus string    `json:"defaultStatus"`
	Versions      []Version `json:"versions"`
}

// Version 是受影响版本条目。
type Version struct {
	Version         string `json:"version"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	Status          string `json:"status"`
	VersionType     string `json:"versionType"`
}

// CVSSMetric 是 CVSS 评分对象。
type CVSSMetric struct {
	Version      string   `json:"version"`
	VectorString string   `json:"vectorString"`
	BaseScore    *float64 `json:"baseScore"`
	BaseSeverity string   `json:"baseSeverity"`
}

// CVSS 指标键的查找优先级（计划 Task 7 约束 8）：
// cvssV3_1 > cvssV3_0 > cvssV4_0。v4 也必须写 severity。
var (
	cvssKeyOrder = []string{"cvssV3_1", "cvssV3_0", "cvssV4_0"}
)

// cwePattern 匹配 CWE 编号（如 "CWE-79"），用于从杂乱的描述文本里抽取编号。
var cwePattern = regexp.MustCompile(`(?i)CWE-\d+`)

// Parse 把一条 CVE JSON 解析为 domain.SourceRecord。
//
// fallbackID 是请求该记录时使用的 CVE ID：当正文里缺少 cveMetadata.cveId 时
// 用它兜底，避免整条记录丢失。
func Parse(raw []byte, fallbackID string) (domain.SourceRecord, error) {
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return domain.SourceRecord{}, fmt.Errorf("CVE JSON 解析失败：%w", err)
	}

	cveID := NormalizeCVEID(doc.Metadata.CVEID)
	if cveID == "" {
		cveID = NormalizeCVEID(fallbackID)
	}
	if cveID == "" {
		return domain.SourceRecord{}, errors.New("CVE JSON 缺少 cveMetadata.cveId")
	}

	// state 取值 PUBLISHED / REJECTED / WITHDRAWN，统一交给领域层归一。
	status := domain.Status(domain.NormalizeStatus(doc.Metadata.State))

	vuln := domain.Vulnerability{
		PrimaryID:   domain.ChoosePrimaryID([]string{cveID}),
		Title:       pickTitle(doc.Containers),
		Description: pickDescription(doc.Containers),
		Status:      status,
		RefURLs:     pickReferences(doc.Containers.CNA.References),
		CWEIDs:      pickCWEIDs(doc.Containers.CNA.ProblemTypes),
	}
	if t, ok := ParseTime(doc.Metadata.DatePublished); ok {
		vuln.PublishedAt = &t
	}
	if t, ok := ParseTime(doc.Metadata.DateUpdated); ok {
		vuln.ModifiedAt = &t
	}

	applyCVSS(&vuln, doc.Containers)
	if vuln.Severity == "" {
		// 任何来源都没给出评级时归一为 unknown，满足数据库 CHECK 约束。
		vuln.Severity = domain.Severity(domain.NormalizeSeverity(""))
	}
	if len(vuln.CWEIDs) > 0 {
		// 归一化类型优先由 CWE 派生（spec §6.2）。
		vuln.VulnType = vuln.CWEIDs[0]
	}

	return domain.SourceRecord{
		Source:        Source,
		SourceID:      cveID,
		Raw:           append(json.RawMessage(nil), raw...),
		Vulnerability: vuln,
		Affected:      ParseAffected(doc),
		Status:        status,
	}, nil
}

// pickTitle 取标题：优先 CNA 容器的 title，缺失时回退 ADP 容器的 title
// （实测约 15% 的 CNA 容器没有 title）。
func pickTitle(c Containers) string {
	if t := strings.TrimSpace(c.CNA.Title); t != "" {
		return t
	}
	for _, adp := range c.ADP {
		if t := strings.TrimSpace(adp.Title); t != "" {
			return t
		}
	}
	return ""
}

// pickDescription 选取描述正文：优先 lang=="en"，没有英文时取第一条非空描述。
//
// 先看 CNA 容器，CNA 没有可用描述时再看 ADP 容器。
//
// descriptions[] 的 value 是纯文本；HTML 正文在 supportingMedia[] 里，
// 不作为描述正文（计划 Task 7 约束 13）。
func pickDescription(c Containers) string {
	groups := make([][]LangText, 0, 1+len(c.ADP))
	groups = append(groups, c.CNA.Descriptions)
	for _, adp := range c.ADP {
		groups = append(groups, adp.Descriptions)
	}
	for _, descs := range groups {
		for _, d := range descs {
			if strings.EqualFold(strings.TrimSpace(d.Lang), "en") {
				if v := strings.TrimSpace(d.Value); v != "" {
					return v
				}
			}
		}
	}
	for _, descs := range groups {
		for _, d := range descs {
			if v := strings.TrimSpace(d.Value); v != "" {
				return v
			}
		}
	}
	return ""
}

// pickReferences 提取参考链接，去重并保留原始顺序。
func pickReferences(refs []Reference) []string {
	out := make([]string, 0, len(refs))
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// pickCWEIDs 提取 CWE 编号集合。
//
// cweId 形如 "CWE-79"；缺失时回退 description（形如 "CWE-79 Improper Neutralization…"），
// 从文本里正则抽取编号，统一大写后去重。
func pickCWEIDs(types []ProblemType) []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, t := range types {
		for _, d := range t.Descriptions {
			id := extractCWE(d.CWEID)
			if id == "" {
				id = extractCWE(d.Description)
			}
			if id == "" {
				id = extractCWE(d.Type)
			}
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// extractCWE 从任意文本里抽取 CWE 编号（统一大写），没有则返回空串。
func extractCWE(s string) string {
	m := cwePattern.FindString(s)
	if m == "" {
		return ""
	}
	return strings.ToUpper(m)
}

// applyCVSS 按优先级写入 CVSS 字段与 severity。
//
// 优先级（计划 Task 7 约束 8）：cvssV3_1 > cvssV3_0 > cvssV4_0。
// severity 取 baseSeverity 并交领域层归一；只有 cvssV4_0 的记录也必须写 severity
// （否则整批 severity 会是 unknown）。
func applyCVSS(vuln *domain.Vulnerability, c Containers) {
	metricSets := make([][]Metric, 0, 1+len(c.ADP))
	metricSets = append(metricSets, c.CNA.Metrics)
	for _, adp := range c.ADP {
		metricSets = append(metricSets, adp.Metrics)
	}

	for _, key := range cvssKeyOrder {
		raw, ok := firstMetric(metricSets, key)
		if !ok {
			continue
		}
		var m CVSSMetric
		if err := json.Unmarshal(raw, &m); err != nil {
			// 单个评分条目解析不了不影响整条记录。
			continue
		}
		switch key {
		case "cvssV3_1", "cvssV3_0":
			if vuln.CVSSv3Score == nil && m.BaseScore != nil {
				score := *m.BaseScore
				vuln.CVSSv3Score = &score
			}
			if vuln.CVSSv3Vector == "" {
				vuln.CVSSv3Vector = strings.TrimSpace(m.VectorString)
			}
		case "cvssV4_0":
			if vuln.CVSSv4Score == nil && m.BaseScore != nil {
				score := *m.BaseScore
				vuln.CVSSv4Score = &score
			}
			if vuln.CVSSv4Vector == "" {
				vuln.CVSSv4Vector = strings.TrimSpace(m.VectorString)
			}
		}
		if m.BaseSeverity != "" && vuln.Severity == "" {
			// 上游 baseSeverity 是大写（CRITICAL/HIGH/…），必须归一化成小写。
			vuln.Severity = domain.Severity(domain.NormalizeSeverity(m.BaseSeverity))
		}
	}
}

// firstMetric 在各容器的 metrics 里按容器顺序查找第一个含指定键的评分条目。
func firstMetric(sets [][]Metric, key string) (json.RawMessage, bool) {
	for _, set := range sets {
		for _, m := range set {
			if raw, ok := m[key]; ok {
				return raw, true
			}
		}
	}
	return nil, false
}

// ParseAffected 解析受影响产品（CNA 容器 + ADP 容器，尽力而为）。
//
// 去重口径与数据库唯一键
// UNIQUE (vulnerability_id, source, vendor, product, version_range_raw) 一致。
func ParseAffected(doc Document) []domain.AffectedProduct {
	out := make([]domain.AffectedProduct, 0)
	seen := make(map[string]bool)

	appendItem := func(item Affected) {
		for _, p := range affectedRows(item) {
			key := p.Vendor + "|" + p.Product + "|" + p.VersionRangeRaw
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, p)
		}
	}

	for _, item := range doc.Containers.CNA.Affected {
		appendItem(item)
	}
	for _, adp := range doc.Containers.ADP {
		for _, item := range adp.Affected {
			appendItem(item)
		}
	}
	return out
}

// affectedRows 把一个 affected[] 条目展开成受影响产品行。
//
// defaultStatus 语义（计划 Task 7 约束 9）：
//   - default=affected：versions[] 里 status=affected（或缺省 status）的条目各出一行；
//     若一条都没出（versions[] 为空或没有可用的受影响条目），
//     仍产出一条"版本未知"的受影响行（range_kind=unknown、version_exact 留空）；
//   - default=unaffected：只有 versions[] 里显式 status=affected 的条目才出行；
//   - defaultStatus 缺失：保守按 unaffected 处理。
func affectedRows(item Affected) []domain.AffectedProduct {
	vendor := domain.NormalizeVendor(item.Vendor)
	product := domain.NormalizeProduct(item.Product)
	display := strings.TrimSpace(item.Product)
	if product == "" {
		// product 缺失时用 packageName 兜底（Red Hat 等 CNA 的常见写法）。
		product = domain.NormalizeProduct(item.PackageName)
		display = strings.TrimSpace(item.PackageName)
	}
	if product == "" {
		// 产品名是检索入口：product 与 packageName 都缺失的行没有任何检索价值，
		// 只会在 affected_products 里留下空产品的行，直接不产出。
		return nil
	}

	defaultAffected := strings.EqualFold(strings.TrimSpace(item.DefaultStatus), "affected")

	out := make([]domain.AffectedProduct, 0, len(item.Versions)+1)
	for _, v := range item.Versions {
		switch strings.ToLower(strings.TrimSpace(v.Status)) {
		case "affected":
			out = append(out, buildAffected(vendor, product, display, v))
		case "unaffected", "unknown":
			// 明确不受影响 / 状态未知：不落库。
			continue
		default:
			// status 缺省：随 defaultStatus 走。
			if defaultAffected {
				out = append(out, buildAffected(vendor, product, display, v))
			}
		}
	}

	if len(out) == 0 && defaultAffected {
		// default=affected 却没有任何可用的版本条目 → 仍产出一条版本未知的受影响行。
		p := domain.AffectedProduct{
			Source:         Source,
			Vendor:         vendor,
			Product:        product,
			ProductDisplay: display,
			RangeKind:      domain.NormalizeRangeKind(string(domain.RangeKindUnknown)),
		}
		out = append(out, domain.EnsureVersionRangeRaw(p))
	}
	return out
}

// buildAffected 把一个版本条目映射为受影响产品。
//
// 规则：
//   - version 里可能带比较前缀（实测 ">= 8.0.0, < 8.10.2"）→ 拆成 start/end 与 inclusive 标志；
//   - lessThan 是具体版本 → 上界不含；lessThanOrEqual 是具体版本 → 上界含；
//   - lessThan="*" → 无上界（不写 end）；
//   - 只有精确版本 → version_exact，range_kind 归一为 unknown；
//   - 整串比较表达式不得写进 version_exact / version_range_raw
//     （会污染 affected_products 唯一键）。
func buildAffected(vendor, product, display string, v Version) domain.AffectedProduct {
	p := domain.AffectedProduct{
		Source:         Source,
		Vendor:         vendor,
		Product:        product,
		ProductDisplay: display,
	}

	version := strings.TrimSpace(v.Version)
	lessThan := strings.TrimSpace(v.LessThan)
	lessThanOrEqual := strings.TrimSpace(v.LessThanOrEqual)

	for _, c := range ParseComparisons(version) {
		switch c.Op {
		case ">=":
			p.VersionStart = c.Version
			p.VersionStartExclusive = false
		case ">":
			p.VersionStart = c.Version
			p.VersionStartExclusive = true
		case "<=":
			p.VersionEnd = c.Version
			p.VersionEndInclusive = true
		case "<":
			p.VersionEnd = c.Version
			p.VersionEndInclusive = false
		case "=":
			p.VersionExact = c.Version
		}
	}

	// 结构化字段优先于 version 里内嵌的比较表达式；
	// "*" 表示无上界（不覆盖已有上界，也不写 end）。
	switch {
	case lessThan != "" && lessThan != "*":
		p.VersionEnd = lessThan
		p.VersionEndInclusive = false
	case lessThanOrEqual != "" && lessThanOrEqual != "*":
		p.VersionEnd = lessThanOrEqual
		p.VersionEndInclusive = true
	}

	switch {
	case p.VersionStart != "" || p.VersionEnd != "":
		p.RangeKind = domain.NormalizeRangeKind(string(domain.RangeKindSemver))
		p.VersionRangeRaw = rangeRaw(p)
	case p.VersionExact != "":
		// 精确版本没有区间语义，range_kind 归一为 unknown。
		p.RangeKind = domain.NormalizeRangeKind(string(domain.RangeKindUnknown))
		p.VersionRangeRaw = "=" + p.VersionExact
	default:
		p.RangeKind = domain.NormalizeRangeKind(string(domain.RangeKindUnknown))
	}
	return domain.EnsureVersionRangeRaw(p)
}

// rangeRaw 依据 start/end 与端点标志拼出稳定的版本区间键。
//
// 形如 ">=8.0.0 <8.10.2" / ">8.0.0 <=8.10.2"。
func rangeRaw(p domain.AffectedProduct) string {
	var b strings.Builder
	if p.VersionStart != "" {
		if p.VersionStartExclusive {
			b.WriteString(">")
		} else {
			b.WriteString(">=")
		}
		b.WriteString(p.VersionStart)
	}
	if p.VersionEnd != "" {
		if b.Len() > 0 {
			b.WriteString(" ")
		}
		if p.VersionEndInclusive {
			b.WriteString("<=")
		} else {
			b.WriteString("<")
		}
		b.WriteString(p.VersionEnd)
	}
	return b.String()
}

// Comparison 是版本比较表达式里的一段。
type Comparison struct {
	// Op 是比较符：">=" / ">" / "<=" / "<" / "="。
	Op string
	// Version 是比较符右侧的版本串。
	Version string
}

// ParseComparisons 解析版本串里的比较表达式：
//
//	">= 8.0.0, < 8.10.2" → [{">=", "8.0.0"}, {"<", "8.10.2"}]
//	"1.2.3"                → [{"=", "1.2.3"}]
//	"*"                    → []（通配：所有版本）
//
// 整串比较表达式不落进 version_exact / version_range_raw，
// 必须拆成 start/end 与 inclusive 标志（计划 Task 7 约束 10）。
func ParseComparisons(s string) []Comparison {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]Comparison, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || part == "*" {
			continue
		}
		op, ver := splitComparison(part)
		if ver == "" {
			continue
		}
		out = append(out, Comparison{Op: op, Version: ver})
	}
	return out
}

// splitComparison 拆出一段比较表达式的比较符与版本。
func splitComparison(part string) (op, ver string) {
	for _, prefix := range []string{">=", "<=", "==", ">", "<", "="} {
		if strings.HasPrefix(part, prefix) {
			op = prefix
			if op == "==" {
				// "==" 与 "=" 同义，统一成 "="。
				op = "="
			}
			return op, strings.TrimSpace(strings.TrimPrefix(part, prefix))
		}
	}
	return "=", part
}

// NormalizeCVEID 归一化 CVE ID：去空白并转大写。
func NormalizeCVEID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

// ParseTime 解析上游时间戳（RFC3339，允许带毫秒）。
func ParseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
