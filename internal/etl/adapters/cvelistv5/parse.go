package cvelistv5

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/diting/diting/internal/domain"
)

// cveDocument 是 cvelistV5 CVE 记录（schema 5.x）的顶层结构。
//
// 只声明需要的字段，其余字段忽略。
type cveDocument struct {
	DataType    string      `json:"dataType"`
	DataVersion string      `json:"dataVersion"`
	Metadata    cveMetadata `json:"cveMetadata"`
	Containers  struct {
		CNA cnaContainer      `json:"cna"`
		ADP []json.RawMessage `json:"adp"`
	} `json:"containers"`
}

// cveMetadata 是 cveMetadata 段。
type cveMetadata struct {
	CVEID         string `json:"cveId"`
	State         string `json:"state"`
	DatePublished string `json:"datePublished"`
	DateUpdated   string `json:"dateUpdated"`
	AssignerName  string `json:"assignerShortName"`
}

// cnaContainer 是 CNA 容器；ADP 容器结构相同，复用同一类型。
type cnaContainer struct {
	Title        string         `json:"title"`
	Descriptions []langText     `json:"descriptions"`
	Metrics      []metricEntry  `json:"metrics"`
	ProblemTypes []problemType  `json:"problemTypes"`
	References   []reference    `json:"references"`
	Affected     []affectedItem `json:"affected"`
}

// langText 是带语言标记的文本。
type langText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// metricEntry 是一个评分条目；键名随 CVSS 版本变化（cvssV3_1 / cvssV4_0 …），
// 因此用 map 承载以便按优先级查找。
type metricEntry map[string]json.RawMessage

// problemType 是问题类型段。
type problemType struct {
	Descriptions []problemTypeDesc `json:"descriptions"`
}

// problemTypeDesc 是问题类型描述，cweId 与 description 二选一给出 CWE 编号。
type problemTypeDesc struct {
	Lang        string `json:"lang"`
	CWEID       string `json:"cweId"`
	Description string `json:"description"`
	Type        string `json:"type"`
}

// reference 是参考链接。
type reference struct {
	URL string `json:"url"`
}

// affectedItem 是一个受影响产品条目。
type affectedItem struct {
	Vendor   string        `json:"vendor"`
	Product  string        `json:"product"`
	Versions []versionItem `json:"versions"`
}

// versionItem 是受影响版本条目。
type versionItem struct {
	Version         string `json:"version"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	Status          string `json:"status"`
	VersionType     string `json:"versionType"`
}

// cvssMetric 是 CVSS 评分对象。
type cvssMetric struct {
	Version      string   `json:"version"`
	VectorString string   `json:"vectorString"`
	BaseScore    *float64 `json:"baseScore"`
	BaseSeverity string   `json:"baseSeverity"`
}

// cwePattern 匹配 CWE 编号（如 "CWE-79"），用于从杂乱的描述文本里抽取编号。
var cwePattern = regexp.MustCompile(`(?i)CWE-\d+`)

// CVSS 指标键的查找优先级：3.1 优先于 3.0，再兼容旧写法 cvssV3。
var (
	cvssV3Keys = []string{"cvssV3_1", "cvssV3_0", "cvssV3"}
	cvssV4Keys = []string{"cvssV4_1", "cvssV4_0"}
)

// parseCVEDocument 把一条 CVE JSON 解析为 domain.SourceRecord。
//
// fallbackID 是请求该记录时使用的 CVE ID：当正文里缺少 cveMetadata.cveId 时
// 用它兜底，避免整条记录丢失。
func parseCVEDocument(raw []byte, fallbackID string) (domain.SourceRecord, error) {
	var doc cveDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return domain.SourceRecord{}, fmt.Errorf("CVE JSON 解析失败：%w", err)
	}

	cveID := normalizeCVEID(doc.Metadata.CVEID)
	if cveID == "" {
		cveID = normalizeCVEID(fallbackID)
	}
	if cveID == "" {
		return domain.SourceRecord{}, errors.New("CVE JSON 缺少 cveMetadata.cveId")
	}

	// state 取值 PUBLISHED / REJECTED，统一交给领域层归一（PUBLISHED→active，REJECTED→rejected）。
	status := domain.Status(domain.NormalizeStatus(doc.Metadata.State))

	vuln := domain.Vulnerability{
		PrimaryID:   domain.ChoosePrimaryID([]string{cveID}),
		Title:       strings.TrimSpace(doc.Containers.CNA.Title),
		Description: pickDescription(doc.Containers.CNA.Descriptions),
		Status:      status,
		RefURLs:     pickReferences(doc.Containers.CNA.References),
		CWEIDs:      pickCWEIDs(doc.Containers.CNA.ProblemTypes),
	}
	if t, ok := parseTime(doc.Metadata.DatePublished); ok {
		vuln.PublishedAt = &t
	}
	if t, ok := parseTime(doc.Metadata.DateUpdated); ok {
		vuln.ModifiedAt = &t
	}

	// CVSS：CNA 容器是权威来源，缺失时才回退到 ADP 容器。
	applyCVSS(&vuln, doc.Containers.CNA.Metrics)
	if vuln.CVSSv3Score == nil || vuln.CVSSv4Score == nil {
		for _, rawADP := range doc.Containers.ADP {
			var adp cnaContainer
			if err := json.Unmarshal(rawADP, &adp); err != nil {
				// ADP 容器尽力而为：解析不了就跳过，不影响主流程。
				continue
			}
			applyCVSS(&vuln, adp.Metrics)
			if vuln.CVSSv3Score != nil && vuln.CVSSv4Score != nil {
				break
			}
		}
	}
	if vuln.Severity == "" {
		// 没有任何来源给出评级时归一为 unknown，满足数据库 CHECK 约束。
		vuln.Severity = domain.Severity(domain.NormalizeSeverity(""))
	}
	if len(vuln.CWEIDs) > 0 {
		// 归一化类型优先由 CWE 派生（spec §6.2）。
		vuln.VulnType = vuln.CWEIDs[0]
	}

	rec := domain.SourceRecord{
		Source:        SourceName,
		SourceID:      cveID,
		Raw:           append(json.RawMessage(nil), raw...),
		Vulnerability: vuln,
		Affected:      parseAffected(doc),
		Status:        status,
	}
	return rec, nil
}

// pickDescription 选取描述正文：优先 lang=="en"，没有英文时取第一条非空描述。
func pickDescription(descs []langText) string {
	for _, d := range descs {
		if strings.EqualFold(strings.TrimSpace(d.Lang), "en") {
			if v := strings.TrimSpace(d.Value); v != "" {
				return v
			}
		}
	}
	for _, d := range descs {
		if v := strings.TrimSpace(d.Value); v != "" {
			return v
		}
	}
	return ""
}

// pickReferences 提取参考链接，去重并保留原始顺序。
func pickReferences(refs []reference) []string {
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
func pickCWEIDs(types []problemType) []string {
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

// applyCVSS 把评分条目写入漏洞字段；已写入的值不会被后来的条目覆盖
// （CNA 先于 ADP，权威性更高）。
func applyCVSS(vuln *domain.Vulnerability, metrics []metricEntry) {
	for _, m := range metrics {
		for _, key := range cvssV3Keys {
			if raw, ok := m[key]; ok {
				applyV3(vuln, raw)
				break
			}
		}
		for _, key := range cvssV4Keys {
			if raw, ok := m[key]; ok {
				applyV4(vuln, raw)
				break
			}
		}
	}
}

// applyV3 写入 CVSS v3 字段。
func applyV3(vuln *domain.Vulnerability, raw json.RawMessage) {
	var m cvssMetric
	if err := json.Unmarshal(raw, &m); err != nil {
		// 尽力而为：单个评分条目解析不了不影响整条记录。
		return
	}
	if vuln.CVSSv3Score == nil && m.BaseScore != nil {
		score := *m.BaseScore
		vuln.CVSSv3Score = &score
	}
	if vuln.CVSSv3Vector == "" {
		vuln.CVSSv3Vector = strings.TrimSpace(m.VectorString)
	}
	if m.BaseSeverity != "" && (vuln.Severity == "" || vuln.Severity == domain.SeverityUnknown) {
		// 上游 baseSeverity 是大写（CRITICAL/HIGH/…），必须归一化成小写。
		vuln.Severity = domain.Severity(domain.NormalizeSeverity(m.BaseSeverity))
	}
}

// applyV4 写入 CVSS v4 字段。
func applyV4(vuln *domain.Vulnerability, raw json.RawMessage) {
	var m cvssMetric
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	if vuln.CVSSv4Score == nil && m.BaseScore != nil {
		score := *m.BaseScore
		vuln.CVSSv4Score = &score
	}
	if vuln.CVSSv4Vector == "" {
		vuln.CVSSv4Vector = strings.TrimSpace(m.VectorString)
	}
}

// normalizeRangeKind 把版本区间类型收口到合法取值域：只有小写 "semver" 与 "cpe" 被承认，
// 其余（含空串、大小写变体）一律归一为 "unknown"，与库内既有口径（etl/store.go）一致。
//
// 说明：基线分支的 internal/domain 尚未提供 NormalizeRangeKind（该函数在别的并行分支上），
// 而本任务不允许改动 internal/domain/**，因此在适配器内实现等价逻辑，
// 保证落库的 range_kind 不会因为上游写法差异而越界。
func normalizeRangeKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "semver":
		return "semver"
	case "cpe":
		return "cpe"
	default:
		return "unknown"
	}
}

// parseAffected 解析受影响产品（CNA 容器 + ADP 容器，尽力而为）。
func parseAffected(doc cveDocument) []domain.AffectedProduct {
	out := make([]domain.AffectedProduct, 0)
	seen := make(map[string]bool)

	appendItem := func(item affectedItem) {
		vendor := domain.NormalizeVendor(item.Vendor)
		product := domain.NormalizeProduct(item.Product)
		display := strings.TrimSpace(item.Product)
		if len(item.Versions) == 0 {
			// 只知道产品受影响、版本未知：保留一条版本区间为空的记录，
			// 由 EnsureVersionRangeRaw 回填 "unspecified" 兜底键。
			p := domain.AffectedProduct{
				Source:         SourceName,
				Vendor:         vendor,
				Product:        product,
				ProductDisplay: display,
				RangeKind:      normalizeRangeKind("unknown"),
			}
			p = domain.EnsureVersionRangeRaw(p)
			key := p.Vendor + "|" + p.Product + "|" + p.VersionRangeRaw
			if !seen[key] {
				seen[key] = true
				out = append(out, p)
			}
			return
		}
		for _, v := range item.Versions {
			p, ok := buildAffected(vendor, product, display, v)
			if !ok {
				continue
			}
			p = domain.EnsureVersionRangeRaw(p)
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
	for _, rawADP := range doc.Containers.ADP {
		var adp cnaContainer
		if err := json.Unmarshal(rawADP, &adp); err != nil {
			// ADP 容器尽力而为：解析不了不影响主流程。
			continue
		}
		for _, item := range adp.Affected {
			appendItem(item)
		}
	}
	return out
}

// buildAffected 把一个版本条目映射为受影响产品。
//
// 映射规则：
//   - status 为 affected（或缺省）且只有 version → 精确版本；
//   - 有 lessThan → semver 区间 [version, lessThan)，上界不含；
//   - 有 lessThanOrEqual → semver 区间 [version, lessThanOrEqual]，上界含。
//
// version_range_raw 使用源原文风格（"=1.2.3" / ">=1.0.0 <2.0.0" / ">=1.0.0 <=2.0.0"），
// 便于展示与回溯。
func buildAffected(vendor, product, display string, v versionItem) (domain.AffectedProduct, bool) {
	status := strings.ToLower(strings.TrimSpace(v.Status))
	if status != "" && status != "affected" {
		// 非受影响版本（unaffected / unknown）不落库。
		return domain.AffectedProduct{}, false
	}
	version := strings.TrimSpace(v.Version)
	lessThan := strings.TrimSpace(v.LessThan)
	lessThanOrEqual := strings.TrimSpace(v.LessThanOrEqual)

	p := domain.AffectedProduct{
		Source:         SourceName,
		Vendor:         vendor,
		Product:        product,
		ProductDisplay: display,
	}
	switch {
	case lessThan != "":
		p.RangeKind = normalizeRangeKind("semver")
		p.VersionStart = version
		p.VersionEnd = lessThan
		p.VersionEndInclusive = false
		p.VersionRangeRaw = ">=" + version + " <" + lessThan
	case lessThanOrEqual != "":
		p.RangeKind = normalizeRangeKind("semver")
		p.VersionStart = version
		p.VersionEnd = lessThanOrEqual
		p.VersionEndInclusive = true
		p.VersionRangeRaw = ">=" + version + " <=" + lessThanOrEqual
	case version != "":
		// 精确版本：没有区间语义，range_kind 归一为 unknown。
		p.RangeKind = normalizeRangeKind("unknown")
		p.VersionExact = version
		p.VersionRangeRaw = "=" + version
	default:
		p.RangeKind = normalizeRangeKind("unknown")
	}
	return p, true
}
