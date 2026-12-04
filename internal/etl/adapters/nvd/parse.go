package nvd

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
)

// cwePattern 只接受 "CWE-" + 数字形式的编号。
//
// NVD 的 weaknesses[].description[].value 实测既可能是 "CWE-1188"，
// 也可能是 "NVD-CWE-Other" / "NVD-CWE-noinfo" 这类占位值；
// 后者不是 CWE 编号，必须排除，否则会污染漏洞类型与 CWE 列表。
var cwePattern = regexp.MustCompile(`^CWE-\d+$`)

// idPattern 是提取 CVE ID 的兜底正则（仅在结构化解析失败时使用）。
var idPattern = regexp.MustCompile(`"id"\s*:\s*"([^"]+)"`)

// placeholderValues 是上游"无意义占位值"集合（大小写不敏感）。
//
// NVD 的 affected[] 实测存在 vendor/product/version 全部为 "n/a" 的记录，
// configurations[] 里也存在 "none" 之类的占位；
// 这些值不是真实的产品/版本，入库会污染唯一键，必须跳过。
var placeholderValues = map[string]bool{
	"":               true,
	"n/a":            true,
	"na":             true,
	"n.a":            true,
	"n.a.":           true,
	"none":           true,
	"null":           true,
	"nil":            true,
	"unknown":        true,
	"undefined":      true,
	"-":              true,
	"--":             true,
	"*":              true,
	"tbd":            true,
	"not applicable": true,
	"notapplicable":  true,
}

// isPlaceholder 判断一个上游取值是否只是占位。
func isPlaceholder(s string) bool {
	return placeholderValues[strings.ToLower(strings.TrimSpace(s))]
}

// nvdResponse 是 NVD API 2.0 的顶层响应。
//
// vulnerabilities 逐条以 json.RawMessage 承载：单条记录结构异常时
// 只跳过该条并计入 failed_ids / skipped_count，不中断整页。
type nvdResponse struct {
	ResultsPerPage  int               `json:"resultsPerPage"`
	StartIndex      int               `json:"startIndex"`
	TotalResults    int               `json:"totalResults"`
	Format          string            `json:"format"`
	Version         string            `json:"version"`
	Timestamp       string            `json:"timestamp"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

// nvdCVE 是 vulnerabilities[].cve 的结构。
type nvdCVE struct {
	ID               string         `json:"id"`
	SourceIdentifier string         `json:"sourceIdentifier"`
	Published        string         `json:"published"`
	LastModified     string         `json:"lastModified"`
	VulnStatus       string         `json:"vulnStatus"`
	Descriptions     []nvdLangText  `json:"descriptions"`
	Metrics          nvdMetrics     `json:"metrics"`
	Weaknesses       []nvdWeakness  `json:"weaknesses"`
	Configurations   []nvdConfig    `json:"configurations"`
	Affected         []nvdAffected  `json:"affected"`
	References       []nvdReference `json:"references"`
}

// nvdLangText 是 description 之类"语言 + 文本"的通用结构。
type nvdLangText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// nvdMetrics 承载四代 CVSS 指标。
//
// 注意：cvssMetricV2 的 baseSeverity 在 metric 层（cvssData 内没有该字段），
// 而 V3.0/V3.1/V4.0 的 baseSeverity 在 cvssData 内（大写），
// 两种位置都要读，见 severityOf。
type nvdMetrics struct {
	V31 []nvdCVSSMetric `json:"cvssMetricV31"`
	V30 []nvdCVSSMetric `json:"cvssMetricV30"`
	V40 []nvdCVSSMetric `json:"cvssMetricV40"`
	V2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

// nvdCVSSMetric 是单条 CVSS 指标。
type nvdCVSSMetric struct {
	Source string `json:"source"`
	Type   string `json:"type"`
	// BaseSeverity 是 V2 指标的等级字段（位于 metric 层）。
	BaseSeverity string      `json:"baseSeverity"`
	CvssData     nvdCVSSData `json:"cvssData"`
}

// nvdCVSSData 是 CVSS 基础数据。
type nvdCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	// BaseSeverity 是 V3.x / V4.0 的等级字段（位于 cvssData 层）。
	BaseSeverity string `json:"baseSeverity"`
}

// nvdWeakness 是 weaknesses[] 元素。
type nvdWeakness struct {
	Source      string        `json:"source"`
	Type        string        `json:"type"`
	Description []nvdLangText `json:"description"`
}

// nvdConfig 是 configurations[] 元素。
type nvdConfig struct {
	Nodes []nvdNode `json:"nodes"`
}

// nvdNode 是 configurations[].nodes[] 元素。
type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

// nvdCPEMatch 是 cpeMatch[] 元素。
type nvdCPEMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
	// MatchCriteriaID 是上游给出的匹配规则 ID。
	MatchCriteriaID string `json:"matchCriteriaId"`
	// Version 及其区间字段：与 criteria 第 5 段并存时以这些字段为准。
	Version               string `json:"version"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// nvdAffected 是 affected[] 元素（NVD 2.0 的新字段）。
type nvdAffected struct {
	Source       string            `json:"source"`
	AffectedData []nvdAffectedData `json:"affectedData"`
}

// nvdAffectedData 是 affected[].affectedData[] 元素。
type nvdAffectedData struct {
	Vendor    string               `json:"vendor"`
	Product   string               `json:"product"`
	Platforms []string             `json:"platforms"`
	Versions  []nvdAffectedVersion `json:"versions"`
}

// nvdAffectedVersion 是 affectedData[].versions[] 元素。
type nvdAffectedVersion struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	VersionType     string `json:"versionType"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
}

// nvdReference 是 references[] 元素。
type nvdReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

// bestEffortID 在结构化解析失败时尽力取出 CVE ID（用于 failed_ids）。
func bestEffortID(raw json.RawMessage) string {
	var wrapper struct {
		CVE struct {
			ID string `json:"id"`
		} `json:"cve"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil {
		if id := strings.TrimSpace(wrapper.CVE.ID); id != "" {
			return id
		}
	}
	if m := idPattern.FindStringSubmatch(string(raw)); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// parseCVERecord 把一条 vulnerabilities[] 元素解析为 domain.SourceRecord。
func parseCVERecord(raw json.RawMessage) (domain.SourceRecord, error) {
	var wrapper struct {
		CVE json.RawMessage `json:"cve"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return domain.SourceRecord{}, fmt.Errorf("解析 vulnerabilities 元素失败：%w", err)
	}
	if len(wrapper.CVE) == 0 {
		return domain.SourceRecord{}, fmt.Errorf("vulnerabilities 元素缺少 cve 字段")
	}

	var c nvdCVE
	if err := json.Unmarshal(wrapper.CVE, &c); err != nil {
		return domain.SourceRecord{}, fmt.Errorf("解析 cve 对象失败：%w", err)
	}
	id := strings.TrimSpace(c.ID)
	if id == "" {
		return domain.SourceRecord{}, fmt.Errorf("cve 对象缺少 id 字段")
	}

	desc := pickDescription(c.Descriptions)
	status := statusFromVulnStatus(c.VulnStatus)
	cwes := collectCWEIDs(c.Weaknesses)

	vuln := domain.Vulnerability{
		PrimaryID:   domain.NormalizePrimaryID(id),
		VulnType:    firstCWE(cwes),
		CWEIDs:      cwes,
		Title:       summaryTitle(desc),
		Description: desc,
		Severity:    domain.Severity(domain.NormalizeSeverity("")),
		Status:      domain.Status(status),
		RefURLs:     collectReferenceURLs(c.References),
	}
	if t, ok := parseNVDTime(c.Published); ok {
		vuln.PublishedAt = &t
	}
	if t, ok := parseNVDTime(c.LastModified); ok {
		vuln.ModifiedAt = &t
	}

	// CVSS：V31 > V30 > V40 > V2，分数与向量同源，baseSeverity 两处都读。
	if cv := pickCVSS(c.Metrics); cv.severity != "" {
		vuln.Severity = domain.Severity(cv.severity)
		if cv.hasScore {
			score := cv.score
			switch cv.version {
			case "3.1", "3.0":
				vuln.CVSSv3Score = &score
				vuln.CVSSv3Vector = cv.vector
			case "4.0":
				vuln.CVSSv4Score = &score
				vuln.CVSSv4Vector = cv.vector
			}
		}
	}

	affected := collectAffected(c)

	return domain.SourceRecord{
		Source:        SourceName,
		SourceID:      id,
		Raw:           wrapper.CVE,
		Vulnerability: vuln,
		Affected:      affected,
		Status:        domain.Status(status),
	}, nil
}

// statusFromVulnStatus 把 NVD 的 vulnStatus 映射为领域状态。
//
// 上游取值实测为 Analyzed / Modified / Awaiting Analysis / Rejected：
// Rejected → rejected，其余一律 active（交由 domain.NormalizeStatus 归一）。
func statusFromVulnStatus(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "rejected") {
		return string(domain.NormalizeStatus("rejected"))
	}
	return string(domain.NormalizeStatus("active"))
}

// pickDescription 选描述正文：优先 lang=="en"，否则取第一条非空描述。
func pickDescription(descs []nvdLangText) string {
	for _, d := range descs {
		if strings.EqualFold(strings.TrimSpace(d.Lang), "en") && strings.TrimSpace(d.Value) != "" {
			return strings.TrimSpace(d.Value)
		}
	}
	for _, d := range descs {
		if v := strings.TrimSpace(d.Value); v != "" {
			return v
		}
	}
	return ""
}

// summaryTitle 取描述首行作为标题（截断到 120 个字符）。
func summaryTitle(desc string) string {
	title := desc
	if idx := strings.IndexAny(title, "\r\n"); idx >= 0 {
		title = title[:idx]
	}
	title = strings.TrimSpace(title)
	if len([]rune(title)) > 120 {
		title = string([]rune(title)[:120])
	}
	return title
}

// collectCWEIDs 从 weaknesses[] 收集 CWE 编号，只接受 CWE-\d+。
func collectCWEIDs(weaknesses []nvdWeakness) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range weaknesses {
		for _, d := range w.Description {
			v := strings.TrimSpace(d.Value)
			if !cwePattern.MatchString(v) {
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

// firstCWE 取首个 CWE 作为漏洞类型。
func firstCWE(cwes []string) string {
	if len(cwes) == 0 {
		return ""
	}
	return cwes[0]
}

// collectReferenceURLs 收集参考链接（去重、保序）。
func collectReferenceURLs(refs []nvdReference) []string {
	var out []string
	seen := map[string]bool{}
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

// cvssResult 是一次 CVSS 取值的结果。
type cvssResult struct {
	version  string
	score    float64
	hasScore bool
	vector   string
	severity string
}

// pickCVSS 按 V31 > V30 > V40 > V2 的顺序选取 CVSS 指标。
//
// 同一族内有多条指标时，优先 type=="Primary" 且 source 含 nvd 的那条；
// 分数与向量必须取自同一条指标的 cvssData，不得跨指标混搭。
func pickCVSS(m nvdMetrics) cvssResult {
	families := []struct {
		version string
		list    []nvdCVSSMetric
	}{
		{"3.1", m.V31},
		{"3.0", m.V30},
		{"4.0", m.V40},
		{"2.0", m.V2},
	}

	var res cvssResult
	for _, fam := range families {
		if len(fam.list) == 0 {
			continue
		}
		best := bestMetric(fam.list)
		if best.CvssData.BaseScore > 0 {
			res.version = fam.version
			res.score = best.CvssData.BaseScore
			res.hasScore = true
			res.vector = strings.TrimSpace(best.CvssData.VectorString)
			res.severity = severityOf(best, best.CvssData.BaseScore)
			return res
		}
		if res.severity == "" {
			if sev := severityOf(best, 0); sev != "" {
				res.version = fam.version
				res.severity = sev
			}
		}
	}
	return res
}

// bestMetric 在同族多条指标里挑一条最优的。
//
// 权重：Primary 优先、source 含 nvd 优先、有 baseScore 优先、有向量串优先。
func bestMetric(list []nvdCVSSMetric) nvdCVSSMetric {
	best := list[0]
	bestWeight := metricWeight(list[0])
	for _, m := range list[1:] {
		if w := metricWeight(m); w > bestWeight {
			best, bestWeight = m, w
		}
	}
	return best
}

// metricWeight 给单条 CVSS 指标打分（越大越权威）。
func metricWeight(m nvdCVSSMetric) int {
	w := 0
	if strings.EqualFold(strings.TrimSpace(m.Type), "Primary") {
		w += 4
	}
	if strings.Contains(strings.ToLower(m.Source), "nvd") {
		w += 2
	}
	if m.CvssData.BaseScore > 0 {
		w += 8
	}
	if strings.TrimSpace(m.CvssData.VectorString) != "" {
		w += 1
	}
	return w
}

// severityOf 取一条指标的严重等级。
//
// baseSeverity 有两个位置：
//   - cvssData.baseSeverity（V3.0 / V3.1 / V4.0，大写）；
//   - metric 层的 baseSeverity（V2，cvssData 内没有该字段）。
//
// 两处都读；都没有时按分数折算。
func severityOf(m nvdCVSSMetric, score float64) string {
	if s := strings.TrimSpace(m.CvssData.BaseSeverity); s != "" {
		if v := domain.NormalizeSeverity(s); v != string(domain.SeverityUnknown) {
			return v
		}
	}
	if s := strings.TrimSpace(m.BaseSeverity); s != "" {
		if v := domain.NormalizeSeverity(s); v != string(domain.SeverityUnknown) {
			return v
		}
	}
	if score > 0 {
		return severityFromScore(score)
	}
	return ""
}

// severityFromScore 按 CVSS 基础分折算等级（仅在没有原始等级时使用）。
func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return string(domain.SeverityCritical)
	case score >= 7.0:
		return string(domain.SeverityHigh)
	case score >= 4.0:
		return string(domain.SeverityMedium)
	case score > 0:
		return string(domain.SeverityLow)
	default:
		return string(domain.SeverityUnknown)
	}
}

// collectAffected 汇总受影响产品：configurations[] 的 CPE 匹配 + affected[] 明细。
func collectAffected(c nvdCVE) []domain.AffectedProduct {
	var out []domain.AffectedProduct
	seen := map[string]bool{}

	add := func(ap domain.AffectedProduct) {
		ap.Source = SourceName
		ap.Vendor = domain.NormalizeVendor(ap.Vendor)
		ap.Product = domain.NormalizeProduct(ap.Product)
		ap.RangeKind = domain.NormalizeRangeKind(ap.RangeKind)
		ap.VersionRangeRaw = buildVersionRangeRaw(ap)
		ap = domain.EnsureVersionRangeRaw(ap)
		key := ap.Vendor + "|" + ap.Product + "|" + ap.VersionRangeRaw
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ap)
	}

	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			// negate==true 表示该节点是"排除"语义，取反后不作为受影响产品。
			if node.Negate {
				continue
			}
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				ap, ok := affectedFromCPEMatch(m)
				if !ok {
					continue
				}
				add(ap)
			}
		}
	}

	for _, aff := range c.Affected {
		for _, data := range aff.AffectedData {
			if isPlaceholder(data.Vendor) || isPlaceholder(data.Product) {
				// "n/a" / "none" 之类的占位不是真实产品，整条跳过。
				continue
			}
			vendor := domain.NormalizeVendor(data.Vendor)
			product := domain.NormalizeProduct(data.Product)
			if len(data.Versions) == 0 {
				add(domain.AffectedProduct{
					Vendor:    vendor,
					Product:   product,
					RangeKind: string(domain.RangeKindUnknown),
				})
				continue
			}
			for _, v := range data.Versions {
				if isPlaceholder(v.Version) {
					continue
				}
				ap := domain.AffectedProduct{
					Vendor:       vendor,
					Product:      product,
					VersionExact: strings.TrimSpace(v.Version),
					RangeKind:    string(domain.RangeKindUnknown),
				}
				switch {
				case !isPlaceholder(v.LessThanOrEqual):
					ap.VersionEnd = strings.TrimSpace(v.LessThanOrEqual)
					ap.VersionEndInclusive = true
					ap.VersionExact = ""
				case !isPlaceholder(v.LessThan):
					ap.VersionEnd = strings.TrimSpace(v.LessThan)
					ap.VersionEndInclusive = false
					ap.VersionExact = ""
				}
				add(ap)
			}
		}
	}

	return out
}

// affectedFromCPEMatch 把一条 cpeMatch 转成受影响产品。
//
// CPE 形如 cpe:2.3:a:vendor:product:version:…，
// 版本可能写在第 5 段（criteria 里），也可能在 versionStartIncluding 等独立字段里，
// 两种都要处理；独立字段优先。
func affectedFromCPEMatch(m nvdCPEMatch) (domain.AffectedProduct, bool) {
	criteria := strings.TrimSpace(m.Criteria)
	if criteria == "" {
		return domain.AffectedProduct{}, false
	}
	parts := strings.Split(criteria, ":")
	// cpe:2.3:part:vendor:product:version → 下标 3=vendor, 4=product, 5=version
	var vendor, product, version string
	if len(parts) > 3 {
		vendor = parts[3]
	}
	if len(parts) > 4 {
		product = parts[4]
	}
	if len(parts) > 5 {
		version = parts[5]
	}
	if isPlaceholder(product) {
		// 产品名是占位（"*"/"n/a" 等）时无法定位受影响产品，跳过。
		return domain.AffectedProduct{}, false
	}
	if isPlaceholder(vendor) {
		// 厂商缺失时写空串（唯一键含 vendor，不得写 NULL）。
		vendor = ""
	}

	ap := domain.AffectedProduct{
		Vendor:    vendor,
		Product:   product,
		CPE:       criteria,
		RangeKind: string(domain.RangeKindCPE),
	}

	switch {
	case !isPlaceholder(m.Version):
		ap.VersionExact = strings.TrimSpace(m.Version)
	case !isPlaceholder(m.VersionStartIncluding):
		ap.VersionStart = strings.TrimSpace(m.VersionStartIncluding)
	case !isPlaceholder(m.VersionStartExcluding):
		ap.VersionStart = strings.TrimSpace(m.VersionStartExcluding)
		ap.VersionStartExclusive = true
	}
	switch {
	case !isPlaceholder(m.VersionEndIncluding):
		ap.VersionEnd = strings.TrimSpace(m.VersionEndIncluding)
		ap.VersionEndInclusive = true
	case !isPlaceholder(m.VersionEndExcluding):
		ap.VersionEnd = strings.TrimSpace(m.VersionEndExcluding)
	}
	if ap.VersionStart == "" && ap.VersionEnd == "" && ap.VersionExact == "" && !isPlaceholder(version) {
		ap.VersionExact = strings.TrimSpace(version)
	}
	return ap, true
}

// buildVersionRangeRaw 生成版本区间的源原文表述（展示与回溯用）。
//
// 形如 ">=1.0 <2.0" / ">1.0 <=2.0" / "=5.58"；无版本信息时返回空串，
// 由 domain.EnsureVersionRangeRaw 回填稳定兜底键，保证非空不变量。
func buildVersionRangeRaw(ap domain.AffectedProduct) string {
	var parts []string
	if ap.VersionStart != "" {
		op := ">="
		if ap.VersionStartExclusive {
			op = ">"
		}
		parts = append(parts, op+ap.VersionStart)
	}
	if ap.VersionEnd != "" {
		op := "<"
		if ap.VersionEndInclusive {
			op = "<="
		}
		parts = append(parts, op+ap.VersionEnd)
	}
	if ap.VersionExact != "" {
		parts = append(parts, "="+ap.VersionExact)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ")
}

// nvdTimeLayouts 是上游时间字段可能的格式。
var nvdTimeLayouts = []string{
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05.000Z07:00",
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
}

// parseNVDTime 解析上游时间字段（无时区时按 UTC 处理）。
func parseNVDTime(s string) (time.Time, bool) {
	v := strings.TrimSpace(s)
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range nvdTimeLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
