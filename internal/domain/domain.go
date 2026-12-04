package domain

import (
	"encoding/json"
	"strings"
	"time"
)

// Severity 表示漏洞严重等级，取值与数据库 CHECK 约束
// ('critical','high','medium','low','unknown') 保持一致。
type Severity string

const (
	// SeverityCritical 严重。
	SeverityCritical Severity = "critical"
	// SeverityHigh 高危。
	SeverityHigh Severity = "high"
	// SeverityMedium 中危。
	SeverityMedium Severity = "medium"
	// SeverityLow 低危。
	SeverityLow Severity = "low"
	// SeverityUnknown 未知（来源未给出评级）。
	SeverityUnknown Severity = "unknown"
)

// Status 表示漏洞记录的生效状态，取值与数据库 CHECK 约束
// ('active','withdrawn','rejected') 保持一致。
type Status string

const (
	// StatusActive 生效中。
	StatusActive Status = "active"
	// StatusWithdrawn 源已撤回。
	StatusWithdrawn Status = "withdrawn"
	// StatusRejected 源已拒绝。
	StatusRejected Status = "rejected"
)

// RangeKind 表示受影响产品的版本区间语义，取值与数据库 CHECK 约束
// ('semver','cpe','unknown') 保持一致。
type RangeKind string

const (
	// RangeKindSemver 语义化版本区间（>= start 且 < end）。
	RangeKindSemver RangeKind = "semver"
	// RangeKindCPE CPE 区间（点分段比较）。
	RangeKindCPE RangeKind = "cpe"
	// RangeKindUnknown 版本信息不足，不做版本过滤。
	RangeKindUnknown RangeKind = "unknown"
)

// Rank 返回严重等级的比较权重，数值越大越严重：
// critical(5) > high(4) > medium(3) > low(2) > unknown(1)，空串为 0。
//
// 比较前先去除首尾空白并转小写，因此 "HIGH"、" critical " 这类
// 真实数据中的异形取值与规范取值等价（大小写不敏感）。
func (s Severity) Rank() int {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case string(SeverityCritical):
		return 5
	case string(SeverityHigh):
		return 4
	case string(SeverityMedium):
		return 3
	case string(SeverityLow):
		return 2
	case string(SeverityUnknown):
		return 1
	default:
		return 0
	}
}

// Terminality 返回状态的"终态程度"，数值越大越终态：
// rejected(3) > withdrawn(2) > active(1)，空串为 0。
// 终态不被后续同步覆盖（spec §6.4 记录生命周期）。
//
// 比较前先去除首尾空白并转小写，因此 "REJECTED"、"  withdrawn " 这类
// 真实数据中的异形取值与规范取值等价（大小写不敏感）。
func (s Status) Terminality() int {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case string(StatusRejected):
		return 3
	case string(StatusWithdrawn):
		return 2
	case string(StatusActive):
		return 1
	default:
		return 0
	}
}

// Vulnerability 是归一化后的漏洞主记录（对应 vulnerabilities 表）。
type Vulnerability struct {
	// ID 主键，由数据库生成，内存模型中通常为空。
	ID string
	// PrimaryID 规范 ID：回退链 CVE > CNNVD/CNVD > 源自身 ID。
	PrimaryID string
	// VulnType 归一化类型（优先 CWE 派生，其次源提供）。
	VulnType string
	// CWEIDs CWE 编号集合。
	CWEIDs []string
	// Title 标题。
	Title string
	// Description 描述正文。
	Description string
	// Severity 严重等级。
	Severity Severity
	// CVSSv3Score CVSS v3 基础分，无则为 nil。
	CVSSv3Score *float64
	// CVSSv3Vector CVSS v3 向量串。
	CVSSv3Vector string
	// CVSSv4Score CVSS v4 基础分，无则为 nil。
	CVSSv4Score *float64
	// CVSSv4Vector CVSS v4 向量串。
	CVSSv4Vector string
	// PublishedAt 首次发布时间，无则为 nil。
	PublishedAt *time.Time
	// ModifiedAt 最后修改时间，无则为 nil。
	ModifiedAt *time.Time
	// IsDomesticOnly 是否为国内源专属漏洞（国内源且无任何 CVE 关联）。
	IsDomesticOnly bool
	// Status 生效状态。
	Status Status
	// RefURLs 参考链接集合。
	RefURLs []string
}

// AffectedProduct 是归一化后的受影响产品（对应 affected_products 表）。
type AffectedProduct struct {
	// Source 来源标识（cvelistv5 / nvd / osv / cnnvd / cnvd / avd）。
	Source string
	// Vendor 归一化小写厂商名。
	Vendor string
	// Product 归一化小写产品名。
	Product string
	// ProductDisplay 原文展示名。
	ProductDisplay string
	// Ecosystem 生态（OSV：npm/pypi/go…；NVD 留空）。
	Ecosystem string
	// CPE 原始 CPE 串。
	CPE string
	// RangeKind 版本区间语义：semver / cpe / unknown。
	RangeKind string
	// VersionStart 区间起始版本。
	VersionStart string
	// VersionStartExclusive 起始版本是否不含。
	VersionStartExclusive bool
	// VersionEnd 区间结束版本。
	VersionEnd string
	// VersionEndInclusive 结束版本是否含。
	VersionEndInclusive bool
	// VersionExact 精确受影响版本。
	VersionExact string
	// LastAffected 最后一个受影响版本（OSV ranges 的 last_affected 事件）。
	//
	// 语义（spec §6.5）：视为 <= last 的上界，即受影响版本区间到该版本为止（含端点）。
	// 与 VersionEnd 同时存在时取更严格的一个：
	// 有效上界 = min(VersionEnd, LastAffected)，含/不含端点由各自标志决定
	// （VersionEnd 由 VersionEndInclusive 决定，LastAffected 恒含端点），
	// 两者并存等价于同时满足两个约束。
	// 对应数据库列 affected_products.last_affected。
	LastAffected string
	// VersionRangeRaw 源原文版本区间，用于展示与回溯。
	//
	// 不变量：domain 输出的受影响产品该字段恒非空——
	// 为空时由 EnsureVersionRangeRaw 回填稳定兜底键
	// （固定 7 段：version_start|version_end|version_exact|last_affected|
	// range_kind|start_exclusive|end_inclusive，7 段全空时为 unspecified），
	// 使去重口径与数据库唯一键
	// UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)
	// 完全一致，且 version_range_raw NOT NULL 约束不会失败。
	//
	// 落库前必须经 domain.EnsureVersionRangeRaw 或 etl.MergeAffected
	// 保证非空：数据库列为 NOT NULL 且参与唯一键，直接写入空串会失败。
	VersionRangeRaw string
}

// SourceRecord 是一条来自某个数据源的原始漏洞记录，
// 是归一化与合并（spec §6.4）的输入单元。
type SourceRecord struct {
	// Source 来源标识。
	Source string
	// SourceID 源内 ID（CVE ID / NVD id / GHSA / CNNVD 编号 / AVD 编号）。
	SourceID string
	// Raw 原始记录 JSON，用于导出与追溯。
	Raw json.RawMessage
	// Vulnerability 该源解析出的归一化字段。
	Vulnerability Vulnerability
	// Affected 该源解析出的受影响产品。
	Affected []AffectedProduct
	// Status 该源声明的生效状态（withdrawn/rejected 等）。
	// 与 Vulnerability.Status 共同参与终态判定，见 EffectiveStatus。
	Status Status
	// SourcePriority 可选的显式源优先级，数值越大越权威；
	// 0 表示按来源名取默认档位（DefaultSourcePriority：
	// cvelistv5 > nvd > cnnvd > osv > avd）。
	// 显式优先级同时参与 CVSS 选择，优先于来源名默认档位。
	SourcePriority int
}

// EffectiveStatus 返回该记录的有效状态。
//
// SourceRecord.Status 与 Vulnerability.Status 两个字段都参与判定，
// 取终态更强者：rejected > withdrawn > active；
// 这样 "源声明 active + 漏洞字段声明 rejected" 不会被 active 吞掉终态。
// 两个字段都为空（未声明）时返回空串；取值先经 NormalizeStatus 归一化
// （"REJECTED"、"  withdrawn " 等异形取值同样有效）。
func (r SourceRecord) EffectiveStatus() Status {
	best := Status("")
	for _, raw := range []Status{r.Status, r.Vulnerability.Status} {
		if strings.TrimSpace(string(raw)) == "" {
			continue
		}
		s := Status(NormalizeStatus(string(raw)))
		if s.Terminality() > best.Terminality() {
			best = s
		}
	}
	return best
}
