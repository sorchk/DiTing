// Package export 提供合规导出的字段映射与输出格式实现（设计文档 §9「导出」域、M3-03）。
//
// 合规导出的三条硬要求：
//  1. 字段可自定义映射：目标列名 → 源字段路径，映射模板存库复用；
//  2. 编号可追溯：每条记录带公开编号与各来源的源内编号，
//     命名空间形态（"<来源>:<编号>"）**不得**直接对外（设计文档 §6.4 裁定），
//     因此对外只给 public_id（命名空间形态取空），源内编号单列给出；
//  3. 单次行数有上限（C5：50,000 行），且输出是流式的。
package export

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/search"
)

// Field 是导出模板可以引用的源字段路径。
type Field string

// 支持的源字段。
const (
	// FieldPublicID 对外公开编号：命名空间形态取空，其余取内部主键编号。
	FieldPublicID Field = "public_id"
	// FieldPrimaryID 内部主键编号（可能带来源命名空间前缀）。
	FieldPrimaryID Field = "primary_id"
	// FieldTitle 标题。
	FieldTitle Field = "title"
	// FieldDescription 描述。
	FieldDescription Field = "description"
	// FieldSeverity 等级。
	FieldSeverity Field = "severity"
	// FieldCVSSV3Score CVSS v3 分值。
	FieldCVSSV3Score Field = "cvss_v3_score"
	// FieldCVSSV4Score CVSS v4 分值。
	FieldCVSSV4Score Field = "cvss_v4_score"
	// FieldPublishedAt 发布时间。
	FieldPublishedAt Field = "published_at"
	// FieldModifiedAt 修改时间。
	FieldModifiedAt Field = "modified_at"
	// FieldStatus 记录状态（active / withdrawn / rejected）。
	FieldStatus Field = "status"
	// FieldVulnType 漏洞类型。
	FieldVulnType Field = "vuln_type"
	// FieldCWEIDs CWE 编号列表。
	FieldCWEIDs Field = "cwe_ids"
	// FieldRefURLs 参考链接列表。
	FieldRefURLs Field = "ref_urls"
	// FieldSourceIDs 全部来源的源内编号（分号分隔）。
	FieldSourceIDs Field = "source_ids"
	// FieldCVEID CVE 编号。
	FieldCVEID Field = "cve_id"
	// FieldCNNVDID CNNVD 编号。
	FieldCNNVDID Field = "cnnvd_id"
	// FieldCNVDID CNVD 编号。
	FieldCNVDID Field = "cnvd_id"
	// FieldAffectedProducts 受影响产品（vendor:product，分号分隔）。
	FieldAffectedProducts Field = "affected_products"
)

// supportedFields 是全部可引用的源字段（顺序即界面展示顺序）。
var supportedFields = []Field{
	FieldPublicID,
	FieldPrimaryID,
	FieldTitle,
	FieldDescription,
	FieldSeverity,
	FieldCVSSV3Score,
	FieldCVSSV4Score,
	FieldPublishedAt,
	FieldModifiedAt,
	FieldStatus,
	FieldVulnType,
	FieldCWEIDs,
	FieldRefURLs,
	FieldSourceIDs,
	FieldCVEID,
	FieldCNNVDID,
	FieldCNVDID,
	FieldAffectedProducts,
}

// SupportedFields 返回全部支持的源字段。
func SupportedFields() []Field {
	out := make([]Field, len(supportedFields))
	copy(out, supportedFields)
	return out
}

// Known 判断字段路径是否受支持。
func (f Field) Known() bool {
	for _, s := range supportedFields {
		if s == f {
			return true
		}
	}
	return false
}

// Column 是一列导出列：目标列名 + 源字段路径。
type Column struct {
	Target string `json:"target"`
	Field  Field  `json:"field"`
}

// MappingEntry 是数组形态的字段映射项（显式列顺序时使用）。
type MappingEntry struct {
	Target string `json:"target"`
	Field  string `json:"field"`
}

// ParseMapping 解析字段映射。
//
// 支持两种 JSON 形态：
//   - 对象 {"目标列名": "源字段路径"}：列顺序按目标列名排序（对象本身无序，
//     排序保证导出结果可复现）；
//   - 数组 [{"target": "目标列名", "field": "源字段路径"}]：按数组顺序输出，
//     用户想自己排列顺序时用这个形态。
func ParseMapping(raw json.RawMessage) ([]Column, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("字段映射不能为空")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("字段映射不能为空")
	}

	switch trimmed[0] {
	case '{':
		var obj map[string]string
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("字段映射格式不正确：%w", err)
		}
		if len(obj) == 0 {
			return nil, fmt.Errorf("字段映射不能为空")
		}
		targets := make([]string, 0, len(obj))
		for t := range obj {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		cols := make([]Column, 0, len(targets))
		for _, t := range targets {
			if strings.TrimSpace(t) == "" {
				return nil, fmt.Errorf("目标列名不能为空")
			}
			field := Field(strings.TrimSpace(obj[t]))
			if !field.Known() {
				return nil, fmt.Errorf("不支持的源字段 %q", obj[t])
			}
			cols = append(cols, Column{Target: t, Field: field})
		}
		return cols, nil
	case '[':
		var entries []MappingEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("字段映射格式不正确：%w", err)
		}
		if len(entries) == 0 {
			return nil, fmt.Errorf("字段映射不能为空")
		}
		cols := make([]Column, 0, len(entries))
		for _, e := range entries {
			if strings.TrimSpace(e.Target) == "" {
				return nil, fmt.Errorf("目标列名不能为空")
			}
			field := Field(strings.TrimSpace(e.Field))
			if !field.Known() {
				return nil, fmt.Errorf("不支持的源字段 %q", e.Field)
			}
			cols = append(cols, Column{Target: e.Target, Field: field})
		}
		return cols, nil
	default:
		return nil, fmt.Errorf("字段映射格式不正确：应为对象或数组")
	}
}

// DefaultColumns 返回默认导出列（标准漏洞清单）。
//
// 刻意不含 primary_id：对外只给 public_id，内部主键编号带来源命名空间前缀，
// 不适合出现在对外清单里（设计文档 §6.4）。
func DefaultColumns() []Column {
	return []Column{
		{Target: "漏洞编号", Field: FieldPublicID},
		{Target: "标题", Field: FieldTitle},
		{Target: "等级", Field: FieldSeverity},
		{Target: "CVSS v3", Field: FieldCVSSV3Score},
		{Target: "CWE", Field: FieldCWEIDs},
		{Target: "发布时间", Field: FieldPublishedAt},
		{Target: "来源编号", Field: FieldSourceIDs},
	}
}

// PublicID 派生对外公开编号。
//
// 命名空间形态（"<受控来源名>:<编号>"）表示源内局部编号，**不是公开编号**，
// 不得直接对外展示或写入合规导出，因此取空串。
func PublicID(primaryID string) string {
	id := strings.TrimSpace(primaryID)
	if id == "" {
		return ""
	}
	prefix, rest, ok := strings.Cut(id, ":")
	if !ok {
		return id
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return id
	}
	for _, s := range domain.ControlledSources() {
		if prefix == s {
			return ""
		}
	}
	return id
}

// Value 取一行记录在某字段上的导出值。
func Value(row search.ExportRow, f Field) string {
	switch f {
	case FieldPublicID:
		return PublicID(row.PrimaryID)
	case FieldPrimaryID:
		return row.PrimaryID
	case FieldTitle:
		return row.Title
	case FieldDescription:
		return row.Description
	case FieldSeverity:
		return row.Severity
	case FieldCVSSV3Score:
		return formatScore(row.CVSSV3Score)
	case FieldCVSSV4Score:
		return formatScore(row.CVSSV4Score)
	case FieldPublishedAt:
		return formatTime(row.PublishedAt)
	case FieldModifiedAt:
		return formatTime(row.ModifiedAt)
	case FieldStatus:
		return row.Status
	case FieldVulnType:
		return row.VulnType
	case FieldCWEIDs:
		return strings.Join(row.CWEIDs, ",")
	case FieldRefURLs:
		return strings.Join(row.RefURLs, "\n")
	case FieldSourceIDs:
		return strings.Join(sourceIDs(row), ";")
	case FieldCVEID:
		return pickSourceID(row, func(s string) bool { return strings.HasPrefix(strings.ToUpper(s), "CVE-") })
	case FieldCNNVDID:
		return pickSourceID(row, func(s string) bool { return strings.HasPrefix(strings.ToUpper(s), "CNNVD-") })
	case FieldCNVDID:
		return pickSourceID(row, func(s string) bool { return strings.HasPrefix(strings.ToUpper(s), "CNVD-") })
	case FieldAffectedProducts:
		return strings.Join(row.AffectedProducts, ";")
	default:
		return ""
	}
}

// sourceIDs 收集全部来源编号（形如 "cvelistv5:CVE-2024-1234"）。
func sourceIDs(row search.ExportRow) []string {
	out := make([]string, 0, len(row.Sources))
	for _, s := range row.Sources {
		if s.SourceID == "" {
			continue
		}
		out = append(out, s.Source+":"+s.SourceID)
	}
	return out
}

// pickSourceID 按编号前缀挑出第一个匹配的源内编号。
func pickSourceID(row search.ExportRow, match func(string) bool) string {
	for _, s := range row.Sources {
		if match(s.SourceID) {
			return s.SourceID
		}
	}
	return ""
}

// formatScore 格式化分值。
func formatScore(v *float64) string {
	if v == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.1f", *v), "0"), ".")
}

// formatTime 格式化时间（RFC3339，UTC）。
func formatTime(v *time.Time) string {
	if v == nil {
		return ""
	}
	return v.UTC().Format(time.RFC3339)
}
