package domain

import "strings"

// 来源默认优先级权重，数值越大越权威（spec §6.4 字段冲突规则）。
const (
	priorityCvelistV5 = 50
	priorityNVD       = 40
	priorityCNNVD     = 30
	priorityOSV       = 20
	priorityAVD       = 10
)

// DefaultSourcePriority 返回来源的默认优先级权重，数值越大越权威：
// cvelistv5(50) > nvd(40) > cnnvd(30) > osv(20) > avd(10)；未知来源为 0。
//
// 注意：函数名不叫 SourcePriority，以免与 SourceRecord.SourcePriority 字段同名混淆。
func DefaultSourcePriority(source string) int {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "cvelistv5":
		return priorityCvelistV5
	case "nvd":
		return priorityNVD
	case "cnnvd":
		return priorityCNNVD
	case "cnvd":
		return priorityCNNVD
	case "osv":
		return priorityOSV
	case "avd":
		return priorityAVD
	default:
		return 0
	}
}

// IsDomesticSource 判断是否为国内源（cnnvd / cnvd）。
func IsDomesticSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "cnnvd", "cnvd":
		return true
	default:
		return false
	}
}

// HasCVEID 判断标识是否以 CVE- 前缀开头（大小写不敏感）。
func HasCVEID(id string) bool {
	return hasPrefixFold(id, "CVE-")
}

// HasCNNVDID 判断标识是否以 CNNVD- 前缀开头（大小写不敏感）。
func HasCNNVDID(id string) bool {
	return hasPrefixFold(id, "CNNVD-")
}

// HasCNVDID 判断标识是否以 CNVD- 前缀开头（大小写不敏感）。
func HasCNVDID(id string) bool {
	return hasPrefixFold(id, "CNVD-")
}

// ChoosePrimaryID 按 C1 回退链挑选规范 ID：
//  1. CVE- 前缀优先；
//  2. 其次国内源编号 CNNVD- / CNVD-（CNNVD 优先于 CNVD，与出现顺序无关）；
//  3. 最后取其余候选中按出现顺序的第一个非空值。
//
// 候选中的空串与纯空白串会被忽略；返回值已去除首尾空白。
// 全部候选为空时返回空串（调用方必须显式跳过空 primary_id）。
//
// 大小写归一：CVE- / CNNVD- / CNVD- 前缀的 ID 统一转大写
// （"cve-2024-0001" → "CVE-2024-0001"），
// 与数据库 primary_id 的大小写敏感 UNIQUE 约束口径一致，
// 避免同一漏洞因大小写不同产生重复行。
// 其它来源的 ID（GHSA-…、OSV-…、AVD-… 等）保持原样，仅去除首尾空白。
func ChoosePrimaryID(candidates []string) string {
	var cnnvd, cnvd, other string
	for _, raw := range candidates {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		switch {
		case HasCVEID(c):
			// CVE 优先级最高，命中即返回。
			return strings.ToUpper(c)
		case HasCNNVDID(c):
			if cnnvd == "" {
				cnnvd = strings.ToUpper(c)
			}
		case HasCNVDID(c):
			if cnvd == "" {
				cnvd = strings.ToUpper(c)
			}
		default:
			if other == "" {
				other = c
			}
		}
	}
	if cnnvd != "" {
		return cnnvd
	}
	if cnvd != "" {
		return cnvd
	}
	return other
}

// hasPrefixFold 判断 s 是否以 prefix 开头（大小写不敏感），比较前去除首尾空白。
func hasPrefixFold(s, prefix string) bool {
	s = strings.TrimSpace(s)
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}
