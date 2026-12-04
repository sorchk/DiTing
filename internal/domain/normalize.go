package domain

import "strings"

// UnspecifiedVersionRangeRaw 是版本区间三字段全空时使用的兜底键常量。
//
// 数据库唯一键为 UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)，
// 且 version_range_raw 为 NOT NULL，因此受影响产品必须始终带有一个非空的版本区间键。
const UnspecifiedVersionRangeRaw = "unspecified"

// NormalizeSeverity 把任意来源的严重等级字符串归一化为领域取值：
// 去除首尾空白并转小写，合法值为 critical/high/medium/low，
// 其它取值（含空串与 "bogus" 之类脏值）一律回落为 unknown。
//
// 真实数据里 cvelistV5 的 metrics[].cvssV3_1.baseSeverity 与
// NVD 的 cvssData.baseSeverity 都是大写（CRITICAL/HIGH/…），
// 不归一化会让 severity 恒为 unknown。
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return string(SeverityCritical)
	case "high":
		return string(SeverityHigh)
	case "medium":
		return string(SeverityMedium)
	case "low":
		return string(SeverityLow)
	default:
		return string(SeverityUnknown)
	}
}

// NormalizeStatus 把任意来源的状态字符串归一化为领域取值：
// 去除首尾空白并转小写，合法值为 active/withdrawn/rejected，
// 其它取值（含空串与 "bogus" 之类脏值）一律回落为 active。
//
// CVE JSON 的 cveMetadata.state 取值为 PUBLISHED/REJECTED（大写），
// 不归一化会让 REJECTED 记录被当成 active。
func NormalizeStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "withdrawn":
		return string(StatusWithdrawn)
	case "rejected":
		return string(StatusRejected)
	default:
		return string(StatusActive)
	}
}

// NormalizeVendor 归一化厂商名：去除首尾空白并转小写。
// 数据库要求 vendor 以归一化小写存储，唯一键口径才与内存去重一致。
func NormalizeVendor(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// NormalizeProduct 归一化产品名：去除首尾空白并转小写。
// 数据库要求 product 以归一化小写存储，唯一键口径才与内存去重一致。
func NormalizeProduct(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// NormalizeAlias 归一化别名：去除首尾空白、转小写，并把内部连续空白折叠为单个空格。
// 数据库的 alias_norm 唯一键要求别名归一化且分隔符规范。
func NormalizeAlias(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

// NormalizeSource 归一化来源标识：去除首尾空白并转小写。
// 来源标识是受控枚举（cvelistv5/nvd/osv/cnnvd/cnvd/avd），归一化后
// 才与数据库唯一键中的 source 列口径一致。
func NormalizeSource(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// VersionRangeFallbackKey 计算 version_range_raw 缺失时使用的稳定兜底键：
// version_start|version_end|version_exact 三段以竖线连接；
// 三者皆空时返回常量 UnspecifiedVersionRangeRaw。
//
// 该键只由版本区间字段决定，与调用顺序无关，因此可重复计算（幂等）。
func VersionRangeFallbackKey(p AffectedProduct) string {
	key := strings.Join([]string{
		strings.TrimSpace(p.VersionStart),
		strings.TrimSpace(p.VersionEnd),
		strings.TrimSpace(p.VersionExact),
	}, "|")
	if strings.Trim(key, "|") == "" {
		return UnspecifiedVersionRangeRaw
	}
	return key
}

// EnsureVersionRangeRaw 返回规范化后的受影响产品副本：
//   - source 去除首尾空白并转小写，vendor/product 归一化为小写；
//   - version_range_raw 为空时回填稳定兜底键，保证非空不变量；
//   - 兜底键与数据库唯一键
//     UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)
//     同口径，使 domain 的输出可以直接落库并命中唯一约束。
func EnsureVersionRangeRaw(p AffectedProduct) AffectedProduct {
	p.Source = NormalizeSource(p.Source)
	p.Vendor = NormalizeVendor(p.Vendor)
	p.Product = NormalizeProduct(p.Product)
	p.VersionRangeRaw = strings.TrimSpace(p.VersionRangeRaw)
	if p.VersionRangeRaw == "" {
		p.VersionRangeRaw = VersionRangeFallbackKey(p)
	}
	return p
}
