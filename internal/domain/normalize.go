package domain

import (
	"strings"
	"unicode"
)

// aliasKeptSymbols 是别名归一后仍予保留的符号字符：
// 仅 '+' 与 '#'（C++、C#、F# 等产品名中具有区分意义）。
const aliasKeptSymbols = "+#"

// aliasSeparators 是别名归一时删除的分隔符字符集：
// ASCII 标点全集（保留 '+' 与 '#'），至少覆盖 spec §6.7 与数据库
// product_aliases.alias_norm 注释所述口径里的 '-', '_', '.', '/', ':', ',', '(' , ')'，
// 并补齐同类常见分隔符（; [ ] { } < > | ~ = ^ & $ @ ! ? * ' " ` \ %）。
const aliasSeparators = "!\"$%&'()*,-./:;<=>?@[\\]^_`{|}~"

// UnspecifiedVersionRangeRaw 是版本区间各维度全空时使用的兜底键常量
// （兜底键固定 7 段，全部为空时才回落到本常量）。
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

// NormalizeAlias 归一化别名：转小写 → 删除所有空白字符 → 删除分隔符字符
// → 去掉首尾残留符号。
//
// 口径与 spec §6.7 及数据库 product_aliases.alias_norm 列注释一致
// （"lower + 去掉空白与分隔符"）：折叠空白无法跨分隔符收敛，
// 而别名归一的目的正是让同一产品的不同写法落到同一个唯一键，
// 因此 "Apache HTTP Server" / "apache-http-server" / "Apache_HTTP_Server"
// 三种写法归一后同为 "apachehttpserver"。
//
// 保留字符：字母、数字，以及 '+' 与 '#'（C++、C#、F# 等产品名中有区分意义）；
// ASCII 标点字符（分隔符）一律删除，非 ASCII 的残留符号只在首尾裁掉。
//
// 空结果保护：归一后为空串表示该别名不可用（原文只有空白或符号），
// 函数返回空串而不返回任何占位值，由调用方显式跳过该别名。
func NormalizeAlias(s string) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(lower))
	for _, r := range lower {
		switch {
		case unicode.IsSpace(r):
			// 空白字符一律删除（"Apache HTTP Server" → "apachehttpserver"）。
			continue
		case strings.ContainsRune(aliasSeparators, r):
			// 分隔符字符一律删除（"apache-http-server" → "apachehttpserver"）。
			continue
		default:
			b.WriteRune(r)
		}
	}
	// 去掉首尾残留符号（如 "《nginx》" → "nginx"）；
	// '+' 与 '#' 保留（产品名中有区分意义）。
	return strings.TrimFunc(b.String(), func(r rune) bool {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		if strings.ContainsRune(aliasKeptSymbols, r) {
			return false
		}
		return unicode.IsPunct(r) || unicode.IsSymbol(r)
	})
}

// NormalizeSource 归一化来源标识：去除首尾空白并转小写。
// 来源标识是受控枚举（cvelistv5/nvd/osv/cnnvd/cnvd/avd），归一化后
// 才与数据库唯一键中的 source 列口径一致。
func NormalizeSource(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// VersionRangeFallbackKey 计算 version_range_raw 缺失时使用的稳定兜底键：
// 固定 7 段，以竖线连接，顺序固定、缺失用空串：
//
//	version_start|version_end|version_exact|last_affected|range_kind|start_exclusive|end_inclusive
//
// 7 段全空时返回常量 UnspecifiedVersionRangeRaw（"unspecified"）。
//
// 维度取全的理由：这些字段共同决定版本区间的语义，
// 只纳入 start/end/exact 会把语义不同的区间（如 end_inclusive 不同、
// 或带 last_affected 上界）判为同一行，导致后者标志丢失。
// 各维度的归一口径：
//   - version_start / version_end / version_exact / last_affected：去首尾空白；
//   - range_kind：去首尾空白，取值 "unknown" 视为未声明（空串），
//     因为数据库列默认即为 'unknown'，与未声明同义；
//   - start_exclusive / end_inclusive：布尔标志，为真时写 "true"，为假时写空串
//     （假即"未声明更严格的端点语义"，与缺失同义）。
//
// 该键只由受影响产品的字段决定，与调用顺序无关，因此可重复计算（幂等）。
func VersionRangeFallbackKey(p AffectedProduct) string {
	segments := []string{
		strings.TrimSpace(p.VersionStart),
		strings.TrimSpace(p.VersionEnd),
		strings.TrimSpace(p.VersionExact),
		strings.TrimSpace(p.LastAffected),
		normalizeRangeKind(p.RangeKind),
		boolSegment(p.VersionStartExclusive),
		boolSegment(p.VersionEndInclusive),
	}
	key := strings.Join(segments, "|")
	if strings.Trim(key, "|") == "" {
		return UnspecifiedVersionRangeRaw
	}
	return key
}

// normalizeRangeKind 归一 range_kind：去首尾空白，"unknown" 视为未声明（空串）。
func normalizeRangeKind(kind string) string {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" || k == "unknown" {
		return ""
	}
	return k
}

// boolSegment 把布尔标志转成兜底键的一段：为真写 "true"，为假写空串。
func boolSegment(b bool) string {
	if b {
		return "true"
	}
	return ""
}

// EnsureVersionRangeRaw 返回规范化后的受影响产品副本：
//   - source 去除首尾空白并转小写，vendor/product 归一化为小写；
//   - version_range_raw 为空时回填稳定兜底键（固定 7 段，
//     7 段全空时为 unspecified），保证非空不变量；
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

// NormalizeRangeKind 归一化版本区间语义：
// 去除首尾空白并转小写；合法值为 semver / cpe / unknown，
// 其它取值（含空串与 "weird" 之类脏值）一律回落为 unknown。
//
// 数据库列 affected_products.range_kind 的 CHECK 约束只允许
// ('semver','cpe','unknown')，因此适配器落库前必须调用本函数。
//
// 归一为小写还有一处语义原因：internal/version 只把精确的
// "semver" / "cpe" 当作已知区间语义，"SemVer" 这类大小写混写
// 会被判为版本信息不足（不过滤）。宁可不过滤，也不要误过滤。
func NormalizeRangeKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(RangeKindSemver):
		return string(RangeKindSemver)
	case string(RangeKindCPE):
		return string(RangeKindCPE)
	default:
		return string(RangeKindUnknown)
	}
}
